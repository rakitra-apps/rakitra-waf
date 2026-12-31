// SPDX-License-Identifier: AGPL-3.0-only
//! What helps to put an application behind Rakitra WAF: choices, a test of the upstream, and a
//! check of the result (W05).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rakitra_client::{
    AppCheck, AppOptions, DomainCheck, ProfileInfo, RequestCheck, TechnologyInfo, UpstreamAnswer,
    UpstreamTest,
};
use rakitra_proxy::{Answer, probe, visit};
use rakitra_rules::{ModeName, Profile, TECHNOLOGIES, UpstreamAddress};

use super::apps::{find, settings};
use super::{Manager, Outcome, Refusal};
use crate::doctor::{own_addresses, resolve};
use crate::store::{Event, EventFilter, now};

/// Looks like cross-site scripting, and does nothing in any application.
const ATTACK: &str = "q=%3Cscript%3Ealert(1)%3C/script%3E";
/// Events are written a moment after the request.
const EVENT_ATTEMPTS: u32 = 25;
const EVENT_PAUSE: Duration = Duration::from_millis(100);

impl Manager {
    pub async fn app_options(&self) -> AppOptions {
        let active = self.active.lock().await;
        let (now, started) = (&active.config, &self.started.proxy);
        let profiles = Profile::ALL.map(|id| ProfileInfo {
            id,
            title: id.title().into(),
            rules: id.rules("a").into_iter().map(|rule| rule.name).collect(),
        });
        let technologies = TECHNOLOGIES.iter().map(|item| TechnologyInfo {
            id: item.id.into(),
            title: item.title.into(),
            also: item.also.into(),
            profile: item.profile,
            popular: item.popular,
        });
        AppOptions {
            profiles: profiles.into(),
            technologies: technologies.collect(),
            // An address that was added since the start is not in use yet.
            http: !now.proxy.listen.is_empty() && !started.listen.is_empty()
                || active.config.proves_with_dns(),
            https: !now.proxy.listen_tls.is_empty() && !started.listen_tls.is_empty(),
            acme: now.acme.is_some(),
        }
    }

    /// Asks an upstream for one page.
    pub async fn test_upstream(&self, request: &UpstreamTest) -> Outcome<UpstreamAnswer> {
        let app = settings(&request.settings)?;
        let address = UpstreamAddress::parse(request.address.trim()).ok_or_else(|| {
            Refusal::Invalid("write host:port, http://host, or https://host".into())
        })?;
        if self.is_own(&address).await {
            return Ok(UpstreamAnswer {
                problem: Some(
                    "this is Rakitra WAF's own address, so requests would loop forever. Write the \
                     application's address"
                        .into(),
                ),
                ..UpstreamAnswer::default()
            });
        }
        Ok(match probe(&app, &address).await {
            Ok(Answer {
                status,
                milliseconds,
                technology,
                ..
            }) => UpstreamAnswer {
                technology: technology.map(|found| found.id.into()),
                status: Some(status),
                milliseconds: Some(milliseconds),
                problem: (status >= 500).then(|| {
                    format!("answers with HTTP error {status}. Check the application first")
                }),
            },
            Err(problem) => UpstreamAnswer {
                problem: Some(problem),
                ..UpstreamAnswer::default()
            },
        })
    }

    /// Whether the proxy itself listens there.
    async fn is_own(&self, address: &UpstreamAddress) -> bool {
        let proxy = &self.started.proxy;
        let mut listeners = proxy.listen.iter().chain(&proxy.listen_tls);
        if !listeners.any(|listener| listener.port() == address.port) {
            return false;
        }
        let own = own_addresses();
        let found = resolve(&address.host, address.port).await;
        found.iter().any(|ip| {
            let mut listeners = proxy.listen.iter().chain(&proxy.listen_tls);
            listeners.any(|listener| {
                let everywhere = listener.ip().is_unspecified();
                listener.port() == address.port
                    && (listener.ip() == *ip
                        || everywhere && (ip.is_loopback() || own.contains(ip)))
            })
        })
    }

    /// Visits an application through the proxy, once like anybody and once like an attacker.
    pub async fn check_app(&self, name: &str) -> Outcome<AppCheck> {
        let app = find(&self.active.lock().await.config, name)?.clone();
        let mut random = [0; 4];
        getrandom::fill(&mut random)
            .map_err(|error| Refusal::Unavailable(format!("random source: {error}")))?;
        let marker = format!("/rakitra-waf-test-{:08x}", u32::from_ne_bytes(random));

        let own = own_addresses();
        // All at once, because each may take a while.
        let lookups: Vec<_> = app
            .domains
            .iter()
            .cloned()
            .map(|domain| tokio::spawn(async move { (resolve(&domain, 443).await, domain) }))
            .collect();
        let mut domains = Vec::new();
        for lookup in lookups {
            let Ok((found, domain)) = lookup.await else {
                continue;
            };
            domains.push(DomainCheck {
                domain,
                here: found.iter().any(|ip| own.contains(ip) || ip.is_loopback()),
                addresses: found.iter().map(IpAddr::to_string).collect(),
            });
        }

        let status = self.apps().into_iter().find(|item| item.name == name);
        let has_certificate = status
            .and_then(|app| app.certificate)
            .is_some_and(|certificate| certificate.days_left.is_some());
        let proxy = &self.started.proxy;
        let listener = match proxy.listen_tls.first().filter(|_| has_certificate) {
            Some(address) => Some((*address, true)),
            None => proxy.listen.first().map(|address| (*address, false)),
        };
        let Some((listener, tls)) = listener else {
            let missing = RequestCheck {
                passed: false,
                message: "There is no certificate yet, and the proxy does not accept HTTP".into(),
                status: None,
                milliseconds: None,
                event: None,
            };
            return Ok(AppCheck {
                domains,
                visit: missing.clone(),
                attack: missing,
            });
        };
        let domain = &app.host().unwrap_or_default();
        let refusal = app.block_page.status;
        let visited = self.visit(name, domain, listener, tls, "/", refusal).await;
        let target = format!("{marker}?{ATTACK}");
        let attacked = self
            .visit(name, domain, listener, tls, &target, refusal)
            .await;
        Ok(AppCheck {
            domains,
            visit: ordinary(visited),
            attack: attack(attacked, app.mode),
        })
    }

    async fn visit(
        &self,
        app: &str,
        domain: &str,
        listener: SocketAddr,
        tls: bool,
        target: &str,
        // The status of blocked requests.
        refusal: u16,
    ) -> (Result<Answer, String>, Option<Event>) {
        let since = now();
        let answer = visit(listener, tls, domain, target).await;
        let is_attack = target != "/";
        let refused = matches!(&answer, Ok(answer) if answer.status == refusal);
        if answer.is_err() || !(is_attack || refused) {
            return (answer, None);
        }
        let path = target.split('?').next().unwrap_or(target);
        let filter = EventFilter {
            apps: vec![app.into()],
            rule: None,
            category: None,
            incident: None,
            client: None,
            country: None,
            blocked: None,
            since,
            after: None,
            limit: 100,
        };
        let Ok(store) = self.store() else {
            return (answer, None);
        };
        for _ in 0..EVENT_ATTEMPTS {
            let events = store.events(&filter).await.unwrap_or_default();
            let event = events.into_iter().find(|event| event.path == path);
            if event.is_some() {
                return (answer, event);
            }
            tokio::time::sleep(EVENT_PAUSE).await;
        }
        (answer, None)
    }
}

fn describe(
    answer: Result<Answer, String>,
    event: Option<Event>,
    judge: impl FnOnce(u16, Option<&Event>) -> (bool, String),
) -> RequestCheck {
    match answer {
        Ok(answer) => {
            let (passed, message) = judge(answer.status, event.as_ref());
            RequestCheck {
                passed,
                message,
                status: Some(answer.status),
                milliseconds: Some(answer.milliseconds),
                event: event.map(|event| event.code),
            }
        }
        Err(message) => RequestCheck {
            passed: false,
            message,
            status: None,
            milliseconds: None,
            event: None,
        },
    }
}

fn ordinary((answer, event): (Result<Answer, String>, Option<Event>)) -> RequestCheck {
    describe(answer, event, |status, event| match (status, event) {
        (_, Some(event)) if event.blocked => (
            false,
            "The front page was blocked too. Look at its event to find out why".into(),
        ),
        (502..=504, _) => (
            false,
            format!("The application cannot be reached (HTTP {status}). Check its upstream"),
        ),
        (500.., _) => (
            false,
            format!("The application answered with HTTP error {status}"),
        ),
        _ => (true, format!("The application answered (HTTP {status})")),
    })
}

fn attack(
    (answer, event): (Result<Answer, String>, Option<Event>),
    mode: ModeName,
) -> RequestCheck {
    describe(answer, event, |_, event| {
        match (event, mode) {
        (_, ModeName::Off) => (false, "Protection is off".into()),
        (Some(event), _) if event.blocked => (true, "The sample attack was blocked".into()),
        (Some(_), ModeName::Detect) => (
            true,
            "The sample attack was recognized and recorded, but passed on because of detect mode".into(),
        ),
        (Some(_), ModeName::Block) => (
            false,
            "The sample attack was recorded but not blocked. Its rule is still in detect mode, or its \
             score is below the threshold"
                .into(),
        ),
        (None, _) => (
            false,
            "The sample attack was not recognized. Make sure the XSS rule is active for this application".into(),
        ),
    }
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::accounts::tests::Panel;

    #[tokio::test]
    async fn a_certificate_is_checked_before_it_is_used() {
        let panel = Panel::start().await;
        let admin = panel.first_admin().await;
        let operator = panel.invite(&admin, "o@shop.test", "operator").await.cookie;
        let admin = admin.cookie;
        let options = panel.get("/app-options", &admin).await.body;
        assert_eq!(
            (&options["https"], &options["acme"]),
            (&json!(false), &json!(false))
        );
        let profiles = options["profiles"].as_array().unwrap();
        let technologies = options["technologies"].as_array().unwrap();
        assert!(technologies.iter().all(|item| {
            let mut profiles = profiles.iter();
            profiles.any(|profile| profile["id"] == item["profile"])
        }));

        let new = json!({ "name": "api", "domains": ["api.test"],
            "upstreams": [{ "address": "127.0.0.1:3" }] });
        let secret = "-----BEGIN PRIVATE KEY-----secret";
        let upload =
            json!({ "settings": new, "certificate": { "certificate": "x", "key": secret } });
        let refused = panel.post("/apps", &admin, upload).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            !refused.body.to_string().contains("secret"),
            "{}",
            refused.body
        );

        let consent = json!({ "email": "a@shop.test", "accept_terms": false });
        let refused = panel
            .post("/apps", &admin, json!({ "settings": new, "acme": consent }))
            .await;
        let error = refused.body["error"].to_string();
        assert!(error.contains("accept_terms"), "{error}");

        let test = json!({ "settings": new, "address": "127.0.0.1:3" });
        let refused = panel.post("/upstream-test", &operator, test).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_profile_is_added_once() {
        let panel = Panel::start().await;
        let admin = panel.first_admin().await.cookie;
        let new = json!({ "name": "api", "domains": ["api.test"],
            "upstreams": [{ "address": "127.0.0.1:3" }] });
        let added = panel
            .post(
                "/apps",
                &admin,
                json!({ "settings": new, "profile": "api" }),
            )
            .await;
        assert_eq!(added.body["applied"], true, "{}", added.body);
        assert_eq!(added.body["loosened"], json!([]));
        let rules = panel.get("/rules", &admin).await.body;
        let rules = rules.as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert!(
            rules
                .iter()
                .all(|rule| rule["mode"] == "detect" && rule["apps"][0] == "api")
        );
        let again = json!({ "settings": new, "profile": "api" });
        let again = panel.post("/apps/api", &admin, again).await;
        assert_eq!(
            again.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            again.body
        );
        panel.post("/apps/api/remove", &admin, json!({})).await;
        assert_eq!(panel.get("/rules", &admin).await.body, json!([]));
    }
}
