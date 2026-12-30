// SPDX-License-Identifier: AGPL-3.0-only
//! Uses the routes of the panel, as a browser and other programs would.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::{Extension, Router};
use http_body_util::BodyExt;
use rakitra_client::App;
use rakitra_proxy::{GeoDatabase, Origin};
use rakitra_rules::{Config, Snapshot};
use serde_json::{Value, json};
use tokio::sync::watch;
use totp_rs::Secret;
use tower::ServiceExt;

use super::seconds;
use crate::store::{Tally, Used};
use crate::{Api, DataPlane, Manager, Recorder};

const PASSWORD: &str = "correct horse battery";

struct Plane;

impl DataPlane for Plane {
    fn apps(&self) -> Vec<App> {
        ["shop", "blog"]
            .map(|name| App {
                name: name.into(),
                domains: Vec::new(),
                mode: "block".into(),
                upstreams: Vec::new(),
                requests_per_second: 0.0,
                blocked: 0,
                paused_until: None,
                certificate: None,
            })
            .into()
    }

    fn replace(&self, _: Snapshot) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn databases(&self) -> Vec<GeoDatabase> {
        Vec::new()
    }

    fn origin(&self, _: IpAddr) -> Origin {
        Origin::default()
    }

    fn set_panel_certificate(&self, _: &[u8], _: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn locks(&self) -> Vec<rakitra_proxy::Locked> {
        Vec::new()
    }

    fn unlock(&self, _: u64) -> bool {
        false
    }

    fn schema(&self, _app: &str) -> Option<serde_json::Value> {
        None
    }
}

pub(crate) struct Panel {
    router: Router,
    pub manager: Arc<Manager>,
    directory: PathBuf,
    _stop: watch::Sender<bool>,
}

pub(crate) struct Answer {
    pub status: StatusCode,
    cookie: Option<String>,
    pub body: Value,
}

pub(crate) struct Person {
    pub cookie: String,
    email: String,
    secret: Vec<u8>,
    /// When the authenticator was confirmed. Its code of that period is used.
    enrolled: u64,
    recovery_codes: Vec<String>,
}

impl Panel {
    pub async fn start() -> Self {
        Self::start_with("").await
    }

    /// `more` is added to the configuration.
    pub async fn start_with(more: &str) -> Self {
        Self::start_in("detect", more).await
    }

    /// `mode` is that of the shop. The blog only records.
    pub async fn start_in(mode: &str, more: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("rwaf-accounts-{}-{number}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).unwrap();
        let yaml = format!(
            "version: 1
proxy: {{listen: ['127.0.0.1:1']}}
storage: {{path: '{}'}}
apps:
- {{name: shop, domains: [shop.test], upstreams: ['127.0.0.1:1'], mode: {mode}}}
- {{name: blog, domains: [blog.test], upstreams: ['127.0.0.1:1']}}
{more}",
            directory.join("waf.db").display()
        );
        let path = directory.join("rakitra-waf.yaml");
        std::fs::write(&path, &yaml).unwrap();
        let config = Config::parse(&yaml).unwrap();
        let recorder = Arc::new(Recorder::new(&config));
        let manager = Arc::new(Manager::new(&path, yaml, config, Arc::new(Plane), recorder));
        let (stop, stopped) = watch::channel(false);
        let running = manager.clone();
        let shutdown = Extension(stopped.clone());
        tokio::spawn(async move { running.run(stopped).await });
        while manager.store().is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Self {
            router: Api::new("0", manager.clone()).panel().layer(shutdown),
            manager,
            directory,
            _stop: stop,
        }
    }

    pub async fn send(
        &self,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: Value,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"))
            .header(header::HOST, "127.0.0.1:9180")
            .header(header::CONTENT_TYPE, "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 5))));
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let cookie = response.headers().get(header::SET_COOKIE).map(|value| {
            let text = value.to_str().unwrap();
            assert!(text.contains("HttpOnly; SameSite=Strict"), "{text}");
            text.split(';').next().unwrap().to_owned()
        });
        let status = response.status();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            cookie,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    pub async fn post(&self, path: &str, cookie: &str, body: Value) -> Answer {
        let headers = [("cookie", cookie), ("origin", "http://127.0.0.1:9180")];
        self.send("POST", path, &headers, body).await
    }

    pub async fn get(&self, path: &str, cookie: &str) -> Answer {
        self.send("GET", path, &[("cookie", cookie)], Value::Null)
            .await
    }

    async fn accept(&self, token: &str, email: &str) -> Person {
        let choice = json!({ "token": token, "name": "Ana", "email": email, "password": PASSWORD });
        let shown = self.post("/auth/enroll", "", choice).await;
        assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
        let secret = Secret::try_from_base32(shown.body["secret"].as_str().unwrap()).unwrap();
        let secret = secret.as_bytes().to_vec();
        let enrolled = seconds();
        let confirmation = json!({ "token": token, "code": code(&secret, enrolled) });
        let done = self.post("/auth/confirm", "", confirmation).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        Person {
            cookie: done.cookie.unwrap(),
            email: done.body["email"].as_str().unwrap().into(),
            secret,
            enrolled,
            recovery_codes: serde_json::from_value(done.body["recovery_codes"].clone()).unwrap(),
        }
    }

    pub async fn first_admin(&self) -> Person {
        let accounts = super::Accounts::new(self.manager.clone());
        let invited = accounts.invite(&Default::default()).await.unwrap();
        self.accept(&invited.token, "Admin@Shop.test").await
    }

    pub async fn invite(&self, admin: &Person, email: &str, role: &str) -> Person {
        self.invite_for(admin, email, role, &[]).await
    }

    pub async fn invite_for(
        &self,
        admin: &Person,
        email: &str,
        role: &str,
        apps: &[&str],
    ) -> Person {
        let body = json!({ "email": email, "role": role, "apps": apps });
        let invited = self.post("/users/invite", &admin.cookie, body).await;
        assert_eq!(invited.status, StatusCode::OK, "{}", invited.body);
        // The address of the invitation counts, not the one that is sent.
        let person = self
            .accept(invited.body["token"].as_str().unwrap(), "other@shop.test")
            .await;
        assert_eq!(person.email, email);
        person
    }

    async fn login(&self, email: &str, password: &str) -> Answer {
        let body = json!({ "email": email, "password": password });
        self.post("/auth/login", "", body).await
    }

    async fn verify(&self, ticket: &Answer, code: &str) -> Answer {
        let body = json!({ "ticket": ticket.body["ticket"], "code": code });
        self.post("/auth/verify", "", body).await
    }

    async fn id_of(&self, admin: &Person, email: &str) -> i64 {
        let users = self.get("/users", &admin.cookie).await.body;
        let users = users.as_array().unwrap();
        let user = users.iter().find(|user| user["email"] == email).unwrap();
        user["id"].as_i64().unwrap()
    }
}

impl Drop for Panel {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn code(secret: &[u8], time: u64) -> String {
    super::secret::totp(secret)
        .unwrap()
        .generate(time)
        .to_string()
}

/// A new route is refused here until someone decides who may use it.
#[tokio::test]
async fn nothing_is_open_without_logging_in() {
    let panel = Panel::start().await;
    let public = [
        "/health",
        "/version",
        "/auth/setup",
        "/auth/invitation",
        "/auth/enroll",
        "/auth/confirm",
        "/auth/login",
        "/auth/verify",
        "/auth/logout",
    ];
    let described: Value = serde_json::from_str(&crate::openapi().unwrap()).unwrap();
    let mut checked = 0;
    for (path, methods) in described["paths"].as_object().unwrap() {
        let path = path.strip_prefix("/api/v1").unwrap();
        for method in methods.as_object().unwrap().keys() {
            if public.contains(&path) {
                continue;
            }
            let path = path
                .replace("{id}", "1")
                .replace("{name}", "shop")
                .replace("{kind}", "asn");
            let method = method.to_uppercase();
            let origin = [("origin", "http://127.0.0.1:9180")];
            // Valid enough for every route that needs a body.
            let body = json!({ "actor": "", "current": "a", "password": "b" });
            for extra in [&origin[..], &[("authorization", "Bearer rkt_wrong")]] {
                let answer = panel.send(&method, &path, extra, body.clone()).await;
                assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{method} {path}");
            }
            checked += 1;
        }
    }
    assert!(checked >= 25, "{checked}");
}

#[tokio::test]
async fn the_first_account_needs_the_setup_token() {
    let panel = Panel::start().await;
    assert_eq!(panel.get("/auth/setup", "").await.body["needed"], true);
    let choice = json!({ "token": "guess", "name": "X", "email": "x@x", "password": PASSWORD });
    let refused = panel.post("/auth/enroll", "", choice).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);

    let accounts = super::Accounts::new(panel.manager.clone());
    let old = accounts.invite(&Default::default()).await.unwrap();
    let new = accounts.invite(&Default::default()).await.unwrap();
    assert!(accounts.open_invitation(&old.token).await.is_err());
    let admin = panel.accept(&new.token, "Admin@Shop.test").await;
    assert_eq!(admin.email, "admin@shop.test");
    assert_eq!(panel.get("/auth/setup", "").await.body["needed"], false);
    // It only works once, and there is no second first account.
    assert!(accounts.open_invitation(&new.token).await.is_err());
    assert!(accounts.invite(&Default::default()).await.is_err());

    let me = panel.get("/auth/me", &admin.cookie).await.body;
    assert_eq!(me["role"], "admin", "{me}");
    assert_eq!(me["recovery_codes"], 10);
}

#[tokio::test]
async fn logging_in_needs_both_steps() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    for (email, password) in [
        ("admin@shop.test", "wrong wrong wrong"),
        ("who@shop.test", PASSWORD),
    ] {
        let wrong = panel.login(email, password).await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
        assert_eq!(wrong.body["error"], super::WRONG);
    }
    let ticket = panel.login(" ADMIN@shop.test ", PASSWORD).await;
    assert_eq!(ticket.status, StatusCode::OK);
    assert_eq!(ticket.cookie, None);

    // The code that confirmed the authenticator was used already.
    let again = panel
        .verify(&ticket, &code(&admin.secret, admin.enrolled))
        .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    let session = panel
        .verify(&ticket, &code(&admin.secret, admin.enrolled + 30))
        .await;
    assert_eq!(session.status, StatusCode::OK, "{}", session.body);
    let cookie = session.cookie.unwrap();
    assert_eq!(panel.get("/auth/me", &cookie).await.status, StatusCode::OK);
    // So was the ticket.
    let again = panel.verify(&ticket, &admin.recovery_codes[0]).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);

    for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        let ticket = panel.login("admin@shop.test", PASSWORD).await;
        let session = panel.verify(&ticket, &admin.recovery_codes[0]).await;
        assert_eq!(session.status, expected);
    }

    assert_eq!(
        panel
            .post("/auth/logout", &cookie, json!(null))
            .await
            .status,
        StatusCode::OK
    );
    let me = panel.get("/auth/me", &cookie).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn guessing_is_slowed_down_the_same_for_everyone() {
    let panel = Panel::start().await;
    panel.first_admin().await;
    for email in ["admin@shop.test", "who@shop.test"] {
        for _ in 0..5 {
            let wrong = panel.login(email, "wrong wrong wrong").await;
            assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
        }
        // Even the right password has to wait.
        let blocked = panel.login(email, PASSWORD).await;
        assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    }
}

#[tokio::test]
async fn roles_limit_what_people_can_do() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let viewer = panel.invite(&admin, "v@shop.test", "viewer").await;
    let operator = panel.invite(&admin, "o@shop.test", "operator").await;
    for (path, body, viewer_may, operator_may) in [
        ("/events/search", json!({}), true, true),
        ("/exceptions/9/revoke", json!(null), false, true),
        ("/config/reload", json!(null), false, false),
        ("/apps/shop/mode", json!({ "mode": "block" }), false, true),
        ("/apps/shop", json!({}), false, false),
        ("/apps/shop/remove", json!({}), false, false),
        ("/rules", json!({}), false, false),
        ("/rules/x", json!({}), false, false),
        ("/rules/x/remove", json!({}), false, false),
        ("/access", json!({}), false, true),
        ("/access/remove", json!({}), false, true),
        ("/geoip/country", json!(null), false, false),
        ("/audit/search", json!({}), false, false),
        ("/users/1/disable", json!(null), false, false),
        ("/tokens", json!({}), false, false),
    ] {
        for (person, may) in [(&viewer, viewer_may), (&operator, operator_may)] {
            let answer = panel.post(path, &person.cookie, body.clone()).await;
            let allowed = answer.status != StatusCode::FORBIDDEN;
            assert_eq!(allowed, may, "{path} {}", person.email);
        }
    }

    // A lower role counts immediately.
    let id = panel.id_of(&admin, "o@shop.test").await;
    let role = json!({ "role": "viewer" });
    panel
        .post(&format!("/users/{id}/role"), &admin.cookie, role)
        .await;
    let answer = panel
        .post("/exceptions/9/revoke", &operator.cookie, json!(null))
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn people_only_see_the_applications_they_may_use() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    for (role, apps) in [("admin", json!(["shop"])), ("viewer", json!(["missing"]))] {
        let body = json!({ "email": "x@shop.test", "role": role, "apps": apps });
        let refused = panel.post("/users/invite", &admin.cookie, body).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{role}");
    }
    let one = panel
        .invite_for(&admin, "one@shop.test", "operator", &["shop"])
        .await;
    let both = panel
        .invite_for(&admin, "both@shop.test", "operator", &["shop", "blog"])
        .await;
    let counted = ["shop", "blog"].map(|app| {
        let tally = Tally {
            requests: 5,
            ..Tally::default()
        };
        (app.to_owned(), tally)
    });
    let store = panel.manager.store().unwrap();
    store
        .add(
            Vec::new(),
            HashMap::new(),
            counted.into(),
            HashMap::new(),
            Used::default(),
        )
        .await
        .unwrap();
    for (person, names, requests) in [
        (&one, json!(["shop"]), 5),
        (&both, json!(["blog", "shop"]), 10),
    ] {
        let me = panel.get("/auth/me", &person.cookie).await.body;
        assert_eq!(me["apps"], names);
        let seen = panel.get("/apps", &person.cookie).await.body;
        assert_eq!(
            seen.as_array().unwrap().len(),
            names.as_array().unwrap().len()
        );
        let health = panel.get("/health", &person.cookie).await.body;
        assert_eq!(health["apps"], names.as_array().unwrap().len());
        let counts = panel.get("/statistics?hours=1", &person.cookie).await.body;
        assert_eq!(counts["totals"]["requests"], requests, "{counts}");
        // Another application looks the same as one that does not exist.
        for app in ["missing", "blog"] {
            let expected = if person.email == both.email && app == "blog" {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            let body = json!({ "app": app });
            let answer = panel.post("/events/search", &person.cookie, body).await;
            assert_eq!(answer.status, expected, "{} {app}", person.email);
            let path = format!("/statistics?app={app}");
            let answer = panel.get(&path, &person.cookie).await;
            assert_eq!(answer.status, expected, "{} {path}", person.email);
        }
        for path in ["/events/search", "/replay"] {
            let answer = panel.post(path, &person.cookie, json!({})).await;
            assert_eq!(answer.status, StatusCode::OK, "{path} {}", answer.body);
        }
        for path in ["/doctor", "/users", "/config/versions"] {
            let answer = panel.get(path, &person.cookie).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
        }
        let mode = json!({ "mode": "block" });
        let answer = panel.post("/apps/blog/mode", &person.cookie, mode).await;
        let may = person.email == both.email;
        assert_eq!(
            answer.status != StatusCode::NOT_FOUND,
            may,
            "{}",
            answer.body
        );
    }

    // Nor does it help to ask without signing in.
    let health = panel.get("/health", "").await.body;
    assert_eq!(health["apps"], 0);

    // What is for all applications also changes the ones they may not use.
    let block = json!({
        "app": null, "kind": "ip", "list": "deny", "values": ["203.0.113.7"], "reason": "test"
    });
    let answer = panel.post("/access", &both.cookie, block).await;
    assert!(answer.status.is_client_error(), "{}", answer.body);

    let id = panel.id_of(&admin, "one@shop.test").await;
    let change = async |body: Value| {
        let path = format!("/users/{id}/role");
        panel.post(&path, &admin.cookie, body).await.status
    };
    let mine = async || panel.get("/auth/me", &one.cookie).await.body["apps"].clone();
    // Left out: only the role changes.
    assert_eq!(change(json!({ "role": "viewer" })).await, StatusCode::OK);
    assert_eq!(mine().await, json!(["shop"]));
    let blog = json!({ "role": "viewer", "apps": ["blog"] });
    assert_eq!(change(blog).await, StatusCode::OK);
    assert_eq!(mine().await, json!(["blog"]));
    let wrong = json!({ "role": "viewer", "apps": ["missing"] });
    assert_eq!(change(wrong).await, StatusCode::UNPROCESSABLE_ENTITY);
    // An admin has them all, and does not go back to a few without a choice.
    assert_eq!(change(json!({ "role": "admin" })).await, StatusCode::OK);
    assert_eq!(mine().await, json!([]));
}

#[tokio::test]
async fn an_administrator_always_remains() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let other = panel.invite(&admin, "b@shop.test", "admin").await;
    let own = panel.id_of(&admin, "admin@shop.test").await;
    let id = panel.id_of(&admin, "b@shop.test").await;
    let post = async |path: String, who: &Person, body: Value| {
        panel.post(&path, &who.cookie, body).await.status
    };
    let invalid = StatusCode::UNPROCESSABLE_ENTITY;
    let viewer = json!({ "role": "viewer" });
    assert_eq!(
        post(format!("/users/{own}/disable"), &admin, json!(null)).await,
        invalid
    );
    assert_eq!(
        post(format!("/users/{own}/role"), &admin, viewer.clone()).await,
        invalid
    );
    assert_eq!(
        post(format!("/users/{own}/reset"), &admin, json!(null)).await,
        invalid
    );

    // Disabling ends the sessions.
    assert_eq!(
        post(format!("/users/{id}/disable"), &admin, json!(null)).await,
        StatusCode::OK
    );
    let me = panel.get("/auth/me", &other.cookie).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let login = panel.login("b@shop.test", PASSWORD).await;
    assert_eq!(login.status, StatusCode::UNAUTHORIZED);

    // On the server itself, the last one cannot be disabled either, but can be reset.
    let accounts = super::Accounts::new(panel.manager.clone());
    let local = super::Caller::local("root".into(), "cli");
    assert!(accounts.set_disabled(&local, own, true).await.is_err());
    let invited = accounts.reset(&local, own).await.unwrap();
    let me = panel.get("/auth/me", &admin.cookie).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let back = panel.accept(&invited.token, "").await;
    assert_eq!(back.email, "admin@shop.test");
    let me = panel.get("/auth/me", &back.cookie).await.body;
    assert_eq!(me["role"], "admin");
}

#[tokio::test]
async fn only_admins_choose_who_is_told() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let operator = panel.invite(&admin, "o@shop.test", "operator").await;
    let settings = json!({
        "telegram": { "chat_id": "-100", "token": "123:SECRET" },
        "block_spikes": true, "upstreams": true, "certificates": true,
        "every_block": false, "pause_minutes": 15,
    });
    let path = "/integrations/notifications";
    let refused = panel.post(path, &operator.cookie, settings.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let test = json!({ "target": "telegram" });
    let refused = panel
        .post("/integrations/test", &operator.cookie, test)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let done = panel.post(path, &admin.cookie, settings).await;
    assert_eq!(done.body["applied"], true, "{}", done.body);

    // The secret is in one file that only the service can read, and nowhere else.
    let shown = panel.get("/integrations", &operator.cookie).await.body;
    assert_eq!(shown["notifications"]["telegram"]["chat_id"], "-100");
    let version = done.body["version"].as_i64().unwrap();
    let history = panel
        .get(&format!("/config/versions/{version}"), &operator.cookie)
        .await;
    let audit = json!({ "actor": null });
    let audit = panel.post("/audit/search", &admin.cookie, audit).await;
    assert!(audit.body.to_string().contains("notifications.change"));
    for body in [&done.body, &shown, &history.body, &audit.body] {
        assert!(!body.to_string().contains("SECRET"), "{body}");
    }
    let mut files = std::fs::read_dir(panel.directory.join("secrets")).unwrap();
    let file = files.next().unwrap().unwrap();
    let mode = std::os::unix::fs::PermissionsExt::mode(&file.metadata().unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    assert!(files.next().is_none());
}

#[tokio::test]
async fn only_admins_choose_what_is_kept() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let operator = panel.invite(&admin, "o@shop.test", "operator").await;
    let mut settings = panel.get("/data", &operator.cookie).await.body["settings"].clone();
    settings["event_days"] = json!(7);
    let change = json!({ "settings": settings, "dry_run": false, "accept_loosening": false });
    let refused = panel.post("/data", &operator.cookie, change.clone()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    // Deleting earlier has to be agreed to.
    let asked = panel.post("/data", &admin.cookie, change).await;
    assert_eq!(asked.status, StatusCode::CONFLICT, "{}", asked.body);
    assert!(
        asked.body["error"]
            .as_str()
            .unwrap()
            .contains("events are kept for 7")
    );
    let change = json!({ "settings": settings, "dry_run": false, "accept_loosening": true });
    let done = panel.post("/data", &admin.cookie, change).await;
    assert_eq!(done.body["applied"], true, "{}", done.body);
    let now = panel.get("/data", &operator.cookie).await.body;
    assert_eq!(now["settings"]["event_days"], 7);
}

#[tokio::test]
async fn tokens_only_do_what_they_were_made_for() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let add = async |scopes: &[&str], apps: &[&str]| {
        let new = json!({ "name": "ci", "scopes": scopes, "apps": apps, "expires_days": 30 });
        panel.post("/tokens", &admin.cookie, new).await
    };
    for (scopes, apps) in [
        (&["accounts:write"][..], &[][..]),
        (&[], &[]),
        (&["config:read"], &["shop"]),
        (&["events:read"], &["missing"]),
    ] {
        let refused = add(scopes, apps).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{scopes:?}"
        );
    }

    let created = add(&["events:read", "apps:read"], &["shop"]).await.body;
    let bearer = format!("Bearer {}", created["token"].as_str().unwrap());
    let send = async |method: &str, path: &str, body: Value| {
        let headers = [("authorization", bearer.as_str())];
        panel.send(method, path, &headers, body).await
    };
    let apps = send("GET", "/apps", Value::Null).await.body;
    assert_eq!(apps.as_array().unwrap().len(), 1, "{apps}");
    let events = send("POST", "/events/search", json!({})).await;
    assert_eq!(events.status, StatusCode::OK);
    let events = send("POST", "/events/search", json!({ "app": "blog" })).await;
    assert_eq!(events.status, StatusCode::NOT_FOUND);
    let counted = ["shop", "blog"].map(|app| {
        let tally = Tally {
            requests: 5,
            ..Tally::default()
        };
        (app.to_owned(), tally)
    });
    let store = panel.manager.store().unwrap();
    store
        .add(
            Vec::new(),
            HashMap::new(),
            counted.into(),
            HashMap::new(),
            Used::default(),
        )
        .await
        .unwrap();
    let statistics = send("GET", "/statistics", Value::Null).await.body;
    assert_eq!(statistics["totals"]["requests"], 5, "{statistics}");
    let all = panel.get("/statistics?hours=1", &admin.cookie).await.body;
    assert_eq!(all["totals"]["requests"], 10, "{all}");
    for path in ["/statistics?app=blog", "/statistics/live?app=blog"] {
        let answer = send("GET", path, Value::Null).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    for path in ["/exceptions", "/users", "/tokens", "/doctor"] {
        let answer = send("GET", path, Value::Null).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
    }

    let id = &created["details"]["id"];
    panel
        .post(&format!("/tokens/{id}/revoke"), &admin.cookie, json!(null))
        .await;
    let apps = send("GET", "/apps", Value::Null).await;
    assert_eq!(apps.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_approved_schema_can_be_read_again() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let approved = "/apps/shop/schema/approved";
    let none = panel.get(approved, &admin.cookie).await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);

    let document = json!({ "openapi": "3.0.3", "info": { "title": "shop", "version": "1" },
        "paths": { "/orders": { "get": { "responses": {} } } } });
    let path = "/apps/shop/schema/approve";
    let file = panel.post(path, &admin.cookie, document.clone()).await.body;
    let mut change = panel.get("/apps/shop", &admin.cookie).await.body;
    change["settings"]["api"] = json!({ "schema": { "file": file["path"] } });
    change["dry_run"] = json!(false);
    let saved = panel.post("/apps/shop", &admin.cookie, change).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(panel.get(approved, &admin.cookie).await.body, document);
}

/// Another service on localhost is the same site, so the browser does send the cookie.
#[tokio::test]
async fn other_pages_cannot_use_the_session() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let cookie = ("cookie", admin.cookie.as_str());
    for extra in [
        &[cookie, ("origin", "http://127.0.0.1:3000")][..],
        &[cookie],
    ] {
        let answer = panel
            .send("POST", "/config/reload", extra, Value::Null)
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn a_new_password_ends_other_sessions() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    let ticket = panel.login("admin@shop.test", PASSWORD).await;
    let other = panel.verify(&ticket, &admin.recovery_codes[1]).await;
    let other = other.cookie.unwrap();
    let change = |current: &str, new: &str| json!({ "current": current, "password": new });
    let wrong = change("not this one", "a new long password");
    let refused = panel.post("/auth/password", &admin.cookie, wrong).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    let right = change(PASSWORD, "a new long password");
    let done = panel.post("/auth/password", &admin.cookie, right).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(
        panel.get("/auth/me", &admin.cookie).await.status,
        StatusCode::OK
    );
    let me = panel.get("/auth/me", &other).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let old = panel.login("admin@shop.test", PASSWORD).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_audit_log_is_complete_and_has_no_secrets() {
    let panel = Panel::start().await;
    let admin = panel.first_admin().await;
    panel.login("admin@shop.test", "wrong wrong wrong").await;
    panel.login("KATASANDISAYA", "x").await;
    let viewer = panel.invite(&admin, "v@shop.test", "viewer").await;
    panel
        .post("/config/reload", &viewer.cookie, json!(null))
        .await;
    let new = json!({ "name": "ci", "scopes": ["events:read"], "expires_days": 1 });
    let token = panel.post("/tokens", &admin.cookie, new).await.body;

    let log = panel
        .post("/audit/search", &admin.cookie, json!({}))
        .await
        .body;
    let found: Vec<_> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let text = |name: &str| entry[name].as_str().unwrap().to_owned();
            (text("action"), text("actor"), text("result"))
        })
        .collect();
    let expected = [
        ("token.create", "admin@shop.test", "ok"),
        ("denied", "v@shop.test", "denied"),
        ("user.enroll", "v@shop.test", "ok"),
        ("user.invite", "admin@shop.test", "ok"),
        ("login", "admin@shop.test", "refused"),
        ("user.enroll", "admin@shop.test", "ok"),
    ];
    let expected = expected.map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned()));
    assert_eq!(found, expected);

    // Also not anywhere else in the database.
    let mut stored = Vec::new();
    for file in std::fs::read_dir(&panel.directory).unwrap() {
        stored.extend(std::fs::read(file.unwrap().path()).unwrap());
    }
    let session = admin.cookie.split_once('=').unwrap().1;
    let token = token["token"].as_str().unwrap();
    for secret in [
        PASSWORD,
        "KATASANDISAYA",
        session,
        token,
        &admin.recovery_codes[0],
    ] {
        let secret = secret.as_bytes();
        assert!(!stored.windows(secret.len()).any(|part| part == secret));
    }
}
