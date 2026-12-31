// SPDX-License-Identifier: AGPL-3.0-only
//! Gets and renews certificates with ACME, proving control of a domain over HTTP-01 or DNS-01.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::X509ReqBuilder;
use openssl::x509::extension::SubjectAlternativeName;
use rakitra_rules::{AcmeChallenge, AcmeConfig};
use tokio::time::Instant;

use crate::gateway::{Gateway, IssueProblem};
use crate::tls::Certificate;

pub(crate) const CHALLENGE_PATH: &[u8] = b"/.well-known/acme-challenge/";
/// Not a valid name of an application, so that it cannot be the same as one.
const PANEL: &str = "_panel";
const FIRST_RETRY: Duration = Duration::from_secs(5 * 60);
const LONGEST_RETRY: Duration = Duration::from_secs(12 * 60 * 60);
const ORDER_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Until all servers of a DNS provider know a new record.
const SPREADING: Duration = Duration::from_secs(15);

/// Writes the TXT records that prove control of a domain. The proxy does not know how.
#[async_trait]
pub trait DnsProof: Send + Sync {
    /// Whether all these domains are at a provider that can be used. The error says why it is not
    /// possible to tell.
    async fn manages(&self, domains: &[String]) -> Result<bool, String>;
    async fn publish(&self, name: &str, value: &str) -> Result<(), String>;
    /// Removes exactly that record, and nothing else with the same name.
    async fn withdraw(&self, name: &str, value: &str) -> Result<(), String>;
}

/// How to prove control of the domains of one certificate.
enum Proof {
    /// With the reason why DNS was not used, when that is worth knowing.
    Http(Option<String>),
    Dns(Arc<dyn DnsProof>),
}

async fn proof(
    acme: &AcmeConfig,
    domains: &[String],
    dns: Option<Arc<dyn DnsProof>>,
) -> Result<Proof, String> {
    let wildcard = domains.iter().find(|name| name.contains('*'));
    let managed = match &dns {
        Some(_) if acme.challenge == AcmeChallenge::Http => Ok(false),
        Some(dns) => dns.manages(domains).await,
        None => Ok(false),
    };
    let why = match (managed, dns) {
        (Ok(true), Some(dns)) => return Ok(Proof::Dns(dns)),
        (Ok(_), _) => None,
        (Err(error), _) => Some(error),
    };
    let missing = || {
        let why = why.clone();
        why.unwrap_or_else(|| "no connected DNS provider has all of these domains".into())
    };
    if let Some(name) = wildcard {
        let why = missing();
        return Err(format!("{name} can only be proven with DNS, but {why}"));
    }
    if acme.challenge == AcmeChallenge::Dns {
        return Err(missing());
    }
    Ok(Proof::Http(why))
}

/// Answers to challenges in progress: token to key authorization.
#[derive(Clone, Default)]
pub(crate) struct Challenges(Arc<RwLock<HashMap<String, String>>>);

impl Challenges {
    pub fn answer(&self, token: &str) -> Option<String> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
    }

    fn insert(&self, token: String, answer: String) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, answer);
    }

    fn clear(&self) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// Orders missing certificates and renews the ones that are due, one at a time.
#[derive(Default)]
pub(crate) struct Manager {
    /// When failed names may be tried again, to stay within the authority's limits. New names of
    /// the same application do not have to wait.
    retries: HashMap<String, (Instant, Duration)>,
    /// The control plane reads it from the file.
    panel: Option<Certificate>,
}

impl Manager {
    pub async fn run(&mut self, gateway: &Gateway) {
        let state = gateway.state();
        let Some(acme) = &state.snapshot.acme else {
            return;
        };
        for app in state.apps() {
            let config = app.config;
            if !config.tls.as_ref().is_some_and(|tls| tls.acme) {
                continue;
            }
            let usable = |certificate: &Certificate| {
                !certificate.is_due() && config.domains.iter().all(|name| certificate.covers(name))
            };
            if app
                .runtime
                .certificate
                .load()
                .as_deref()
                .is_some_and(usable)
            {
                continue;
            }
            // A reload may have replaced the state while the certificate was being saved.
            if let Some(stored) = load(&acme.storage, &config.name).filter(|stored| usable(stored))
            {
                app.runtime.certificate.store(Some(Arc::new(stored)));
                continue;
            }
            let ordered = self.order(acme, &config.name, &config.domains, gateway);
            let error = match ordered.await {
                Some(Ok(certificate)) => {
                    app.runtime.certificate.store(Some(Arc::new(certificate)));
                    None
                }
                Some(Err(error)) => Some(error),
                None => continue,
            };
            *app.runtime
                .acme_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = error;
        }
        self.renew_panel(acme, &state.snapshot.panel_names, gateway)
            .await;
    }

    async fn renew_panel(&mut self, acme: &AcmeConfig, names: &[String], gateway: &Gateway) {
        let usable = |certificate: &Certificate| {
            !certificate.is_due() && names.iter().all(|name| certificate.covers(name))
        };
        if names.is_empty() || self.panel.as_ref().is_some_and(usable) {
            gateway.set_panel_problem(None);
            return;
        }
        self.panel = load(&acme.storage, PANEL).filter(usable);
        if self.panel.is_some() {
            return gateway.set_panel_problem(None);
        }
        match self.order(acme, PANEL, names, gateway).await {
            Some(Ok(certificate)) => {
                self.panel = Some(certificate);
                gateway.set_panel_problem(None);
            }
            Some(Err(error)) => {
                let wait = self.retries.get(&retry_key(PANEL, names));
                let wait = wait.map(|(at, _)| at.saturating_duration_since(Instant::now()));
                gateway.set_panel_problem(Some(IssueProblem {
                    error,
                    retry: SystemTime::now() + wait.unwrap_or(FIRST_RETRY),
                }));
            }
            None => {}
        }
    }

    /// `None` when it is too early to try again.
    async fn order(
        &mut self,
        acme: &AcmeConfig,
        name: &str,
        domains: &[String],
        gateway: &Gateway,
    ) -> Option<Result<Certificate, String>> {
        let key = retry_key(name, domains);
        let retry = self.retries.get(&key).copied();
        if retry.is_some_and(|(at, _)| at > Instant::now()) {
            return None;
        }
        let ordered = prove(acme, name, domains, gateway).await;
        match &ordered {
            Ok(certificate) => {
                tracing::info!(target: "rakitra_waf::tls", app = name,
                    days = certificate.days_left(), "certificate issued");
                self.retries.remove(&key);
            }
            Err(error) => {
                let delay = retry.map_or(FIRST_RETRY, |(_, delay)| (delay * 2).min(LONGEST_RETRY));
                // The authority may say when it accepts orders again. Earlier ones are no use.
                let wait = retry_after(error).map_or(delay, |wait| wait.max(delay));
                tracing::error!(target: "rakitra_waf::tls", app = name, error,
                    retry_seconds = wait.as_secs(), "certificate could not be issued");
                self.retries.insert(key, (Instant::now() + wait, delay));
            }
        }
        Some(ordered)
    }
}

fn retry_key(name: &str, domains: &[String]) -> String {
    format!("{name} {}", domains.join(" ").to_ascii_lowercase())
}

/// How long to wait according to `retry after 2026-12-31 23:28:38 UTC`, which Let's Encrypt writes
/// when there were too many orders.
fn retry_after(error: &str) -> Option<Duration> {
    let (_, rest) = error.split_once("retry after ")?;
    let digits: String = rest
        .get(..19)?
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let at = Asn1Time::from_str(&format!("{digits}Z")).ok()?;
    let left = Asn1Time::days_from_now(0).ok()?.diff(&at).ok()?;
    let seconds = i64::from(left.days) * 86_400 + i64::from(left.secs);
    // A little later, because clocks differ.
    u64::try_from(seconds)
        .ok()
        .map(|seconds| Duration::from_secs(seconds + 60))
}

/// Orders a certificate, and leaves no proof behind, whatever happens.
async fn prove(
    acme: &AcmeConfig,
    name: &str,
    domains: &[String],
    gateway: &Gateway,
) -> Result<Certificate, String> {
    let proof = proof(acme, domains, gateway.dns()).await?;
    let records = Mutex::default();
    let ordered = order(acme, name, domains, gateway, &proof, &records);
    let ordered = tokio::time::timeout(ORDER_TIMEOUT, ordered).await;
    gateway.challenges().clear();
    if let Proof::Dns(dns) = &proof {
        let records = std::mem::take(&mut *records.lock().unwrap_or_else(PoisonError::into_inner));
        for (name, value) in records {
            if let Err(error) = dns.withdraw(&name, &value).await {
                tracing::warn!(target: "rakitra_waf::tls", name, error,
                    "a TXT record that is not needed any more could not be removed");
            }
        }
    }
    let ordered = ordered.unwrap_or_else(|_| Err("timed out".into()));
    ordered.map_err(|error| match proof {
        Proof::Http(Some(why)) => format!("{error}. DNS could not be used instead: {why}"),
        Proof::Http(None) => error,
        Proof::Dns(_) => format!("with DNS records: {error}"),
    })
}

/// What was written, to remove it afterwards: names and values.
type Records = Mutex<Vec<(String, String)>>;

async fn order(
    acme: &AcmeConfig,
    name: &str,
    domains: &[String],
    gateway: &Gateway,
    proof: &Proof,
    records: &Records,
) -> Result<Certificate, String> {
    let failed = |error: instant_acme::Error| error.to_string();
    let account = account(acme).await?;
    let names: Vec<_> = domains
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let identifiers: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(failed)?;

    if let Proof::Dns(dns) = proof {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(failed)?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            let domain = match authorization.identifier().identifier {
                Identifier::Dns(domain) => domain.clone(),
                _ => return Err("the issuer asks about something else than a domain".into()),
            };
            let challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or("the issuer does not offer a DNS-01 challenge")?;
            let record = format!("_acme-challenge.{domain}");
            let value = challenge.key_authorization().dns_value();
            // Before it is written, because an answer can get lost.
            let written = (record.clone(), value.clone());
            records
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(written);
            dns.publish(&record, &value).await?;
        }
        let any = !records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if any {
            tokio::time::sleep(SPREADING).await;
        }
    }
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization.map_err(failed)?;
        match authorization.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            status => return Err(format!("domain authorization has status {status:?}")),
        }
        if let Proof::Dns(_) = proof {
            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or("the issuer does not offer a DNS-01 challenge")?;
            challenge.set_ready().await.map_err(failed)?;
            continue;
        }
        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .ok_or("the issuer does not offer an HTTP-01 challenge")?;
        let answer = challenge.key_authorization().as_str().to_owned();
        gateway.challenges().insert(challenge.token.clone(), answer);
        challenge.set_ready().await.map_err(failed)?;
    }

    let retries = RetryPolicy::new().timeout(Duration::from_secs(120));
    let status = order.poll_ready(&retries).await.map_err(failed)?;
    if status != OrderStatus::Ready {
        let mut reasons = Vec::new();
        let mut authorizations = order.authorizations();
        while let Some(Ok(mut authorization)) = authorizations.next().await {
            if let Ok(state) = authorization.refresh().await {
                let problems = state
                    .challenges
                    .iter()
                    .filter_map(|item| item.error.as_ref());
                reasons.extend(problems.map(ToString::to_string));
            }
        }
        return Err(format!("domain validation failed: {}", reasons.join("; ")));
    }
    let (key, request) = signing_request(&names).map_err(|error| error.to_string())?;
    order.finalize_csr(&request).await.map_err(failed)?;
    let chain = order.poll_certificate(&retries).await.map_err(failed)?;

    let certificate = Certificate::from_pem(chain.as_bytes(), &key)?;
    // Key and certificate share one file, so that they can never be out of step.
    let mut content = key;
    content.extend_from_slice(chain.as_bytes());
    write_private(&certificate_path(&acme.storage, name), &content)
        .map_err(|error| format!("cannot save the certificate: {error}"))?;
    Ok(certificate)
}

/// Uses the stored account, or registers one. Accounts belong to one authority.
async fn account(acme: &AcmeConfig) -> Result<Account, String> {
    let failed = |error: instant_acme::Error| format!("ACME account: {error}");
    let builder = || match &acme.ca {
        Some(path) => Account::builder_with_root(path),
        None => Account::builder(),
    };
    let name = openssl::sha::sha256(acme.directory.as_bytes());
    let name: String = name
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = acme.storage.join(format!("account-{name}.json"));
    match fs::read(&path) {
        Ok(stored) => {
            let credentials: AccountCredentials = serde_json::from_slice(&stored)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            return builder()
                .map_err(failed)?
                .from_credentials(credentials)
                .await
                .map_err(failed);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    let contact = acme.email.as_ref().map(|email| format!("mailto:{email}"));
    let contact: Vec<_> = contact.iter().map(String::as_str).collect();
    let new = NewAccount {
        contact: &contact,
        terms_of_service_agreed: acme.accept_terms,
        only_return_existing: false,
    };
    let (account, credentials) = builder()
        .map_err(failed)?
        .create(&new, acme.directory.clone(), None)
        .await
        .map_err(failed)?;
    let content = serde_json::to_vec(&credentials).map_err(|error| error.to_string())?;
    write_private(&path, &content).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(account)
}

/// A new key in PEM, and the request to certify it in DER.
fn signing_request(names: &[String]) -> Result<(Vec<u8>, Vec<u8>), openssl::error::ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key: PKey<Private> = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut request = X509ReqBuilder::new()?;
    request.set_pubkey(&key)?;
    let mut alternatives = SubjectAlternativeName::new();
    for name in names {
        alternatives.dns(name);
    }
    let mut extensions = Stack::new()?;
    extensions.push(alternatives.build(&request.x509v3_context(None))?)?;
    request.add_extensions(&extensions)?;
    request.sign(&key, MessageDigest::sha256())?;
    Ok((key.private_key_to_pem_pkcs8()?, request.build().to_der()?))
}

fn certificate_path(storage: &Path, name: &str) -> PathBuf {
    storage.join(format!("{name}.pem"))
}

/// The file with the key and certificate of the panel, once there is one.
pub fn panel_certificate(storage: &Path) -> PathBuf {
    certificate_path(storage, PANEL)
}

/// The stored certificate of an application or the panel, if there is a readable one.
pub(crate) fn load(storage: &Path, name: &str) -> Option<Certificate> {
    let path = certificate_path(storage, name);
    let content = fs::read(&path).ok()?;
    Certificate::from_pem(&content, &content)
        .inspect_err(|error| {
            tracing::warn!(target: "rakitra_waf::tls", path = %path.display(), error,
                "stored certificate cannot be read");
        })
        .ok()
}

/// Replaces a file in one step, readable for the current user only.
fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("."));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let temporary = path.with_extension("tmp");
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    File::open(directory)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Provider(Result<bool, String>);

    #[async_trait]
    impl DnsProof for Provider {
        async fn manages(&self, _domains: &[String]) -> Result<bool, String> {
            self.0.clone()
        }
        async fn publish(&self, _name: &str, _value: &str) -> Result<(), String> {
            Ok(())
        }
        async fn withdraw(&self, _name: &str, _value: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn chooses_how_to_prove_a_domain() {
        let choose = async |challenge, domain: &str, managed: Option<Result<bool, String>>| {
            let acme = AcmeConfig {
                challenge,
                ..AcmeConfig::default()
            };
            let dns = managed.map(|managed| Arc::new(Provider(managed)) as Arc<dyn DnsProof>);
            match proof(&acme, &[domain.to_owned()], dns).await {
                Ok(Proof::Dns(_)) => "dns".to_owned(),
                Ok(Proof::Http(None)) => "http".into(),
                Ok(Proof::Http(Some(why))) => format!("http: {why}"),
                Err(error) => error,
            }
        };
        use AcmeChallenge::{Auto, Dns, Http};
        let broken = || Some(Err("no token".to_owned()));
        assert_eq!(choose(Auto, "a.test", None).await, "http");
        assert_eq!(choose(Auto, "a.test", Some(Ok(true))).await, "dns");
        assert_eq!(choose(Auto, "a.test", Some(Ok(false))).await, "http");
        assert_eq!(choose(Auto, "a.test", broken()).await, "http: no token");
        assert_eq!(choose(Http, "a.test", Some(Ok(true))).await, "http");
        assert_eq!(choose(Dns, "a.test", broken()).await, "no token");
        let refused = choose(Auto, "*.a.test", broken()).await;
        assert!(refused.contains("only be proven with DNS"), "{refused}");
        assert_eq!(choose(Auto, "*.a.test", Some(Ok(true))).await, "dns");
    }

    #[test]
    fn waits_as_long_as_the_authority_says() {
        let after = |time: &str| {
            retry_after(&format!(
                "API error: too many certificates (5) already issued, retry after {time}: see x"
            ))
        };
        assert!(after("2099-12-31 23:28:38 UTC").is_some_and(|wait| wait > LONGEST_RETRY));
        assert_eq!(after("2020-01-01 00:00:00 UTC"), None);
        assert_eq!(after("soon"), None);
        assert_eq!(retry_after("timed out"), None);
    }
}
