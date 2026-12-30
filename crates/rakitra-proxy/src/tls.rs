// SPDX-License-Identifier: AGPL-3.0-only
//! Certificates, and choosing one by the name the client asks for (SNI).

use std::any::Any;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use openssl::asn1::Asn1Time;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{NameType, SslVersion};
use openssl::x509::X509;
use pingora::listeners::TlsAccept;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::Result;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext;
use rakitra_rules::TlsVersion;

use crate::gateway::Gateway;

pub(crate) struct Certificate {
    /// The certificate itself, followed by its intermediates.
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl Certificate {
    pub fn from_pem(chain: &[u8], key: &[u8]) -> Result<Self, String> {
        let invalid = |error: ErrorStack| error.to_string();
        let chain = X509::stack_from_pem(chain).map_err(invalid)?;
        let key = PKey::private_key_from_pem_callback(key, |_| Ok(0))
            .map_err(|_| "the private key cannot be read, or it has a passphrase".to_owned())?;
        let Some(certificate) = chain.first() else {
            return Err("the certificate is empty".into());
        };
        if !certificate.public_key().map_err(invalid)?.public_eq(&key) {
            return Err("the private key does not match this certificate".into());
        }
        Ok(Self { chain, key })
    }

    pub fn from_files(chain: &Path, key: &Path) -> Result<Self, String> {
        let read = |path: &Path| {
            std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
        };
        Self::from_pem(&read(chain)?, &read(key)?)
    }

    /// Whole days until it expires, negative when it already has.
    pub fn days_left(&self) -> i32 {
        self.seconds_between(false).div_euclid(86_400)
    }

    /// Whether less than a third of its lifetime is left, which works for any lifetime.
    pub fn is_due(&self) -> bool {
        self.seconds_between(false).saturating_mul(3) < self.seconds_between(true)
    }

    /// Seconds from now, or from the start of validity, until the end of validity.
    fn seconds_between(&self, from_start: bool) -> i32 {
        let Some(certificate) = self.chain.first() else {
            return 0;
        };
        let difference = if from_start {
            certificate.not_before().diff(certificate.not_after())
        } else {
            Asn1Time::days_from_now(0).and_then(|now| now.diff(certificate.not_after()))
        };
        difference.map_or(0, |time| {
            time.days.saturating_mul(86_400).saturating_add(time.secs)
        })
    }

    pub fn fingerprint(&self) -> String {
        self.chain
            .first()
            .and_then(|certificate| certificate.digest(MessageDigest::sha256()).ok())
            .map(|digest| digest.iter().map(|byte| format!("{byte:02x}")).collect())
            .unwrap_or_default()
    }

    /// Whether clients will accept it for a domain, including through a wildcard, or an address.
    pub fn covers(&self, domain: &str) -> bool {
        let names = self
            .chain
            .first()
            .and_then(|certificate| certificate.subject_alt_names());
        if let Ok(ip) = domain.parse::<IpAddr>() {
            let ip = match ip {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            return names
                .is_some_and(|names| names.iter().any(|name| name.ipaddress() == Some(&ip)));
        }
        names.is_some_and(|names| {
            names.iter().filter_map(|name| name.dnsname()).any(|name| {
                name.eq_ignore_ascii_case(domain)
                    || name.strip_prefix("*.").is_some_and(|parent| {
                        domain
                            .split_once('.')
                            .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(parent))
                    })
            })
        })
    }

    fn apply(&self, ssl: &mut TlsRef) -> Result<(), ErrorStack> {
        let mut chain = self.chain.iter();
        if let Some(certificate) = chain.next() {
            ext::ssl_use_certificate(ssl, certificate)?;
        }
        ext::ssl_use_private_key(ssl, &self.key)?;
        chain.try_for_each(|certificate| ext::ssl_add_chain_cert(ssl, certificate))
    }
}

/// What people want to know before they use a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub days_left: i32,
    /// SHA-256.
    pub fingerprint: String,
    /// Domains that clients will not accept it for.
    pub uncovered: Vec<String>,
}

/// Checks a certificate and its key, both PEM, for some domains.
pub fn check_certificate(
    chain: &[u8],
    key: &[u8],
    domains: &[String],
) -> Result<CertificateInfo, String> {
    let certificate = Certificate::from_pem(chain, key)?;
    let uncovered = domains.iter().filter(|name| !certificate.covers(name));
    Ok(CertificateInfo {
        days_left: certificate.days_left(),
        fingerprint: certificate.fingerprint(),
        uncovered: uncovered.cloned().collect(),
    })
}

/// Name the client asked for during the handshake.
pub(crate) struct ServerName(pub Option<String>);

#[async_trait]
impl TlsAccept for Gateway {
    /// Without a certificate the handshake fails, so names that are not configured learn nothing.
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let state = self.state();
        let name = ssl.servername(NameType::HOST_NAME);
        if name.is_some_and(|name| state.snapshot.panel(name).is_some()) {
            if let Some(certificate) = self.panel_certificate()
                && let Err(error) = certificate.apply(ssl)
            {
                tracing::error!(target: "rakitra_waf::tls", %error,
                    "certificate of the panel cannot be used");
            }
            return;
        }
        let Some(app) = ssl
            .servername(NameType::HOST_NAME)
            .and_then(|name| state.snapshot.find(name))
            .and_then(|index| state.app(index))
        else {
            return;
        };
        let requires_1_3 = app
            .config
            .tls
            .as_ref()
            .is_some_and(|tls| tls.min_version == TlsVersion::V1_3);
        if requires_1_3 && ssl.version2() != Some(SslVersion::TLS1_3) {
            return;
        }
        if let Some(certificate) = app.runtime.certificate.load_full()
            && let Err(error) = certificate.apply(ssl)
        {
            tracing::error!(target: "rakitra_waf::tls", app = app.config.name, %error,
                "certificate cannot be used");
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let name = ssl.servername(NameType::HOST_NAME).map(str::to_owned);
        Some(Arc::new(ServerName(name)))
    }
}

pub(crate) fn settings(gateway: Gateway) -> Result<TlsSettings> {
    let mut settings = TlsSettings::with_callbacks(Box::new(gateway))?;
    settings.enable_h2();
    Ok(settings)
}
