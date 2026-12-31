// SPDX-License-Identifier: AGPL-3.0-only
//! Certificates, and choosing one by the name the client asks for (SNI).

use std::any::Any;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{NameType, SslVersion};
use openssl::stack::Stack;
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, SubjectAlternativeName};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509NameBuilder, X509StoreContext};
use pingora::listeners::TlsAccept;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::Result;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext;
use rakitra_rules::TlsVersion;

use crate::gateway::Gateway;

/// People compare the fingerprint of the panel's own certificate once, so it stays for long.
const DAYS: u32 = 3650;

/// For applications whose certificate has not been issued yet. A CDN that only talks HTTPS to the
/// server could otherwise not pass on the check of the issuer, and there would never be one.
static TEMPORARY: LazyLock<Option<Certificate>> = LazyLock::new(|| {
    let pem = self_signed(&["temporary.invalid".into()]).ok()?;
    Certificate::from_pem(&pem, &pem).ok()
});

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

/// Who will accept a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// An authority that this server knows made it.
    Known,
    /// Only Cloudflare itself accepts it, not browsers.
    Cloudflare,
    Unknown,
}

/// Looks for the authority of a certificate among those that this server knows. `None` when that
/// cannot be told.
pub fn trust(chain: &[u8]) -> Option<Trust> {
    let chain = X509::stack_from_pem(chain).ok()?;
    let certificate = chain.first()?;
    let issuer = certificate.issuer_name().entries();
    let mut issuer = issuer.map(|entry| String::from_utf8_lossy(entry.data().as_slice()));
    if issuer.any(|part| part.to_ascii_lowercase().contains("cloudflare origin")) {
        return Some(Trust::Cloudflare);
    }
    let known = std::fs::read(rakitra_rules::system_authorities()?).ok()?;
    let check = || {
        let mut store = X509StoreBuilder::new()?;
        for authority in X509::stack_from_pem(&known)? {
            // The same one may be in the file twice.
            let _ = store.add_cert(authority);
        }
        let mut others = Stack::new()?;
        for other in chain.iter().skip(1) {
            others.push(other.clone())?;
        }
        X509StoreContext::new()?.init(&store.build(), certificate, &others, |context| {
            context.verify_cert()
        })
    };
    let trusted = check().ok()?;
    Some(if trusted {
        Trust::Known
    } else {
        Trust::Unknown
    })
}

/// A certificate that nobody has confirmed, and its key, both PEM in one text.
pub fn self_signed(names: &[String]) -> Result<Vec<u8>, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "Rakitra WAF")?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*serial.to_asn1_integer()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*Asn1Time::days_from_now(0)?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(DAYS)?)?;
    let mut alternatives = SubjectAlternativeName::new();
    for name in names {
        if name.parse::<IpAddr>().is_ok() {
            alternatives.ip(name);
        } else {
            alternatives.dns(name);
        }
    }
    let alternatives = alternatives.build(&builder.x509v3_context(None, None))?;
    builder.append_extension(alternatives)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    builder.sign(&key, MessageDigest::sha256())?;
    let mut pem = builder.build().to_pem()?;
    pem.extend(key.private_key_to_pem_pkcs8()?);
    Ok(pem)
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
        let issued = app.runtime.certificate.load_full();
        let waiting = || {
            let acme = app.config.tls.as_ref().is_some_and(|tls| tls.acme);
            TEMPORARY.as_ref().filter(|_| acme)
        };
        if let Some(certificate) = issued.as_deref().or_else(waiting)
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
