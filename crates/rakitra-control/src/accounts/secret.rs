// SPDX-License-Identifier: AGPL-3.0-only
//! Passwords, codes and random secrets.

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use qrcode::{Color, EcLevel, QrCode};
use rakitra_client::Authenticator;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;
use totp_rs::{Builder, Secret, Totp};

use crate::manager::Refusal;
use crate::store::Hash;

const ISSUER: &str = "Rakitra WAF";
const PERIOD: u64 = 30;
const MIN_PASSWORD: usize = 12;
/// Letters and digits that are hard to confuse. 32 of them, so that a byte has no bias.
const ALPHABET: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz023456789";

/// Checking a password takes 19 MB and tens of milliseconds, so only a few at a time.
static HASHING: Semaphore = Semaphore::const_new(2);

fn unavailable(error: impl std::fmt::Display) -> Refusal {
    Refusal::Unavailable(format!("authentication failed: {error}"))
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], Refusal> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(unavailable)?;
    Ok(bytes)
}

pub(crate) fn hash(text: &str) -> Hash {
    Sha256::digest(text.as_bytes()).into()
}

/// A secret of 256 bits, and the hash to recognise it by.
pub(crate) fn new_secret(prefix: &str) -> Result<(String, Hash), Refusal> {
    let mut text = prefix.to_owned();
    for byte in random::<32>()? {
        text.push_str(&format!("{byte:02x}"));
    }
    let hash = hash(&text);
    Ok((text, hash))
}

/// Names something without saying how many there are.
pub(crate) fn new_id() -> Result<String, Refusal> {
    let bytes = random::<16>()?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Codes of 80 bits, such as `k3md-...`.
pub(super) fn recovery_codes() -> Result<Vec<String>, Refusal> {
    let code = |_| {
        let bytes = random::<16>()?;
        let letters = bytes.map(|byte| char::from(ALPHABET[usize::from(byte % 32)]));
        let groups = letters.chunks(4).map(|group| group.iter().collect());
        Ok(groups.collect::<Vec<String>>().join("-"))
    };
    (0..10).map(code).collect()
}

pub(super) fn hash_recovery_code(code: &str) -> Hash {
    let letters = code.chars().filter(char::is_ascii_alphanumeric);
    hash(&letters.collect::<String>().to_ascii_lowercase())
}

pub(super) fn check_strength(password: &str, email: &str, name: &str) -> Result<(), Refusal> {
    let invalid = |text: &str| Err(Refusal::Invalid(text.into()));
    if password.chars().count() < MIN_PASSWORD {
        return invalid("the password needs at least 12 characters");
    }
    if password.len() > 256 {
        return invalid("the password can be at most 256 bytes");
    }
    let lower = password.to_lowercase();
    let mut different: Vec<char> = lower.chars().collect();
    different.sort_unstable();
    different.dedup();
    if different.len() < 6 {
        return invalid("the password is too repetitive");
    }
    let email = email.split('@').next().unwrap_or_default();
    let personal = name
        .split_whitespace()
        .chain([email, "rakitra", "password"]);
    for word in personal.filter(|word| word.len() >= 4) {
        let rest = lower.replace(&word.to_lowercase(), "");
        if rest.chars().count() + 4 <= lower.chars().count() && rest.chars().count() < 8 {
            return invalid("the password is too close to your name, email, or a common word");
        }
    }
    Ok(())
}

/// Hashes with Argon2id.
pub(crate) async fn hash_password(password: String) -> Result<String, Refusal> {
    let _one = HASHING.acquire().await.map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let hash = Argon2::default().hash_password(password.as_bytes());
        hash.map(|hash| hash.to_string())
    })
    .await
    .map_err(unavailable)?
    .map_err(unavailable)
}

/// Takes the same time when there is no such user.
pub(super) async fn check_password(
    password: String,
    stored: Option<String>,
) -> Result<bool, Refusal> {
    // The hash of a random password that nobody knows, with the parameters used above.
    static NOBODY: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    let nobody = NOBODY
        .get_or_try_init(async || hash_password(new_secret("")?.0).await)
        .await?;
    let known = stored.is_some();
    let stored = stored.unwrap_or_else(|| nobody.clone());
    let _one = HASHING.acquire().await.map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let hash = PasswordHash::new(&stored).map_err(unavailable)?;
        let matches = Argon2::default().verify_password(password.as_bytes(), &hash);
        Ok(matches.is_ok() && known)
    })
    .await
    .map_err(unavailable)?
}

pub(super) fn totp(secret: &[u8]) -> Result<Totp, Refusal> {
    Builder::new()
        .with_secret(secret)
        .with_step_duration(PERIOD)
        .build()
        .map_err(unavailable)
}

/// The period a code belongs to, if it is right. The one before and after are accepted too.
pub(super) fn check_code(secret: &[u8], code: &str, seconds: u64) -> Result<Option<i64>, Refusal> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    let period = totp(secret)?.check(&digits, seconds);
    Ok(period.and_then(|period| i64::try_from(period).ok()))
}

pub(super) fn authenticator(secret: &[u8], email: &str) -> Result<Authenticator, Refusal> {
    let encoded = Secret::from(secret).to_base32();
    let uri = format!(
        "otpauth://totp/{issuer}:{account}?secret={encoded}&issuer={issuer}",
        issuer = escape(ISSUER),
        account = escape(email),
    );
    // A screen has no scratches, and fewer squares are easier to show and to scan.
    let code = QrCode::with_error_correction_level(&uri, EcLevel::L).map_err(unavailable)?;
    let width = code.width();
    let qr = code
        .into_colors()
        .chunks(width)
        .map(|row| {
            let modules = row.iter().map(|color| match color {
                Color::Dark => '1',
                Color::Light => '0',
            });
            modules.collect()
        })
        .collect();
    Ok(Authenticator {
        secret: encoded,
        uri,
        qr,
    })
}

fn escape(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-._~@".contains(&byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_totp_standard() {
        // RFC 6238, appendix B, with the last six digits.
        let secret = b"12345678901234567890";
        assert_eq!(check_code(secret, "287082", 59).unwrap(), Some(1));
        assert_eq!(
            check_code(secret, "081 804", 1_111_111_109).unwrap(),
            Some(37_037_036)
        );
        // One period later it still works, two periods later it does not.
        assert_eq!(check_code(secret, "287082", 89).unwrap(), Some(1));
        assert_eq!(check_code(secret, "287082", 120).unwrap(), None);
        for wrong in ["", "28708", "2870820", "abcdef", "+87082"] {
            assert_eq!(check_code(secret, wrong, 59).unwrap(), None, "{wrong}");
        }
    }

    #[test]
    fn describes_the_authenticator() {
        let shown = authenticator(b"12345678901234567890", "ana+x@shop.test").unwrap();
        assert_eq!(shown.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            shown.uri,
            "otpauth://totp/Rakitra%20WAF:ana%2Bx@shop.test\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Rakitra%20WAF"
        );
        assert!(shown.qr.iter().all(|row| row.len() == shown.qr.len()));
        // The corner of every QR code.
        assert!(shown.qr[0].starts_with("11111110"));
    }

    #[test]
    fn refuses_weak_passwords() {
        let check = |password: &str| check_strength(password, "ana.walker@shop.test", "Ana Walker");
        for weak in [
            "short",
            "aaaaaaaaaaaaaaaa",
            "abababababababab",
            "ana.walker123",
            "password12345",
        ] {
            assert!(check(weak).is_err(), "{weak}");
        }
        for fine in [
            "correct horse battery",
            "x9!mQ2#vL7pZ",
            "walker likes to eat soup",
        ] {
            assert!(check(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn recovery_codes_can_be_typed_carelessly() {
        let codes = recovery_codes().unwrap();
        assert_eq!(codes.len(), 10);
        let careless = codes[0].to_uppercase().replace('-', " ");
        assert_eq!(hash_recovery_code(&codes[0]), hash_recovery_code(&careless));
        assert_ne!(hash_recovery_code(&codes[0]), hash_recovery_code(&codes[1]));
    }

    #[tokio::test]
    async fn checks_passwords() {
        let stored = hash_password("correct horse battery".into()).await.unwrap();
        assert!(
            stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{stored}"
        );
        let check = |password: &str, stored: Option<&String>| {
            check_password(password.into(), stored.cloned())
        };
        assert!(check("correct horse battery", Some(&stored)).await.unwrap());
        assert!(!check("correct horse batterY", Some(&stored)).await.unwrap());
        assert!(!check("correct horse battery", None).await.unwrap());
    }
}
