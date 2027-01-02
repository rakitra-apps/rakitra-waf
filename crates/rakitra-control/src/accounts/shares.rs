// SPDX-License-Identifier: AGPL-3.0-only
//! Links with which someone without an account can watch the traffic. Each works on one device,
//! until it expires. A code of the admin who made it starts the same time again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use rakitra_client::{
    CreatedShare, Done, LiveTraffic, NewShare, Share, ShareAddresses, ShareDevice, SharedTraffic,
    Shares,
};

use super::{Accounts, Key, Outcome, Role, invalid, seconds, secret, wait};
use crate::access::{Caller, Who};
use crate::manager::Refusal;
use crate::store::{self, HOUR, StoredShare, now};

const MOST_HOURS: u32 = 7 * 24;
/// Makes links easy to find when they end up in a public place.
const PREFIX: &str = "rws_";
/// Answers for one link in a second, for all tabs together.
const ANSWERS: u32 = 3;
const WRONG_CODE: &str = "wrong or already used code. Wait for the next one and try again";

/// How often each link was asked in the present second.
#[derive(Default)]
pub(super) struct Pace(Mutex<HashMap<String, (Instant, u32)>>);

impl Pace {
    fn allow(&self, id: &str) -> bool {
        let second = Duration::from_secs(1);
        let mut asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        asked.retain(|_, (start, _)| start.elapsed() < second);
        let (_, count) = asked.entry(id.into()).or_insert((Instant::now(), 0));
        *count += 1;
        *count <= ANSWERS
    }
}

/// Why a link was not renewed.
pub(crate) struct NotRenewed {
    pub refusal: Refusal,
    /// Whose code was expected, when one was compared.
    pub creator: Option<String>,
}

impl<E: Into<Refusal>> From<E> for NotRenewed {
    fn from(error: E) -> Self {
        Self {
            refusal: error.into(),
            creator: None,
        }
    }
}

fn hex(text: &str) -> String {
    let hash = secret::hash(text);
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The same answer for links that never existed, so that nobody learns which ones did.
fn gone() -> Refusal {
    Refusal::NotFound("this link does not work anymore".into())
}

fn name_of(addresses: ShareAddresses) -> &'static str {
    match addresses {
        ShareAddresses::Hidden => "hidden",
        ShareAddresses::Masked => "masked",
        ShareAddresses::Full => "full",
    }
}

fn addresses(share: &StoredShare) -> ShareAddresses {
    match &*share.addresses {
        "full" => ShareAddresses::Full,
        "masked" => ShareAddresses::Masked,
        _ => ShareAddresses::Hidden,
    }
}

/// Only the network, without the part that leads to one visitor.
fn shorten(address: &str) -> Option<String> {
    Some(match address.parse().ok()? {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            format!("{a}.{b}.{c}.x")
        }
        IpAddr::V6(ip) => {
            let [a, b, c, ..] = ip.segments();
            format!("{a:x}:{b:x}:{c:x}::x")
        }
    })
}

/// Leaves out what someone with this link must not see.
fn limit(mut traffic: LiveTraffic, addresses: ShareAddresses) -> LiveTraffic {
    for request in &mut traffic.requests {
        request.event = None;
        request.client = match addresses {
            ShareAddresses::Hidden => None,
            ShareAddresses::Masked => request.client.as_deref().and_then(shorten),
            ShareAddresses::Full => request.client.take(),
        };
    }
    traffic
}

fn is_admin(user: &store::User) -> bool {
    user.role == Role::Admin.name() && !user.disabled && user.password.is_some()
}

fn describe(share: StoredShare, users: &[store::User]) -> Share {
    let creator = users.iter().find(|user| user.id == share.creator);
    let state = if !creator.is_some_and(is_admin) {
        "stopped"
    } else if share.expires <= now() {
        "expired"
    } else {
        "active"
    };
    Share {
        creator: creator.map(|user| user.email.clone()).unwrap_or_default(),
        addresses: addresses(&share),
        state: state.into(),
        device: share.device.map(|_| ShareDevice {
            name: share.device_name.unwrap_or_default(),
            address: share.device_address.unwrap_or_default(),
            seen: share.seen.unwrap_or_default(),
        }),
        id: share.id,
        apps: share.apps,
        hours: share.hours,
        created: share.created,
        expires: share.expires,
    }
}

impl Accounts {
    pub async fn shares(&self) -> Outcome<Shares> {
        let store = self.store()?;
        let users = store.users().await?;
        let shares = store.shares().await?.into_iter();
        Ok(Shares {
            settings: self.manager.live_settings().await,
            urls: self.manager.panel_urls().await,
            shares: shares.map(|share| describe(share, &users)).collect(),
        })
    }

    pub async fn add_share(&self, caller: &Caller, new: &NewShare) -> Outcome<CreatedShare> {
        // Two at the same time must not exceed the limit.
        let _changes = self.changes.lock().await;
        let settings = self.manager.live_settings().await;
        if !settings.enabled || !settings.sharing {
            return invalid(
                "sharing is off. Turn on live_traffic.enabled and live_traffic.sharing",
            );
        }
        if !(1..=MOST_HOURS).contains(&new.hours) {
            return invalid(format!(
                "a link can work for 1 to {MOST_HOURS} hours (7 days)"
            ));
        }
        self.known_apps(&new.apps)?;
        let store = self.store()?;
        let most = usize::try_from(settings.max_links).unwrap_or(usize::MAX);
        let existing = store.shares().await?.len();
        if existing >= most {
            return invalid(format!(
                "there are already {existing} links, and live_traffic.max_links is {most}. Withdraw one first"
            ));
        }
        let users = store.users().await?;
        let email = new.email.as_deref().unwrap_or_default().trim();
        let email = email.to_lowercase();
        let user = users.iter().find(|user| match caller.who {
            Who::User { id, .. } => user.id == id,
            Who::Local => user.email == email,
            Who::Nobody | Who::Token { .. } => false,
        });
        let Some(user) = user.filter(|user| is_admin(user)) else {
            return invalid("name an active admin, whose authenticator the code is from");
        };
        if !self.check_code(user, Key::User(user.id), &new.code).await? {
            return invalid(WRONG_CODE);
        }
        let (token, _) = secret::new_secret(PREFIX)?;
        let mut apps = new.apps.clone();
        apps.sort();
        apps.dedup();
        let share = StoredShare {
            id: secret::new_id()?,
            hash: hex(&token),
            creator: user.id,
            apps,
            addresses: name_of(new.addresses).into(),
            hours: new.hours,
            created: now(),
            expires: now() + i64::from(new.hours) * HOUR,
            ..StoredShare::default()
        };
        store.add_share(&share).await?;
        Ok(CreatedShare {
            path: format!("/live#{token}"),
            urls: self.manager.panel_urls().await,
            share: describe(share, &users),
        })
    }

    /// Only codes of the authenticator. Nobody should type a recovery code on a shared page.
    async fn check_code(&self, user: &store::User, key: Key, code: &str) -> Outcome<bool> {
        self.throttle.attempt(&key, Instant::now()).map_err(wait)?;
        let Some(known) = &user.secret else {
            return Ok(false);
        };
        let Some(period) = secret::check_code(known, code, seconds())? else {
            return Ok(false);
        };
        let right = self.store()?.use_code(user.id, period).await?;
        if right {
            self.throttle.succeeded(&key);
        }
        Ok(right)
    }

    pub async fn release_share(&self, id: &str) -> Outcome<Done> {
        if !self.store()?.release_share(id).await? {
            return Err(Refusal::NotFound("there is no such link".into()));
        }
        Ok(Done {
            message: "The link can now be opened on another device.".into(),
        })
    }

    pub async fn revoke_share(&self, id: &str) -> Outcome<Done> {
        if !self.store()?.delete_share(id).await? {
            return Err(Refusal::NotFound("there is no such link".into()));
        }
        Ok(Done {
            message: "The link was withdrawn.".into(),
        })
    }

    /// A link that works, or only has to be renewed, and the admin who made it.
    async fn find_share(&self, token: &str) -> Outcome<(StoredShare, store::User)> {
        let settings = self.manager.live_settings().await;
        if !settings.enabled || !settings.sharing {
            return Err(gone());
        }
        let store = self.store()?;
        let share = store.share(&hex(token.trim())).await?.ok_or_else(gone)?;
        let users = store.users().await?;
        let creator = users.into_iter().find(|user| user.id == share.creator);
        let creator = creator.filter(is_admin).ok_or_else(gone)?;
        Ok((share, creator))
    }

    /// Name of the cookie by which the device of a link is recognized.
    pub async fn share_id(&self, token: &str) -> Outcome<String> {
        Ok(self.find_share(token).await?.0.id)
    }

    /// Makes this the only device that can use the link, and returns the secret for its cookie.
    pub async fn claim_share(&self, token: &str, name: &str, address: &str) -> Outcome<String> {
        let (share, _) = self.find_share(token).await?;
        let (device, _) = secret::new_secret("")?;
        let store = self.store()?;
        if !store
            .claim_share(&share.id, &hex(&device), name, address)
            .await?
        {
            return Err(Refusal::Forbidden(
                "this link is already used on another device".into(),
            ));
        }
        Ok(device)
    }

    pub async fn watch_share(
        &self,
        token: &str,
        device: Option<&str>,
        after: Option<i64>,
        address: &str,
    ) -> Outcome<SharedTraffic> {
        let (share, _) = self.find_share(token).await?;
        let answer = |state: &str| SharedTraffic {
            state: state.into(),
            expires: None,
            hours: None,
            traffic: None,
        };
        if !self.pace.allow(&share.id) {
            return Err(Refusal::Throttled("this link is open too often".into()));
        }
        match &share.device {
            None => return Ok(answer("new")),
            Some(known) if device.map(hex).as_ref() != Some(known) => return Ok(answer("other")),
            Some(_) => {}
        }
        let known = SharedTraffic {
            expires: Some(share.expires),
            hours: Some(share.hours),
            ..answer("expired")
        };
        if share.expires <= now() {
            return Ok(known);
        }
        self.store()?.share_seen(&share, address).await?;
        let chosen = |app: &str| share.apps.is_empty() || share.apps.iter().any(|one| one == app);
        let traffic = self.manager.traffic(after, chosen);
        Ok(SharedTraffic {
            state: "active".into(),
            traffic: Some(limit(traffic, addresses(&share))),
            ..known
        })
    }

    /// Starts the same time again. Returns who made the link.
    pub async fn renew_share(
        &self,
        token: &str,
        device: Option<&str>,
        code: &str,
    ) -> Result<(String, String), NotRenewed> {
        let (share, creator) = self.find_share(token).await?;
        // Only the device that has it may try codes.
        if share.device.is_none() || device.map(hex) != share.device {
            let refusal = Refusal::Forbidden("this link is already used on another device".into());
            return Err(refusal.into());
        }
        if share.expires > now() {
            return Err(Refusal::Invalid("this link still works".into()).into());
        }
        // Counted for the link, so that nobody can keep the admin from signing in.
        let key = Key::Share(share.id.clone());
        if !self.check_code(&creator, key, code).await? {
            return Err(NotRenewed {
                refusal: Refusal::Invalid(WRONG_CODE.into()),
                creator: Some(creator.email),
            });
        }
        let expires = now() + i64::from(share.hours) * HOUR;
        if !self.store()?.renew_share(&share, expires).await? {
            return Err(gone().into());
        }
        Ok((share.id, creator.email))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortened_addresses_only_name_the_network() {
        assert_eq!(shorten("203.0.113.7").unwrap(), "203.0.113.x");
        assert_eq!(shorten("2001:db8:1:2:3:4:5:6").unwrap(), "2001:db8:1::x");
        assert_eq!(shorten("nonsense"), None);
    }

    #[test]
    fn one_link_cannot_be_asked_all_the_time() {
        let pace = Pace::default();
        let allowed = (0..10).filter(|_| pace.allow("a")).count();
        assert_eq!(allowed, 3);
        assert!(pace.allow("b"));
    }
}
