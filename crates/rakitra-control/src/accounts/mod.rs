// SPDX-License-Identifier: AGPL-3.0-only
//! Accounts, sessions and tokens (SC-01, SC-02, OP-05).

mod secret;
mod shares;

pub(crate) use secret::hash_password;
#[cfg(test)]
pub(crate) mod tests;
mod throttle;

use std::collections::HashMap;
use std::sync::{Arc, Mutex as SyncMutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rakitra_client::{
    ApiToken, Authenticator, Confirmation, CreatedToken, Done, Enrolled, Enrollment, Invitation,
    Invited, Login, NewInvitation, NewToken, PasswordChange, RoleChange, Setup, Ticket, User,
    Verification,
};
use tokio::sync::Mutex;

use crate::access::{Caller, Role, Scope, Who};
use crate::manager::{Manager, Refusal};
use crate::store::{self, Account, DAY, Hash, Store, now};
use throttle::{Key, Throttle};

pub(crate) use secret::{hash, new_id, new_secret};

const INVITATION: i64 = DAY;
const TICKET: Duration = Duration::from_secs(5 * 60);
const MAX_TICKETS: usize = 1000;
const MAX_TOKEN_DAYS: u32 = 365;
/// Makes tokens easy to find when they end up in a public place.
const TOKEN_PREFIX: &str = "rkt_";
const WRONG: &str = "wrong email, password, or code";

type Outcome<T> = Result<T, Refusal>;

pub(crate) struct Accounts {
    manager: Arc<Manager>,
    throttle: Throttle,
    pace: shares::Pace,
    tickets: SyncMutex<HashMap<Hash, (i64, Instant)>>,
    /// Held during changes to users, so that the last administrator cannot disappear when two
    /// changes happen at the same time.
    changes: Mutex<()>,
}

/// Someone who proved who they are, with the secret for their cookie.
pub(crate) struct Session {
    pub email: String,
    pub secret: String,
}

/// Why logging in failed.
pub(crate) struct Failed {
    pub refusal: Refusal,
    /// The address of an existing account.
    pub known: Option<String>,
}

impl From<Refusal> for Failed {
    fn from(refusal: Refusal) -> Self {
        Self {
            refusal,
            known: None,
        }
    }
}

impl From<store::StoreError> for Failed {
    fn from(error: store::StoreError) -> Self {
        Refusal::from(error).into()
    }
}

fn invalid<T>(text: impl Into<String>) -> Outcome<T> {
    Err(Refusal::Invalid(text.into()))
}

fn wait(time: Duration) -> Refusal {
    let minutes = time.as_secs().div_ceil(60);
    Refusal::Throttled(format!("too many attempts, try again in {minutes} minutes"))
}

impl Accounts {
    pub fn new(manager: Arc<Manager>) -> Self {
        Self {
            manager,
            throttle: Throttle::default(),
            pace: shares::Pace::default(),
            tickets: SyncMutex::default(),
            changes: Mutex::default(),
        }
    }

    fn store(&self) -> Outcome<&Store> {
        self.manager.store()
    }

    // Invitations

    pub async fn setup(&self) -> Outcome<Setup> {
        Ok(Setup {
            needed: !self.store()?.has_users().await?,
        })
    }

    /// Without an email address, it is for the first administrator.
    pub async fn invite(&self, new: &NewInvitation) -> Outcome<Invited> {
        let _changes = self.changes.lock().await;
        let store = self.store()?;
        let first = !store.has_users().await?;
        let email = new.email.as_deref().map(check_email).transpose()?;
        let name = new.name.as_deref().map(check_name).transpose()?;
        let role = if first {
            Some(Role::Admin)
        } else {
            Role::parse(&new.role)
        };
        let Some(role) = role else {
            return invalid("the role must be viewer, operator, or admin");
        };
        if email.is_none() && !first {
            return invalid("enter the email of the person you are inviting");
        }
        if let Some(email) = &email
            && store.users().await?.iter().any(|user| user.email == *email)
        {
            return invalid(format!("{email} already has an account"));
        }
        let apps = self.check_apps(role, new.apps.clone(), &[])?;
        self.add_invitation(store::Invitation {
            email,
            name,
            role: role.name().into(),
            apps,
            ..store::Invitation::default()
        })
        .await
    }

    async fn add_invitation(&self, mut new: store::Invitation) -> Outcome<Invited> {
        let (token, hash) = secret::new_secret("")?;
        new.expires = now() + INVITATION;
        self.store()?.invite(&new, &hash).await?;
        Ok(Invited {
            token,
            expires: new.expires,
        })
    }

    async fn invitation(&self, token: &str) -> Outcome<store::Invitation> {
        let found = self.store()?.invitation(&hash(token.trim())).await?;
        found.ok_or_else(|| {
            Refusal::NotFound("the token is not valid: wrong, already used, or expired".into())
        })
    }

    pub async fn open_invitation(&self, token: &str) -> Outcome<Invitation> {
        let found = self.invitation(token).await?;
        // What the first administrator typed before can still be corrected.
        let chosen = self.store()?.has_users().await?;
        Ok(Invitation {
            email: found.email.filter(|_| chosen),
            name: found.name.filter(|_| chosen),
            role: found.role,
            expires: found.expires,
        })
    }

    /// Chooses a password, and returns an authenticator that still has to be confirmed.
    pub async fn enroll(&self, new: &Enrollment) -> Outcome<Authenticator> {
        let invitation = self.invitation(&new.token).await?;
        let store = self.store()?;
        let email = match &invitation.email {
            Some(email) if store.has_users().await? => email.clone(),
            _ => check_email(&new.email)?,
        };
        let name = check_name(&new.name)?;
        secret::check_strength(&new.password, &email, &name)?;
        let password = secret::hash_password(new.password.clone()).await?;
        let key = secret::random::<20>()?;
        store
            .enroll(invitation.id, &email, &name, &password, &key)
            .await?;
        secret::authenticator(&key, &email)
    }

    /// Creates the account, once a code shows that the authenticator works.
    pub async fn confirm(&self, confirmation: &Confirmation) -> Outcome<(i64, Enrolled)> {
        let _changes = self.changes.lock().await;
        let invitation = self.invitation(&confirmation.token).await?;
        let (Some(email), Some(name), Some(password), Some(key)) = (
            &invitation.email,
            &invitation.name,
            &invitation.password,
            &invitation.secret,
        ) else {
            return invalid("choose a password first");
        };
        // Guessing is useless: whoever has the token was also shown the secret.
        let Some(period) = secret::check_code(key, &confirmation.code, seconds())? else {
            return invalid(
                "wrong code. Check the clock on the server and your phone, then try the next code",
            );
        };
        let recovery_codes = secret::recovery_codes()?;
        let hashes: Vec<Hash> = recovery_codes
            .iter()
            .map(|code| secret::hash_recovery_code(code))
            .collect();
        let account = Account {
            email,
            name,
            role: &invitation.role,
            apps: &invitation.apps,
            password,
            secret: key,
            last_code: period,
            recovery_codes: &hashes,
        };
        let Some(id) = self.store()?.accept(&invitation, &account).await? else {
            return Err(Refusal::NotFound("the token was already used".into()));
        };
        self.throttle.succeeded(&Key::User(id));
        Ok((
            id,
            Enrolled {
                email: email.clone(),
                recovery_codes,
            },
        ))
    }

    // Logging in

    /// Checks the password. The code follows in [`Accounts::verify`].
    pub async fn login(&self, login: &Login) -> Result<Ticket, Failed> {
        let store = self.store()?;
        let email = login.email.trim().to_lowercase();
        let users = store.users().await?;
        let user = users.into_iter().find(|user| user.email == email);
        let key = match &user {
            Some(user) => Key::User(user.id),
            None => Key::Unknown(email.chars().take(254).collect()),
        };
        self.throttle.attempt(&key, Instant::now()).map_err(wait)?;
        if login.password.len() > 256 {
            return Err(Refusal::Unauthenticated(WRONG.into()).into());
        }
        let stored = user
            .as_ref()
            .filter(|user| !user.disabled)
            .and_then(|user| user.password.clone());
        let right = secret::check_password(login.password.clone(), stored).await?;
        let Some(user) = user else {
            return Err(Refusal::Unauthenticated(WRONG.into()).into());
        };
        if !right {
            return Err(Failed {
                refusal: Refusal::Unauthenticated(WRONG.into()),
                known: Some(user.email),
            });
        }
        let (ticket, hash) = secret::new_secret("")?;
        let mut tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        tickets.retain(|_, (_, created)| created.elapsed() < TICKET);
        if tickets.len() >= MAX_TICKETS {
            return Err(Refusal::Throttled("too many sign-ins, try again later".into()).into());
        }
        tickets.insert(hash, (user.id, Instant::now()));
        Ok(Ticket { ticket })
    }

    /// Checks the code and starts a session.
    pub async fn verify(&self, verification: &Verification) -> Result<Session, Failed> {
        let ticket = hash(&verification.ticket);
        let found = {
            let tickets = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
            tickets.get(&ticket).copied()
        };
        let Some((id, _)) = found.filter(|(_, created)| created.elapsed() < TICKET) else {
            return Err(Refusal::Unauthenticated("time ran out, start over".into()).into());
        };
        let user = self.user(id).await?;
        let key = Key::User(id);
        self.throttle.attempt(&key, Instant::now()).map_err(wait)?;
        let store = self.store()?;
        // They may have changed since the password was checked.
        let secret = user.secret.as_ref().filter(|_| !user.disabled);
        let right = match secret {
            None => false,
            Some(secret) => match secret::check_code(secret, &verification.code, seconds())? {
                Some(period) => store.use_code(id, period).await?,
                None => {
                    let code = secret::hash_recovery_code(&verification.code);
                    store.use_recovery_code(id, &code).await?
                }
            },
        };
        if !right {
            return Err(Failed {
                refusal: Refusal::Unauthenticated("wrong or already used code".into()),
                known: Some(user.email),
            });
        }
        let ticket = self
            .tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&ticket);
        if ticket.is_none() {
            return Err(Refusal::Unauthenticated("time ran out, start over".into()).into());
        }
        self.throttle.succeeded(&key);
        Ok(Session {
            secret: self.start_session(id).await?,
            email: user.email,
        })
    }

    pub async fn start_session(&self, user: i64) -> Outcome<String> {
        let (secret, hash) = secret::new_secret("")?;
        self.store()?.add_session(user, &hash).await?;
        Ok(secret)
    }

    pub async fn end_session(&self, session: &Hash) -> Outcome<()> {
        Ok(self.store()?.end_session(session).await?)
    }

    /// Who a cookie belongs to.
    pub async fn by_session(&self, secret: &str, caller: Caller) -> Outcome<Caller> {
        self.of_session(hash(secret), caller).await
    }

    async fn of_session(&self, session: Hash, caller: Caller) -> Outcome<Caller> {
        let Some(user) = self.store()?.session(&session).await? else {
            return Ok(caller);
        };
        let Some(role) = Role::parse(&user.role) else {
            return Ok(caller);
        };
        Ok(Caller {
            who: Who::User {
                id: user.id,
                session,
                role,
                recovery_codes: user.recovery_codes,
            },
            name: user.email,
            scopes: role.scopes_for(&user.apps),
            apps: user.apps,
            ..caller
        })
    }

    /// Who an API token belongs to.
    pub async fn by_token(&self, secret: &str, caller: Caller) -> Outcome<Caller> {
        self.of_token(hash(secret), caller).await
    }

    /// The same caller with the rights of this moment. Nobody when access ended.
    pub async fn again(&self, caller: &Caller) -> Outcome<Caller> {
        let nobody = Caller {
            tls: caller.tls,
            problem: caller.problem.clone(),
            ..Caller::nobody(caller.interface, caller.address.clone())
        };
        match caller.who {
            Who::Nobody => Ok(nobody),
            Who::Local => Ok(caller.clone()),
            Who::User { session, .. } => self.of_session(session, nobody).await,
            Who::Token { hash } => self.of_token(hash, nobody).await,
        }
    }

    async fn of_token(&self, hash: Hash, caller: Caller) -> Outcome<Caller> {
        let Some(token) = self.store()?.token(&hash).await? else {
            return Ok(caller);
        };
        Ok(Caller {
            who: Who::Token { hash },
            name: format!("token {}", token.name),
            scopes: token
                .scopes
                .iter()
                .filter_map(|scope| Scope::for_token(scope))
                .collect(),
            apps: token.apps,
            ..caller
        })
    }

    pub async fn change_password(
        &self,
        id: i64,
        session: &Hash,
        change: &PasswordChange,
    ) -> Outcome<Done> {
        let user = self.user(id).await?;
        let key = Key::User(id);
        self.throttle.attempt(&key, Instant::now()).map_err(wait)?;
        if change.current.len() > 256
            || !secret::check_password(change.current.clone(), user.password).await?
        {
            return invalid("the current password is wrong");
        }
        self.throttle.succeeded(&key);
        secret::check_strength(&change.password, &user.email, &user.name)?;
        let password = secret::hash_password(change.password.clone()).await?;
        self.store()?.set_password(id, &password, session).await?;
        Ok(Done {
            message: "Password changed. Other sessions were ended.".into(),
        })
    }

    // Users

    pub async fn users(&self) -> Outcome<Vec<User>> {
        let users = self.store()?.users().await?;
        Ok(users.into_iter().map(describe).collect())
    }

    pub async fn user(&self, id: i64) -> Outcome<store::User> {
        let users = self.store()?.users().await?;
        users
            .into_iter()
            .find(|user| user.id == id)
            .ok_or_else(|| Refusal::NotFound(format!("there is no user {id}")))
    }

    /// Applications that someone with this role may use. All when the list is empty.
    /// Names that someone `had` may stay, also when that application was deleted.
    fn check_apps(
        &self,
        role: Role,
        mut apps: Vec<String>,
        had: &[String],
    ) -> Outcome<Vec<String>> {
        if role == Role::Admin && !apps.is_empty() {
            return invalid("an admin may always use all applications. Choose another role");
        }
        let added = apps.iter().filter(|name| !had.contains(name)).cloned();
        self.known_apps(&added.collect::<Vec<_>>())?;
        apps.sort();
        apps.dedup();
        Ok(apps)
    }

    fn known_apps(&self, apps: &[String]) -> Outcome<()> {
        let known = self.manager.apps();
        match apps
            .iter()
            .find(|name| known.iter().all(|app| app.name != **name))
        {
            Some(app) => invalid(format!("there is no application \"{app}\"")),
            None => Ok(()),
        }
    }

    /// Without `apps`, the applications stay the same, except that an admin may use all.
    ///
    /// Names of applications that were deleted stay in the list. Without them it could become
    /// empty, which means all applications.
    pub async fn set_role(&self, caller: &Caller, id: i64, change: &RoleChange) -> Outcome<Done> {
        let _changes = self.changes.lock().await;
        let Some(role) = Role::parse(&change.role) else {
            return invalid("the role must be viewer, operator, or admin");
        };
        let user = self.user(id).await?;
        not_themselves(caller, id)?;
        if role != Role::Admin {
            self.keep_an_admin(&user).await?;
        }
        let apps = match &change.apps {
            Some(apps) => self.check_apps(role, apps.clone(), &user.apps)?,
            None if role == Role::Admin => Vec::new(),
            None => user.apps,
        };
        self.store()?.set_role(id, role.name(), &apps).await?;
        let about = match &apps[..] {
            [] => "all applications".into(),
            some => some.join(", "),
        };
        Ok(Done {
            message: format!("{} is now {} for {about}.", user.email, role.name()),
        })
    }

    pub async fn set_disabled(&self, caller: &Caller, id: i64, disabled: bool) -> Outcome<Done> {
        let _changes = self.changes.lock().await;
        let user = self.user(id).await?;
        not_themselves(caller, id)?;
        if disabled {
            self.keep_an_admin(&user).await?;
        }
        self.store()?.set_disabled(id, disabled).await?;
        let state = if disabled { "disabled" } else { "enabled" };
        Ok(Done {
            message: format!("{} {state}.", user.email),
        })
    }

    /// Makes the password, authenticator and sessions useless, and invites the user to choose new
    /// ones.
    pub async fn reset(&self, caller: &Caller, id: i64) -> Outcome<Invited> {
        let _changes = self.changes.lock().await;
        let user = self.user(id).await?;
        not_themselves(caller, id)?;
        // On the server itself this is the way back in.
        if caller.who != Who::Local {
            self.keep_an_admin(&user).await?;
        }
        self.throttle.succeeded(&Key::User(id));
        self.add_invitation(store::Invitation {
            user: Some(id),
            email: Some(user.email),
            name: Some(user.name),
            role: user.role,
            apps: user.apps,
            ..store::Invitation::default()
        })
        .await
    }

    async fn keep_an_admin(&self, user: &store::User) -> Outcome<()> {
        let is_admin = |user: &store::User| {
            user.role == Role::Admin.name() && !user.disabled && user.password.is_some()
        };
        let users = self.store()?.users().await?;
        if is_admin(user) && users.iter().filter(|user| is_admin(user)).count() == 1 {
            return invalid("this is the last active admin. Add another admin first");
        }
        Ok(())
    }

    // Tokens

    pub async fn tokens(&self) -> Outcome<Vec<ApiToken>> {
        let tokens = self.store()?.tokens().await?;
        Ok(tokens.into_iter().map(describe_token).collect())
    }

    pub async fn add_token(&self, caller: &Caller, new: &NewToken) -> Outcome<CreatedToken> {
        let name = check_name(&new.name)?;
        if new.scopes.is_empty() {
            return invalid(format!(
                "choose at least one permission: {}",
                Scope::token_names()
            ));
        }
        let mut scopes = Vec::new();
        for text in &new.scopes {
            let Some(scope) = Scope::for_token(text) else {
                return invalid(format!(
                    "unknown permission \"{text}\". Choose from {}",
                    Scope::token_names()
                ));
            };
            if !new.apps.is_empty() && !scope.is_per_app() {
                return invalid(format!(
                    "permission {text} applies to all applications, so it cannot be limited per application"
                ));
            }
            if !scopes.contains(text) {
                scopes.push(text.clone());
            }
        }
        self.known_apps(&new.apps)?;
        if !(1..=MAX_TOKEN_DAYS).contains(&new.expires_days) {
            return invalid(format!("a token can last 1 to {MAX_TOKEN_DAYS} days"));
        }
        let (token, hash) = secret::new_secret(TOKEN_PREFIX)?;
        let mut stored = store::Token {
            id: 0,
            name,
            scopes,
            apps: new.apps.clone(),
            creator: caller.name.clone(),
            created: now(),
            expires: now() + i64::from(new.expires_days) * DAY,
            revoked: None,
            last_used: None,
        };
        stored.id = self.store()?.add_token(&stored, &hash).await?;
        Ok(CreatedToken {
            token,
            details: describe_token(stored),
        })
    }

    pub async fn revoke_token(&self, id: i64) -> Outcome<Done> {
        if !self.store()?.revoke_token(id).await? {
            return Err(Refusal::NotFound(format!(
                "there is no active token with number {id}"
            )));
        }
        Ok(Done {
            message: format!("Token {id} revoked."),
        })
    }
}

/// Mistakes with one's own account cannot be corrected afterwards.
fn not_themselves(caller: &Caller, id: i64) -> Outcome<()> {
    match caller.who {
        Who::User { id: own, .. } if own == id => {
            invalid("you cannot change your own account here. Ask another admin")
        }
        _ => Ok(()),
    }
}

fn check_email(text: &str) -> Outcome<String> {
    let email = text.trim().to_lowercase();
    let valid = email.len() <= 254
        && !email.contains(|c: char| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(name, domain)| {
            !name.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if valid {
        Ok(email)
    } else {
        invalid("invalid email")
    }
}

fn check_name(text: &str) -> Outcome<String> {
    let name = text.trim();
    if name.is_empty() || name.chars().count() > 100 || name.contains(char::is_control) {
        return invalid("enter a name, at most 100 characters");
    }
    Ok(name.to_owned())
}

fn seconds() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |time| time.as_secs())
}

fn describe(user: store::User) -> User {
    let state = if user.disabled {
        "disabled"
    } else if user.password.is_none() {
        "reset"
    } else {
        "active"
    };
    User {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        apps: user.apps,
        state: state.into(),
        created: user.created,
        last_login: user.last_login,
        recovery_codes: user.recovery_codes,
        sessions: user.sessions,
    }
}

fn describe_token(token: store::Token) -> ApiToken {
    let state = if token.revoked.is_some() {
        "revoked"
    } else if token.expires <= now() {
        "expired"
    } else {
        "active"
    };
    ApiToken {
        id: token.id,
        name: token.name,
        scopes: token.scopes,
        apps: token.apps,
        creator: token.creator,
        created: token.created,
        expires: token.expires,
        last_used: token.last_used,
        state: state.into(),
    }
}
