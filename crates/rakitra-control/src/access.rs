// SPDX-License-Identifier: AGPL-3.0-only
//! Who may do what (SC-07).

use rakitra_client::Identity;

use crate::manager::Refusal;
use crate::store::Hash;

/// Something that can be allowed. Tokens get a list of them, people get those of their role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    AppsRead,
    /// Whether an application blocks, records or is not protected.
    AppsMode,
    RulesRead,
    /// Lists of addresses, countries and networks.
    AccessRead,
    AccessWrite,
    EventsRead,
    EventsWrite,
    ExceptionsRead,
    ExceptionsWrite,
    Replay,
    ConfigRead,
    ConfigWrite,
    DoctorRead,
    AuditRead,
    /// Asking the AI Advisor. It only gets to see what the person who asks may see.
    AdvisorAsk,
    /// Conversations with the AI chat. Whoever has it still only sees what they may see.
    AdvisorChat,
    /// Backups, which hold everything, and restoring them.
    Backup,
    /// Looking for updates and preparing them. Only signed ones are accepted.
    Update,
    /// Records and domains at the DNS providers.
    DnsRead,
    /// Can lead every domain of the provider elsewhere.
    DnsWrite,
    /// Links with which someone without an account can watch. Needs a person with an
    /// authenticator, so it is never given to a token.
    TrafficShare,
    /// Users and tokens. Never given to a token, because it could give itself more.
    AccountsWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Role {
    Viewer,
    Operator,
    Admin,
}

const SCOPES: [(Scope, &str, Role); 22] = [
    (Scope::AppsRead, "apps:read", Role::Viewer),
    (Scope::AppsMode, "apps:mode", Role::Operator),
    (Scope::RulesRead, "rules:read", Role::Viewer),
    (Scope::AccessRead, "access:read", Role::Operator),
    (Scope::AccessWrite, "access:write", Role::Operator),
    (Scope::EventsRead, "events:read", Role::Viewer),
    (Scope::EventsWrite, "events:write", Role::Operator),
    (Scope::ExceptionsRead, "exceptions:read", Role::Viewer),
    (Scope::ExceptionsWrite, "exceptions:write", Role::Operator),
    (Scope::Replay, "replay", Role::Operator),
    (Scope::ConfigRead, "config:read", Role::Operator),
    (Scope::ConfigWrite, "config:write", Role::Admin),
    (Scope::DoctorRead, "doctor:read", Role::Operator),
    (Scope::AuditRead, "audit:read", Role::Admin),
    (Scope::AdvisorAsk, "advisor:ask", Role::Operator),
    (Scope::AdvisorChat, "advisor:chat", Role::Operator),
    (Scope::Backup, "backup:write", Role::Admin),
    (Scope::Update, "update:write", Role::Admin),
    (Scope::DnsRead, "dns:read", Role::Admin),
    (Scope::DnsWrite, "dns:write", Role::Admin),
    (Scope::TrafficShare, "traffic:share", Role::Admin),
    (Scope::AccountsWrite, "accounts:write", Role::Admin),
];

impl Scope {
    fn entry(self) -> (&'static str, Role) {
        SCOPES
            .iter()
            .find(|(scope, ..)| *scope == self)
            .map_or(("", Role::Admin), |(_, name, role)| (*name, *role))
    }

    pub fn name(self) -> &'static str {
        self.entry().0
    }

    /// The lowest role that has it.
    pub fn role(self) -> Role {
        self.entry().1
    }

    fn is_for_tokens(self) -> bool {
        !matches!(self, Self::AccountsWrite | Self::TrafficShare)
    }

    /// A scope that a token may have.
    pub fn for_token(name: &str) -> Option<Self> {
        SCOPES
            .iter()
            .find(|(scope, known, _)| *known == name && scope.is_for_tokens())
            .map(|(scope, ..)| *scope)
    }

    /// Whether it can be limited to some applications. The configuration, for example, is about
    /// all of them.
    pub fn is_per_app(self) -> bool {
        matches!(
            self,
            Self::AppsRead
                | Self::AppsMode
                | Self::RulesRead
                | Self::AccessRead
                | Self::AccessWrite
                | Self::EventsRead
                | Self::EventsWrite
                | Self::ExceptionsRead
                | Self::ExceptionsWrite
                | Self::Replay
                | Self::AdvisorAsk
                | Self::AdvisorChat
        )
    }

    pub fn changes_configuration(self) -> bool {
        matches!(
            self,
            Self::ConfigWrite | Self::AppsMode | Self::AccessWrite | Self::ExceptionsWrite
        )
    }

    pub fn token_names() -> String {
        let names = SCOPES.iter().filter(|(scope, ..)| scope.is_for_tokens());
        names
            .map(|(_, name, _)| *name)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl Role {
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Viewer, Self::Operator, Self::Admin]
            .into_iter()
            .find(|role| role.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    pub fn scopes(self) -> Vec<Scope> {
        let allowed = SCOPES.iter().filter(|(.., role)| *role <= self);
        allowed.map(|(scope, ..)| *scope).collect()
    }

    /// What someone may do who can only use these applications. All of them when empty.
    pub fn scopes_for(self, apps: &[String]) -> Vec<Scope> {
        let mut scopes = self.scopes();
        if !apps.is_empty() {
            scopes.retain(|scope| scope.is_per_app());
        }
        scopes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Who {
    Nobody,
    /// Someone who can open the Unix socket. They could also edit the files, so they may do
    /// everything.
    Local,
    User {
        id: i64,
        session: Hash,
        role: Role,
        recovery_codes: u32,
    },
    Token {
        hash: Hash,
    },
}

/// Who sent a request.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    pub who: Who,
    /// For the audit log.
    pub name: String,
    /// `web`, `cli`, `tui` or `api`.
    pub interface: &'static str,
    /// IP address, or `local`.
    pub address: String,
    pub scopes: Vec<Scope>,
    /// All applications when empty.
    pub apps: Vec<String>,
    /// Whether the connection is encrypted.
    pub tls: bool,
    /// Why it is unknown who it is.
    pub problem: Option<Refusal>,
}

impl Caller {
    pub fn nobody(interface: &'static str, address: String) -> Self {
        Self {
            who: Who::Nobody,
            name: "unknown".into(),
            interface,
            address,
            scopes: Vec::new(),
            apps: Vec::new(),
            tls: false,
            problem: None,
        }
    }

    pub fn local(name: String, interface: &'static str) -> Self {
        Self {
            who: Who::Local,
            name,
            scopes: Role::Admin.scopes(),
            ..Self::nobody(interface, "local".into())
        }
    }

    pub fn permit(&self, scope: Scope) -> Result<(), Refusal> {
        if let Some(problem) = &self.problem {
            return Err(problem.clone());
        }
        if self.scopes.contains(&scope) {
            return Ok(());
        }
        Err(match self.who {
            Who::Nobody => Refusal::Unauthenticated("sign in first".into()),
            Who::Token { .. } => {
                Refusal::Forbidden(format!("this token lacks the {} permission", scope.name()))
            }
            // Their role has it, so it is about all applications.
            Who::User { role, .. } if role.scopes().contains(&scope) => Refusal::Forbidden(
                "this is about all applications, and your account may only use some".into(),
            ),
            Who::Local | Who::User { .. } => Refusal::Forbidden(format!(
                "this action requires the {} role",
                scope.role().name()
            )),
        })
    }

    pub fn sees(&self, app: &str) -> bool {
        self.apps.is_empty() || self.apps.iter().any(|allowed| allowed == app)
    }

    /// Applications whose data a request is about. All when the list is empty.
    pub fn chosen_apps(&self, app: Option<&String>) -> Result<Vec<String>, Refusal> {
        match app {
            Some(app) => {
                let app = self.choose_app(Some(app.clone()))?;
                Ok(app.into_iter().collect())
            }
            None => Ok(self.apps.clone()),
        }
    }

    /// The application a change is about, when the caller may only use some of them.
    pub fn choose_app(&self, app: Option<String>) -> Result<Option<String>, Refusal> {
        match app {
            Some(app) if self.sees(&app) => Ok(Some(app)),
            Some(app) => Err(Refusal::NotFound(format!(
                "there is no application \"{app}\""
            ))),
            None => match &self.apps[..] {
                [] => Ok(None),
                [only] => Ok(Some(only.clone())),
                many => Err(Refusal::Invalid(format!(
                    "choose an application: {}",
                    many.join(", ")
                ))),
            },
        }
    }

    pub fn identity(&self) -> Identity {
        let (role, recovery_codes) = match &self.who {
            Who::User {
                role,
                recovery_codes,
                ..
            } => (Some(role.name().into()), Some(*recovery_codes)),
            Who::Local => (Some(Role::Admin.name().into()), None),
            Who::Nobody | Who::Token { .. } => (None, None),
        };
        Identity {
            name: self.name.clone(),
            role,
            scopes: self
                .scopes
                .iter()
                .map(|scope| scope.name().into())
                .collect(),
            apps: self.apps.clone(),
            recovery_codes,
            live_traffic: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_contain_the_lower_ones() {
        let [viewer, operator, admin] =
            [Role::Viewer, Role::Operator, Role::Admin].map(Role::scopes);
        assert!(viewer.iter().all(|scope| operator.contains(scope)));
        assert!(operator.iter().all(|scope| admin.contains(scope)));
        assert_eq!(admin.len(), SCOPES.len());
        assert!(viewer.iter().all(|scope| !scope.name().ends_with(":write")));
        assert!(!operator.contains(&Scope::ConfigWrite));
        assert!(!operator.contains(&Scope::AccountsWrite));
    }

    #[test]
    fn tokens_cannot_manage_accounts() {
        assert_eq!(Scope::for_token("accounts:write"), None);
        assert_eq!(Scope::for_token("events:read"), Some(Scope::EventsRead));
        assert!(!Scope::token_names().contains("accounts"));
        assert_eq!(Scope::for_token("traffic:share"), None);
    }

    #[test]
    fn limits_callers_to_their_applications() {
        let mut caller = Caller::nobody("api", String::new());
        assert_eq!(caller.choose_app(None), Ok(None));
        caller.apps = vec!["shop".into()];
        assert_eq!(caller.choose_app(None), Ok(Some("shop".into())));
        assert!(caller.choose_app(Some("api".into())).is_err());
        caller.apps.push("blog".into());
        assert!(caller.choose_app(None).is_err());
        assert_eq!(caller.chosen_apps(None), Ok(caller.apps.clone()));
        assert_eq!(
            caller.chosen_apps(Some(&"blog".into())),
            Ok(vec!["blog".into()])
        );
        assert!(caller.chosen_apps(Some(&"api".into())).is_err());
    }

    #[test]
    fn some_applications_means_nothing_about_the_whole_server() {
        let all = Role::Operator.scopes_for(&[]);
        assert_eq!(all, Role::Operator.scopes());
        let some = Role::Operator.scopes_for(&["shop".into()]);
        assert!(some.contains(&Scope::EventsWrite));
        for scope in [Scope::ConfigRead, Scope::DoctorRead, Scope::AuditRead] {
            assert!(!some.contains(&scope));
        }
    }
}
