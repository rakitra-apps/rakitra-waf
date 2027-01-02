// SPDX-License-Identifier: AGPL-3.0-only
//! Management API and embedded web panel.
//!
//! The Unix socket and the panel serve the same routes. They only differ in how they find out who
//! is asking: the socket can only be opened by its owner, the panel needs a session or a token.

mod access;
mod backup;
mod backup_api;

pub use backup::{Restored, apply_pending, passphrase, restore};
pub use update::{
    Index as ReleaseIndex, install as install_update, install_staged, pack as pack_update,
    previous as previous_program, roll_back,
};
mod account_api;
mod accounts;
mod advisor;
mod alerts;
mod api;
mod dns;
mod dns_api;
mod doctor;
mod export;
mod feeds;
mod identify;
mod incidents_api;
mod integrations_api;
mod live;
mod manager;
mod outgoing;
mod panel;
mod remote;
mod replay;
mod report;
mod secrets;
mod socket;
mod store;
mod syslog;
mod traffic_api;
mod update;
mod update_api;
mod upload;
mod vpn;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::{MethodRouter, get, post};
use axum::{Extension, Json, Router};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{Semaphore, watch};
use utoipa::OpenApi;

use access::{Caller, Scope};
use accounts::Accounts;
use api::{Answer, Problem};
pub use feeds::{load_feeds, sign_patches};
pub use manager::{DataPlane, Manager, Refusal, Saved, saved_bundle};
use rakitra_rules::{ClusterRole, Config};
pub use socket::{SocketError, bind_socket};
use store::Audit;
pub use store::{Recorder, Store, StoreError};

#[derive(OpenApi)]
#[openapi(
    info(title = "Rakitra WAF", description = "Management API"),
    paths(
        api::health,
        api::cluster,
        api::version,
        api::locks,
        api::unlock,
        api::feeds,
        api::check_patches,
        api::set_patch,
        api::rule_sets,
        api::schema,
        api::approved_schema,
        api::save_schema,
        account_api::setup,
        account_api::open_invitation,
        account_api::enroll,
        account_api::confirm,
        account_api::login,
        account_api::verify,
        account_api::me,
        account_api::logout,
        account_api::change_password,
        account_api::users,
        account_api::invite,
        account_api::set_role,
        account_api::disable,
        account_api::enable,
        account_api::reset,
        account_api::tokens,
        account_api::add_token,
        account_api::revoke_token,
        account_api::audit,
        api::apps,
        api::app,
        api::add_app,
        api::set_app,
        api::remove_app,
        api::app_options,
        api::test_upstream,
        api::check_app,
        api::set_mode,
        api::rules,
        api::rule,
        api::add_rule,
        api::set_rule,
        api::remove_rule,
        api::rule_text,
        api::try_rule,
        api::access,
        api::add_access,
        api::remove_access,
        api::install_database,
        api::reload,
        api::events,
        api::event,
        api::judge,
        advisor::state,
        advisor::set_state,
        advisor::test,
        advisor::facts,
        advisor::ask,
        advisor::about,
        advisor::next,
        advisor::ready,
        advisor::answer,
        advisor::stop,
        advisor::rate,
        advisor::chats,
        advisor::start_chat,
        advisor::preview_chat,
        advisor::read_chat,
        advisor::continue_chat,
        advisor::stop_chat,
        advisor::delete_chat,
        api::false_positives,
        api::exceptions,
        api::add_exception,
        api::extend_exception,
        api::revoke_exception,
        live::statistics,
        live::audience,
        live::live,
        traffic_api::traffic,
        traffic_api::settings,
        traffic_api::set_settings,
        traffic_api::shares,
        traffic_api::add_share,
        traffic_api::release_share,
        traffic_api::revoke_share,
        traffic_api::claim,
        traffic_api::watch,
        traffic_api::renew,
        api::replay_recordings,
        api::replay_progress,
        api::preview_block_page,
        api::versions,
        api::stored_version,
        api::apply,
        api::rollback,
        api::readiness,
        api::examine,
        integrations_api::metrics,
        integrations_api::alerts,
        integrations_api::integrations,
        integrations_api::set_metrics,
        integrations_api::remote_access,
        integrations_api::set_remote_access,
        integrations_api::vpn_access,
        integrations_api::set_vpn_access,
        dns_api::dns,
        dns_api::set_dns,
        dns_api::dns_addresses,
        dns_api::test_dns,
        dns_api::check_dns,
        dns_api::dns_networks,
        dns_api::trust_dns,
        dns_api::link_dns,
        dns_api::unlink_dns,
        dns_api::dns_zones,
        dns_api::dns_zone,
        dns_api::set_dns_zone,
        dns_api::dns_records,
        dns_api::change_dns,
        dns_api::dns_import,
        dns_api::dns_export,
        integrations_api::set_notifications,
        integrations_api::set_syslog,
        integrations_api::test_integration,
        export::data,
        export::set_data,
        export::export_events,
        export::export_audit,
        incidents_api::incidents,
        incidents_api::incident,
        incidents_api::report,
        backup_api::backups,
        backup_api::create_backup,
        backup_api::set_backup,
        backup_api::download_backup,
        backup_api::remove_backup,
        backup_api::restore_backup,
        backup_api::cancel_restore,
        update_api::updates,
        update_api::check_update,
        update_api::download_update,
        update_api::upload_update,
        update_api::cancel_update,
    )
)]
struct ApiDoc;

struct Status {
    version: &'static str,
    started: Instant,
    manager: Arc<Manager>,
    accounts: Accounts,
    /// Places for live statistics.
    streams: Arc<Semaphore>,
    exports: Arc<Semaphore>,
    advisor: advisor::Advisor,
}

impl Status {
    /// Adds an entry to the audit log (SC-05). When that fails, the entry is in the ordinary log.
    async fn record(
        &self,
        caller: &Caller,
        action: &str,
        object: &str,
        result: &str,
        detail: &str,
    ) {
        let short = |text: &str| text.chars().take(500).collect::<String>();
        let entry = Audit {
            time: store::now(),
            actor: caller.name.clone(),
            interface: caller.interface.into(),
            action: action.into(),
            object: short(object),
            address: caller.address.clone(),
            result: result.into(),
            detail: short(detail),
            ..Audit::default()
        };
        if let Err(error) = self.manager.add_audit(&entry).await {
            tracing::error!(%error, actor = entry.actor, interface = entry.interface, action,
                object = entry.object, address = entry.address, result, "audit entry not stored");
        }
    }

    /// Does something, and records whether it worked.
    async fn audited<T>(
        &self,
        caller: &Caller,
        action: &str,
        object: &str,
        change: impl Future<Output = Result<T, Refusal>>,
    ) -> Answer<T> {
        self.audited_with(caller, action, object, change, |_| String::new())
            .await
    }

    async fn audited_with<T>(
        &self,
        caller: &Caller,
        action: &str,
        object: &str,
        change: impl Future<Output = Result<T, Refusal>>,
        describe: impl FnOnce(&T) -> String,
    ) -> Answer<T> {
        let outcome = change.await;
        let (result, detail) = match &outcome {
            Ok(done) => ("ok", describe(done)),
            // The message may quote the configuration.
            Err(Refusal::Invalid(_)) => ("refused", "invalid".into()),
            Err(Refusal::NeedsConsent(_)) => ("refused", "weaker protection not accepted".into()),
            Err(error) => ("refused", error.to_string()),
        };
        self.record(caller, action, object, result, &detail).await;
        outcome.map(Json).map_err(Problem)
    }
}

/// Routers that share one state.
pub struct Api {
    status: Arc<Status>,
}

/// Description of the API as OpenAPI JSON.
pub fn openapi() -> Result<String, serde_json::Error> {
    ApiDoc::openapi().to_pretty_json()
}

impl Api {
    pub fn new(version: &'static str, manager: Arc<Manager>) -> Self {
        Self {
            status: Arc::new(Status {
                version,
                started: Instant::now(),
                accounts: Accounts::new(manager.clone()),
                manager,
                streams: Arc::new(Semaphore::new(live::STREAMS)),
                exports: Arc::new(Semaphore::new(export::EXPORTS)),
                advisor: advisor::Advisor::default(),
            }),
        }
    }

    /// For the Unix socket.
    pub fn local(&self) -> Router {
        self.routes().layer(from_fn(identify::local))
    }

    /// For a loopback address, with the web panel.
    pub fn panel(&self) -> Router {
        let router = panel::add_to(self.identified(false));
        panel::guarded(router, panel::Hosts::Loopback)
    }

    /// For the address of this server inside of a VPN, without TLS.
    fn vpn(&self, address: std::net::IpAddr) -> Router {
        let router = panel::add_to(self.identified(false));
        panel::guarded(router, panel::Hosts::Named(vec![address.to_string()]))
    }

    /// For other computers, over TLS. With the pages of the web panel unless it is switched off.
    fn remote(&self, hosts: panel::Hosts, web_ui: bool) -> Router {
        let mut router = self.identified(true);
        if web_ui {
            router = panel::add_to(router);
        }
        panel::guarded(router, hosts)
    }

    fn identified(&self, tls: bool) -> Router {
        let identify = from_fn_with_state((self.status.clone(), tls), identify::remote);
        self.routes().layer(identify)
    }

    fn routes(&self) -> Router {
        // Needs a scope.
        let only = |scope, route: MethodRouter<Arc<Status>>| {
            route.layer(from_fn_with_state(
                (self.status.clone(), scope),
                identify::permit,
            ))
        };
        // For everyone who can connect.
        let public = Router::new()
            .route("/health", get(api::health))
            .route("/version", get(api::version))
            .route("/openapi.json", get(async || Json(ApiDoc::openapi())))
            .route("/auth/setup", get(account_api::setup))
            .route("/auth/invitation", post(account_api::open_invitation))
            .route("/auth/enroll", post(account_api::enroll))
            .route("/auth/confirm", post(account_api::confirm))
            .route("/auth/login", post(account_api::login))
            .route("/auth/verify", post(account_api::verify))
            .route("/auth/me", get(account_api::me))
            .route("/auth/logout", post(account_api::logout))
            .route("/auth/password", post(account_api::change_password))
            .route("/share/claim", post(traffic_api::claim))
            .route("/share/traffic", post(traffic_api::watch))
            .route("/share/renew", post(traffic_api::renew));
        let accounts = Router::new()
            .route("/users", get(account_api::users))
            .route("/users/invite", post(account_api::invite))
            .route("/users/{id}/role", post(account_api::set_role))
            .route("/users/{id}/disable", post(account_api::disable))
            .route("/users/{id}/enable", post(account_api::enable))
            .route("/users/{id}/reset", post(account_api::reset))
            .route(
                "/tokens",
                get(account_api::tokens).post(account_api::add_token),
            )
            .route("/tokens/{id}/revoke", post(account_api::revoke_token))
            .route_layer(from_fn_with_state(
                (self.status.clone(), Scope::AccountsWrite),
                identify::permit,
            ));
        let audit = only(Scope::AuditRead, post(account_api::audit));
        let exceptions = only(Scope::ExceptionsRead, get(api::exceptions))
            .merge(only(Scope::ExceptionsWrite, post(api::add_exception)));
        let write_exceptions = |route| only(Scope::ExceptionsWrite, route);
        let read_config = |route| only(Scope::ConfigRead, route);
        let write_config = |route| only(Scope::ConfigWrite, route);
        let apps = only(Scope::AppsRead, get(api::apps)).merge(write_config(post(api::add_app)));
        let app = read_config(get(api::app)).merge(write_config(post(api::set_app)));
        let rules =
            only(Scope::RulesRead, get(api::rules)).merge(write_config(post(api::add_rule)));
        let rule = read_config(get(api::rule)).merge(write_config(post(api::set_rule)));
        let access = only(Scope::AccessRead, get(api::access))
            .merge(only(Scope::AccessWrite, post(api::add_access)));
        let protected = Router::new()
            .route("/rules", rules)
            .route("/rule-text", read_config(post(api::rule_text)))
            .route("/rule-test", read_config(post(api::try_rule)))
            .route("/rules/{id}", rule)
            .route("/rules/{id}/remove", write_config(post(api::remove_rule)))
            .route("/access", access)
            .route(
                "/access/remove",
                only(Scope::AccessWrite, post(api::remove_access)),
            )
            .route("/geoip/{kind}", write_config(post(api::install_database)))
            .route("/audit/search", audit)
            .route("/apps", apps)
            .route("/apps/{name}", app)
            .route("/apps/{name}/locks", only(Scope::AppsRead, get(api::locks)))
            .route(
                "/apps/{name}/locks/{id}/unlock",
                only(Scope::AppsMode, post(api::unlock)),
            )
            .route(
                "/apps/{name}/schema",
                only(Scope::AppsRead, get(api::schema)),
            )
            .route(
                "/apps/{name}/schema/approved",
                only(Scope::ConfigRead, get(api::approved_schema)),
            )
            .route(
                "/apps/{name}/schema/approve",
                write_config(post(api::save_schema)),
            )
            .route("/feeds", read_config(get(api::feeds)))
            .route(
                "/feeds/patches/check",
                write_config(post(api::check_patches)),
            )
            .route("/feeds/patches/{id}", write_config(post(api::set_patch)))
            .route("/rule-sets", read_config(get(api::rule_sets)))
            .route("/cluster", read_config(get(api::cluster)))
            .route("/app-options", read_config(get(api::app_options)))
            .route("/upstream-test", write_config(post(api::test_upstream)))
            .route("/apps/{name}/check", write_config(post(api::check_app)))
            .route("/apps/{name}/remove", write_config(post(api::remove_app)))
            .route(
                "/apps/{name}/mode",
                only(Scope::AppsMode, post(api::set_mode)),
            )
            .route("/readiness", only(Scope::AppsRead, get(api::readiness)))
            .route("/events/search", only(Scope::EventsRead, post(api::events)))
            .route("/events/{id}", only(Scope::EventsRead, get(api::event)))
            .route(
                "/events/{id}/judge",
                only(Scope::EventsWrite, post(api::judge)),
            )
            .route(
                "/incidents/search",
                only(Scope::EventsRead, post(incidents_api::incidents)),
            )
            .route(
                "/incidents/{id}",
                only(Scope::EventsRead, get(incidents_api::incident)),
            )
            .route(
                "/incidents/{id}/report",
                only(Scope::EventsRead, get(incidents_api::report)),
            )
            .route(
                "/statistics",
                only(Scope::EventsRead, get(live::statistics)),
            )
            .route(
                "/statistics/audience",
                only(Scope::EventsRead, get(live::audience)),
            )
            .route(
                "/traffic",
                only(Scope::EventsRead, get(traffic_api::traffic)),
            )
            .route(
                "/traffic/settings",
                read_config(get(traffic_api::settings))
                    .merge(write_config(post(traffic_api::set_settings))),
            )
            .route(
                "/shares",
                only(
                    Scope::TrafficShare,
                    get(traffic_api::shares).post(traffic_api::add_share),
                ),
            )
            .route(
                "/shares/{id}/release",
                only(Scope::TrafficShare, post(traffic_api::release_share)),
            )
            .route(
                "/shares/{id}/revoke",
                only(Scope::TrafficShare, post(traffic_api::revoke_share)),
            )
            .route("/statistics/live", only(Scope::EventsRead, get(live::live)))
            .route(
                "/false-positives",
                only(Scope::EventsRead, get(api::false_positives)),
            )
            .route(
                "/advisor/facts",
                only(Scope::EventsRead, post(advisor::facts)),
            )
            .route(
                "/advisor",
                only(Scope::EventsRead, get(advisor::state))
                    .merge(write_config(post(advisor::set_state))),
            )
            .route("/advisor/test", write_config(post(advisor::test)))
            .route("/advisor/ask", only(Scope::EventsRead, post(advisor::ask)))
            .route(
                "/advisor/events/{id}",
                only(Scope::EventsRead, get(advisor::about)),
            )
            .route("/advisor/next", only(Scope::EventsRead, get(advisor::next)))
            .route(
                "/advisor/ready",
                only(Scope::EventsRead, get(advisor::ready)),
            )
            .route(
                "/advisor/answers/{id}",
                only(Scope::EventsRead, get(advisor::answer)),
            )
            .route(
                "/advisor/answers/{id}/stop",
                only(Scope::EventsRead, post(advisor::stop)),
            )
            .route(
                "/advisor/answers/{id}/feedback",
                only(Scope::EventsRead, post(advisor::rate)),
            )
            .route(
                "/advisor/chats",
                only(
                    Scope::AdvisorChat,
                    get(advisor::chats).post(advisor::start_chat),
                ),
            )
            .route(
                "/advisor/chat-preview",
                only(Scope::AdvisorChat, post(advisor::preview_chat)),
            )
            .route(
                "/advisor/chats/{id}",
                only(
                    Scope::AdvisorChat,
                    get(advisor::read_chat).post(advisor::continue_chat),
                ),
            )
            .route(
                "/advisor/chats/{id}/stop",
                only(Scope::AdvisorChat, post(advisor::stop_chat)),
            )
            .route(
                "/advisor/chats/{id}/delete",
                only(Scope::AdvisorChat, post(advisor::delete_chat)),
            )
            .route(
                "/dns",
                only(Scope::DnsRead, get(dns_api::dns)).merge(write_config(post(dns_api::set_dns))),
            )
            .route("/dns/addresses", write_config(get(dns_api::dns_addresses)))
            .route("/dns/test", write_config(post(dns_api::test_dns)))
            .route("/dns/check", only(Scope::DnsRead, post(dns_api::check_dns)))
            .route(
                "/dns/networks",
                only(Scope::DnsRead, get(dns_api::dns_networks))
                    .merge(write_config(post(dns_api::trust_dns))),
            )
            .route("/dns/link", only(Scope::DnsWrite, post(dns_api::link_dns)))
            .route(
                "/dns/unlink",
                only(Scope::DnsWrite, post(dns_api::unlink_dns)),
            )
            .route("/dns/zones", only(Scope::DnsRead, get(dns_api::dns_zones)))
            .route(
                "/dns/zones/{zone}",
                only(Scope::DnsRead, get(dns_api::dns_zone))
                    .merge(only(Scope::DnsWrite, post(dns_api::set_dns_zone))),
            )
            .route(
                "/dns/zones/{zone}/search",
                only(Scope::DnsRead, post(dns_api::dns_records)),
            )
            .route(
                "/dns/zones/{zone}/records",
                only(Scope::DnsWrite, post(dns_api::change_dns)),
            )
            .route(
                "/dns/zones/{zone}/import",
                only(Scope::DnsWrite, post(dns_api::dns_import)),
            )
            .route(
                "/dns/zones/{zone}/export",
                only(Scope::DnsRead, get(dns_api::dns_export)),
            )
            .route("/exceptions", exceptions)
            .route(
                "/exceptions/{id}/extend",
                write_exceptions(post(api::extend_exception)),
            )
            .route(
                "/exceptions/{id}/revoke",
                write_exceptions(post(api::revoke_exception)),
            )
            .route("/replay", only(Scope::Replay, post(api::replay_recordings)))
            .route(
                "/replay/{id}",
                only(Scope::Replay, get(api::replay_progress)),
            )
            .route(
                "/block-page-preview",
                write_config(post(api::preview_block_page)),
            )
            .route("/config/versions", read_config(get(api::versions)))
            .route(
                "/config/versions/{id}",
                read_config(get(api::stored_version)),
            )
            .route("/config/reload", write_config(post(api::reload)))
            .route("/config/apply", write_config(post(api::apply)))
            .route("/config/rollback", write_config(post(api::rollback)))
            .route("/doctor", only(Scope::DoctorRead, get(api::examine)))
            .route(
                "/data",
                read_config(get(export::data)).merge(write_config(post(export::set_data))),
            )
            .route(
                "/backups",
                only(Scope::Backup, get(backup_api::backups))
                    .merge(only(Scope::Backup, post(backup_api::create_backup))),
            )
            .route(
                "/backups/settings",
                only(Scope::Backup, post(backup_api::set_backup)),
            )
            .route(
                "/backups/cancel-restore",
                only(Scope::Backup, post(backup_api::cancel_restore)),
            )
            .route(
                "/backups/{name}/download",
                only(Scope::Backup, get(backup_api::download_backup)),
            )
            .route(
                "/backups/{name}/remove",
                only(Scope::Backup, post(backup_api::remove_backup)),
            )
            .route(
                "/backups/{name}/restore",
                only(Scope::Backup, post(backup_api::restore_backup)),
            )
            .route("/updates", only(Scope::Update, get(update_api::updates)))
            .route(
                "/updates/check",
                only(Scope::Update, post(update_api::check_update)),
            )
            .route(
                "/updates/download",
                only(Scope::Update, post(update_api::download_update)),
            )
            .route(
                "/updates/upload",
                only(Scope::Update, post(update_api::upload_update))
                    .layer(axum::extract::DefaultBodyLimit::max(update::MAX_PACKAGE)),
            )
            .route(
                "/updates/cancel",
                only(Scope::Update, post(update_api::cancel_update)),
            )
            .route(
                "/events/export",
                only(Scope::EventsRead, get(export::export_events)),
            )
            .route(
                "/audit/export",
                only(Scope::AuditRead, get(export::export_audit)),
            )
            .route(
                "/metrics",
                only(Scope::EventsRead, get(integrations_api::metrics)),
            )
            .route(
                "/alerts",
                only(Scope::EventsRead, get(integrations_api::alerts)),
            )
            .route(
                "/integrations",
                read_config(get(integrations_api::integrations)),
            )
            .route(
                "/remote-access",
                read_config(get(integrations_api::remote_access))
                    .merge(write_config(post(integrations_api::set_remote_access))),
            )
            .route(
                "/remote-access/vpn",
                read_config(get(integrations_api::vpn_access))
                    .merge(write_config(post(integrations_api::set_vpn_access))),
            )
            .route(
                "/integrations/metrics",
                write_config(post(integrations_api::set_metrics)),
            )
            .route(
                "/integrations/notifications",
                write_config(post(integrations_api::set_notifications)),
            )
            .route(
                "/integrations/syslog",
                write_config(post(integrations_api::set_syslog)),
            )
            .route(
                "/integrations/test",
                write_config(post(integrations_api::test_integration)),
            );
        let all = public.merge(accounts).merge(protected);
        Router::new().nest("/api/v1", all.with_state(self.status.clone()))
    }
}

/// Serves the management socket until `shutdown` becomes true.
pub async fn serve_local(
    listener: UnixListener,
    router: Router,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let router = router.layer(Extension(shutdown.clone()));
    let service = router.into_make_service_with_connect_info::<identify::Peer>();
    axum::serve(listener, service)
        .with_graceful_shutdown(stopped(shutdown))
        .await
}

/// Serves the web panel until `shutdown` becomes true.
pub async fn serve_panel(
    address: SocketAddr,
    router: Router,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    let router = router.layer(Extension(shutdown.clone()));
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service)
        .with_graceful_shutdown(stopped(shutdown))
        .await
}

/// Serves the API and the panel to other computers until `shutdown` becomes true. Returns at once
/// when the configuration does not ask for it, or when that goes through the proxy.
pub async fn serve_remote(
    config: &Config,
    api: &Api,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let Some(remote) = &config.admin.remote else {
        return Ok(());
    };
    if config.shared_panel().is_some() {
        return Ok(());
    }
    let hosts = panel::Hosts::Named(remote.names.clone());
    let router = api.remote(hosts, config.admin.web_ui);
    let router = router.layer(Extension(shutdown.clone()));
    remote::serve(config, remote, router, shutdown).await
}

/// Serves the web panel inside of a VPN until `shutdown` becomes true. Follows the configuration.
pub async fn serve_vpn(api: &Api, shutdown: watch::Receiver<bool>) {
    vpn::serve(api, &api.status.manager, shutdown).await;
}

/// Answers requests for the panel that the proxy passes on, until `shutdown` becomes true. It
/// always waits for them, so that the panel can be opened and closed without a restart.
pub async fn serve_shared(
    config: &Config,
    api: &Api,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let role = config.cluster.as_ref().map(|cluster| cluster.role);
    if role == Some(ClusterRole::Controller) {
        return Ok(());
    }
    let socket = config.admin.panel_socket();
    let listener = bind_socket(&socket)
        .await
        .map_err(|error| error.to_string())?;
    let router = api
        .remote(panel::Hosts::Checked, config.admin.web_ui)
        .layer(from_fn(identify::forwarded))
        .layer(Extension(shutdown.clone()));
    let serving = axum::serve(listener, router).with_graceful_shutdown(stopped(shutdown.clone()));
    let (served, ()) = tokio::join!(
        async { serving.await },
        remote::keep_certificate(&api.status.manager, shutdown)
    );
    let _ = std::fs::remove_file(socket);
    served.map_err(|error| error.to_string())
}

async fn stopped(mut shutdown: watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stop| *stop).await;
}

#[cfg(test)]
mod tests {
    /// `web/openapi.json` is the source of the panel's generated API types.
    #[test]
    fn committed_openapi_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/openapi.json");
        let current = super::openapi().unwrap() + "\n";
        if std::env::var_os("UPDATE_OPENAPI").is_some() {
            std::fs::write(path, &current).unwrap();
        }
        let committed = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            committed == current,
            "web/openapi.json is outdated: run `UPDATE_OPENAPI=1 cargo test -p rakitra-control` \
             and then `pnpm api` in web/"
        );
    }
}
