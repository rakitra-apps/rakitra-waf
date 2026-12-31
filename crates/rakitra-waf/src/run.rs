// SPDX-License-Identifier: AGPL-3.0-only
//! Lite mode: data plane and control plane in one process.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::available_parallelism;

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use pingora::prelude::{Server, background_service};
use pingora::server::ShutdownWatch;
use pingora::server::configuration::ServerConf;
use pingora::services::background::BackgroundService;
use rakitra_client::{App, Certificate, Upstream};
use rakitra_control::{Api, DataPlane, Manager, Recorder, Store};
use rakitra_engine::Mode;
use rakitra_proxy::{AppStatus, Gateway, GeoDatabase, IssueProblem, Locked, Origin};
use rakitra_rules::{Additions, ClusterRole, Config, Snapshot};

use crate::logging;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn run(path: &Path) -> Result<()> {
    // Before anything is opened.
    let restored = rakitra_control::apply_pending(path)
        .map_err(|error| anyhow!("the restore did not finish: {error}"))?;
    let yaml = Config::read(path)?;
    let config = Config::parse(&yaml)?;

    let _guard = logging::start();
    if let Some(aside) = restored {
        tracing::warn!(previous = %aside.display(), "restored a backup");
    }

    let role = config.cluster.as_ref().map(|cluster| cluster.role);
    let controller = role == Some(ClusterRole::Controller);
    // A node starts with what the control plane sent last, also when it cannot be reached now.
    let mut saved = None;
    if role == Some(ClusterRole::Node) {
        match rakitra_control::saved_bundle(&config) {
            Ok(found) => saved = found,
            Err(error) => tracing::error!(error, "the saved bundle was not used"),
        }
    }
    let (config, yaml, stored, revision) = match saved {
        Some(saved) => (
            saved.config,
            saved.yaml,
            Some(saved.additions),
            saved.revision,
        ),
        None => (config, yaml, None, String::new()),
    };

    let panel = config.admin.web_ui.then_some(config.admin.listen);
    // The control plane does not serve traffic.
    let traffic = config
        .proxy
        .listen
        .iter()
        .chain(&config.proxy.listen_tls)
        .filter(|_| !controller);
    for address in traffic.chain(&panel).chain(
        (config.admin.remote.as_ref())
            .filter(|_| config.shared_panel().is_none())
            .map(|remote| &remote.listen),
    ) {
        rakitra_proxy::check_address(*address)
            .with_context(|| format!("port {} ({address}) cannot be used", address.port()))?;
    }

    let mut additions = match stored {
        Some(additions) => additions,
        None => stored_additions(&config),
    };
    rakitra_control::load_feeds(&config, &mut additions);
    let snapshot = Snapshot::compile_with(&config, &additions)?;
    let recorder = Arc::new(Recorder::new(&config));
    let mut server = Server::new_with_opt_and_conf(
        None,
        ServerConf {
            threads: available_parallelism().map_or(1, usize::from),
            grace_period_seconds: Some(1),
            graceful_shutdown_timeout_seconds: Some(10),
            ..ServerConf::default()
        },
    );
    server.bootstrap();
    let mut proxy = None;
    let plane: Arc<dyn DataPlane> = if controller {
        Arc::new(Headless(Mutex::new(describe_snapshot(&snapshot))))
    } else {
        let (gateway, warnings) = Gateway::new(snapshot, recorder.clone())?;
        for warning in warnings {
            tracing::warn!(warning, "configuration");
        }
        rakitra_proxy::add_to_server(&mut server, gateway.clone(), &config.proxy)
            .map_err(|error| anyhow!("proxy: {error}"))?;
        proxy = Some(gateway.clone());
        Arc::new(Proxy(gateway))
    };
    tracing::info!(version = VERSION, listen = ?config.proxy.listen,
        listen_tls = ?config.proxy.listen_tls, ?panel, controller, "starting");
    let started_with = config.clone();
    let manager = Arc::new(Manager::new(path, yaml, config, plane, recorder));
    manager.started_with_revision(&revision);
    if let Some(gateway) = proxy {
        gateway.set_dns(manager.clone());
    }
    let api = Api::new(VERSION, manager.clone());
    server.add_service(background_service(
        "control",
        Control {
            config: started_with,
            panel,
            api,
            manager,
        },
    ));

    server.run(Default::default());
    Ok(())
}

/// The control plane: it checks configurations, but serves no traffic.
struct Headless(Mutex<Vec<App>>);

impl DataPlane for Headless {
    fn apps(&self) -> Vec<App> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn replace(&self, snapshot: Snapshot) -> Result<Vec<String>, String> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = describe_snapshot(&snapshot);
        Ok(Vec::new())
    }

    fn databases(&self) -> Vec<GeoDatabase> {
        Vec::new()
    }

    fn origin(&self, _ip: IpAddr) -> Origin {
        Origin::default()
    }

    fn locks(&self) -> Vec<Locked> {
        Vec::new()
    }

    fn unlock(&self, _id: u64) -> bool {
        false
    }

    fn schema(&self, _app: &str) -> Option<serde_json::Value> {
        None
    }

    fn set_panel_certificate(&self, _chain: &[u8], _key: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

fn describe_snapshot(snapshot: &Snapshot) -> Vec<App> {
    snapshot
        .apps
        .iter()
        .map(|app| App {
            name: app.config.name.clone(),
            domains: app.config.domains.clone(),
            mode: app.config.mode.to_string(),
            upstreams: Vec::new(),
            requests_per_second: 0.0,
            blocked: 0,
            paused_until: None,
            certificate: None,
        })
        .collect()
}

struct Proxy(Gateway);

impl DataPlane for Proxy {
    fn apps(&self) -> Vec<App> {
        self.0.status().into_iter().map(describe).collect()
    }

    fn replace(&self, snapshot: Snapshot) -> Result<Vec<String>, String> {
        self.0.replace(snapshot).map_err(|error| error.to_string())
    }

    fn databases(&self) -> Vec<GeoDatabase> {
        self.0.databases()
    }

    fn origin(&self, ip: IpAddr) -> Origin {
        self.0.origin(ip)
    }

    fn locks(&self) -> Vec<Locked> {
        self.0.locks()
    }

    fn unlock(&self, id: u64) -> bool {
        self.0.unlock(id)
    }

    fn schema(&self, app: &str) -> Option<serde_json::Value> {
        self.0.schema(app)
    }

    fn set_panel_certificate(&self, chain: &[u8], key: &[u8]) -> Result<(), String> {
        self.0.set_panel_certificate(chain, key)
    }

    fn panel_problem(&self) -> Option<IssueProblem> {
        self.0.panel_problem()
    }
}

/// Exceptions and access lists have to be known before the first request. The rules do not depend
/// on them, so a broken database does not keep the proxy from starting.
fn stored_additions(config: &Config) -> Additions {
    let read = async {
        let store = Store::connect(&config.storage).await?;
        let additions = store.additions().await;
        store.close().await;
        additions
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => runtime.block_on(read).map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    result.unwrap_or_else(|error| {
        tracing::error!(error, "exceptions and access lists were not loaded");
        Additions::default()
    })
}

fn describe(app: AppStatus) -> App {
    App {
        name: app.name,
        domains: app.domains,
        mode: match app.mode {
            Mode::Block => "block",
            Mode::Detect => "detect",
            Mode::Off => "off",
        }
        .into(),
        upstreams: app
            .endpoints
            .into_iter()
            .map(|endpoint| Upstream {
                address: endpoint.address.to_string(),
                backup: endpoint.backup,
                healthy: endpoint.healthy,
                active: endpoint.active,
            })
            .collect(),
        requests_per_second: 0.0,
        blocked: 0,
        paused_until: None,
        certificate: app.certificate.map(|certificate| Certificate {
            acme: certificate.acme,
            days_left: certificate.days_left,
            fingerprint: certificate.fingerprint,
            error: certificate.error,
        }),
    }
}

struct Control {
    config: Config,
    panel: Option<SocketAddr>,
    api: Api,
    manager: Arc<Manager>,
}

#[async_trait]
impl BackgroundService for Control {
    /// The proxy keeps serving when the control plane fails (NF-01).
    async fn start(&self, shutdown: ShutdownWatch) {
        tokio::join!(
            self.manager.run(shutdown.clone()),
            self.manager.clone().run_cluster(shutdown.clone()),
            self.manager.clone().run_ingress(shutdown.clone()),
            async {
                let socket = &self.config.admin.socket;
                let listener = match rakitra_control::bind_socket(socket).await {
                    Ok(listener) => listener,
                    Err(error) => return tracing::error!(%error, "management socket unavailable"),
                };
                let serving =
                    rakitra_control::serve_local(listener, self.api.local(), shutdown.clone());
                if let Err(error) = serving.await {
                    tracing::error!(%error, "management socket stopped");
                }
                let _ = std::fs::remove_file(socket);
            },
            async {
                let Some(address) = self.panel else { return };
                let router = self.api.panel();
                let served = rakitra_control::serve_panel(address, router, shutdown.clone()).await;
                if let Err(error) = served {
                    tracing::error!(%error, "web panel stopped");
                }
            },
            async {
                let served =
                    rakitra_control::serve_remote(&self.config, &self.api, shutdown.clone()).await;
                if let Err(error) = served {
                    tracing::error!(error, "remote access unavailable");
                }
            },
            rakitra_control::serve_vpn(&self.api, shutdown.clone()),
            async {
                let served =
                    rakitra_control::serve_shared(&self.config, &self.api, shutdown.clone()).await;
                if let Err(error) = served {
                    tracing::error!(error, "remote access through the proxy unavailable");
                }
            }
        );
    }
}
