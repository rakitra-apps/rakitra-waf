// SPDX-License-Identifier: AGPL-3.0-only
//! Applications from Ingress and Gateway API objects (OP-18).
//!
//! The controller asks the API of the cluster every few seconds and builds one application for
//! each host. The configuration file supplies everything else, and applications of its own, which
//! win over an object with the same host. One host has one backend: the one of `/`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rakitra_rules::{
    Additions, AppConfig, Config, KubernetesConfig, ModeName, TlsConfig, TlsVersion, UpstreamConfig,
};
use serde_json::Value;
use tokio::sync::watch;

use super::Manager;
use crate::outgoing::{self, Call};

const ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// Largest answer of the API.
const MOST: usize = 16 * 1024 * 1024;
const MODE: &str = "rakitra.io/mode";

/// The API of the cluster, reached with the account of this pod.
struct Api {
    base: String,
}

impl Api {
    fn new() -> Result<Self, String> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST")
            .map_err(|_| "not running inside Kubernetes")?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Ok(Self {
            base: format!("https://{host}:{port}"),
        })
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        // Read each time, because Kubernetes renews it.
        let token = crate::secrets::read(&Path::new(ACCOUNT).join("token")).await?;
        let ca = Path::new(ACCOUNT).join("ca.crt");
        let (status, body) = outgoing::call(Call {
            url: &format!("{}{path}", self.base),
            headers: &[("authorization", format!("Bearer {token}"))],
            method: None,
            body: None,
            ca: Some(&ca),
            limit: MOST,
            patience: Duration::from_secs(10),
        })
        .await?;
        if !status.is_success() {
            return Err(format!("Kubernetes answered HTTP {}", status.as_u16()));
        }
        serde_json::from_slice(&body).map_err(|error| error.to_string())
    }

    async fn list(
        &self,
        group: &str,
        namespace: Option<&str>,
        kind: &str,
    ) -> Result<Vec<Value>, String> {
        let path = match namespace {
            Some(namespace) => format!("{group}/namespaces/{namespace}/{kind}"),
            None => format!("{group}/{kind}"),
        };
        let mut answer = self.get(&path).await?;
        match answer["items"].take() {
            Value::Array(items) => Ok(items),
            _ => Ok(Vec::new()),
        }
    }
}

/// One host and where its requests go.
struct Route {
    host: String,
    namespace: String,
    service: String,
    port: Value,
    secret: Option<String>,
    mode: ModeName,
    /// When the object was made, in RFC 3339, which sorts as text.
    created: String,
}

fn created(object: &Value) -> String {
    text(&object["metadata"]["creationTimestamp"]).to_owned()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn mode(object: &Value) -> ModeName {
    match text(&object["metadata"]["annotations"][MODE]) {
        "block" => ModeName::Block,
        "off" => ModeName::Off,
        _ => ModeName::Detect,
    }
}

/// Names of Kubernetes objects only hold these characters. Anything else must not reach a path.
fn is_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && !value.contains("..")
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn ingress_routes(object: &Value, class: &str, found: &mut Vec<Route>) {
    let spec = &object["spec"];
    if text(&spec["ingressClassName"]) != class {
        return;
    }
    let namespace = text(&object["metadata"]["namespace"]);
    for rule in items(&spec["rules"]) {
        let host = text(&rule["host"]);
        let paths = items(&rule["http"]["paths"]);
        let path = paths
            .iter()
            .find(|path| text(&path["path"]) == "/")
            .or_else(|| paths.first());
        let Some(path) = path else { continue };
        if paths.len() > 1 {
            tracing::warn!(host, "only one backend for each host is used, the one of /");
        }
        let service = &path["backend"]["service"];
        let secret = items(&spec["tls"])
            .iter()
            .find(|tls| items(&tls["hosts"]).iter().any(|name| text(name) == host))
            .map(|tls| text(&tls["secretName"]).to_owned());
        let port = if service["port"]["number"].is_null() {
            service["port"]["name"].clone()
        } else {
            service["port"]["number"].clone()
        };
        found.push(Route {
            host: host.to_owned(),
            namespace: namespace.to_owned(),
            service: text(&service["name"]).to_owned(),
            port,
            secret,
            mode: mode(object),
            created: created(object),
        });
    }
}

fn open_to_all(gateway: &Value) -> bool {
    items(&gateway["spec"]["listeners"])
        .iter()
        .any(|listener| text(&listener["allowedRoutes"]["namespaces"]["from"]) == "All")
}

/// Routes of gateways with our class. TLS of a gateway listener is used for its routes.
fn gateway_routes(routes: &[Value], gateways: &[Value], class: &str, found: &mut Vec<Route>) {
    let ours: Vec<_> = gateways
        .iter()
        .filter(|gateway| text(&gateway["spec"]["gatewayClassName"]) == class)
        .collect();
    for route in routes {
        let namespace = text(&route["metadata"]["namespace"]);
        let gateway = items(&route["spec"]["parentRefs"])
            .iter()
            .find_map(|parent| {
                let at = parent["namespace"].as_str().unwrap_or(namespace);
                ours.iter().find(|gateway| {
                    text(&gateway["metadata"]["name"]) == text(&parent["name"])
                    && text(&gateway["metadata"]["namespace"]) == at
                    // As Kubernetes has it: routes of other namespaces only when a listener
                    // says so. Selectors are not read.
                    && (at == namespace || open_to_all(gateway))
                })
            });
        let Some(gateway) = gateway else { continue };
        let rules = items(&route["spec"]["rules"]);
        let is_root = |rule: &&Value| {
            let matches = items(&rule["matches"]);
            matches.is_empty() || matches.iter().any(|m| text(&m["path"]["value"]) == "/")
        };
        let rule = rules.iter().find(is_root).or_else(|| rules.first());
        let Some(backend) = rule.and_then(|rule| items(&rule["backendRefs"]).first()) else {
            continue;
        };
        // Services and secrets of another namespace need a ReferenceGrant, which is not read.
        if backend["namespace"]
            .as_str()
            .is_some_and(|other| other != namespace)
        {
            continue;
        }
        let own = text(&gateway["metadata"]["namespace"]) == namespace;
        let secret = items(&gateway["spec"]["listeners"])
            .iter()
            .filter(|_| own)
            .find_map(|listener| items(&listener["tls"]["certificateRefs"]).first())
            .map(|reference| text(&reference["name"]).to_owned());
        for host in items(&route["spec"]["hostnames"]) {
            found.push(Route {
                host: text(host).to_owned(),
                namespace: namespace.to_owned(),
                service: text(&backend["name"]).to_owned(),
                port: backend["port"].clone(),
                secret: secret.clone(),
                mode: mode(route),
                created: created(route),
            });
        }
    }
}

async fn port_of(api: &Api, route: &Route) -> Result<u16, String> {
    if let Some(number) = route.port.as_u64() {
        return u16::try_from(number).map_err(|_| "invalid port".into());
    }
    let service = api
        .get(&format!(
            "/api/v1/namespaces/{}/services/{}",
            route.namespace, route.service
        ))
        .await?;
    items(&service["spec"]["ports"])
        .iter()
        .find(|port| port["name"] == route.port)
        .and_then(|port| u16::try_from(port["port"].as_u64()?).ok())
        .ok_or_else(|| "the named port is not in the service".into())
}

fn keep(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    if fs::read(path).is_ok_and(|present| present == bytes) {
        return Ok(());
    }
    if let Some(folder) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)
            .map_err(failed)?;
    }
    let _ = fs::remove_file(path);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(failed)?;
    file.write_all(bytes).map_err(failed)
}

/// Writes the certificate of a secret into the data folder.
async fn certificate(
    api: &Api,
    data: &Path,
    namespace: &str,
    secret: &str,
    seen: &mut Vec<Vec<u8>>,
) -> Result<TlsConfig, String> {
    let object = api
        .get(&format!("/api/v1/namespaces/{namespace}/secrets/{secret}"))
        .await?;
    let part = |name: &str| {
        STANDARD
            .decode(text(&object["data"][name]))
            .map_err(|_| format!("secret {secret}: cannot read {name}"))
    };
    let (certificate, key) = (part("tls.crt")?, part("tls.key")?);
    let folder: PathBuf = data.join("tls");
    let base = format!("k8s-{namespace}-{secret}");
    let (crt_path, key_path) = (
        folder.join(format!("{base}.crt")),
        folder.join(format!("{base}.key")),
    );
    keep(&crt_path, &certificate)?;
    keep(&key_path, &key)?;
    seen.push(certificate);
    Ok(TlsConfig {
        certificate: Some(crt_path),
        key: Some(key_path),
        acme: false,
        min_version: TlsVersion::default(),
        redirect: true,
        hsts: false,
    })
}

fn app_name(host: &str, taken: &mut HashSet<String>) -> String {
    let base: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    let mut name = format!("k8s-{}", base.trim_matches('-'));
    let mut number = 2;
    while !taken.insert(name.clone()) {
        name = format!("k8s-{}-{number}", base.trim_matches('-'));
        number += 1;
    }
    name
}

/// The applications the objects describe, and the certificates they use.
async fn discover(
    api: &Api,
    settings: &KubernetesConfig,
    base: &Config,
    data: &Path,
) -> Result<(Vec<AppConfig>, Vec<Vec<u8>>), String> {
    let namespace = settings.namespace.as_deref();
    let mut routes = Vec::new();
    for ingress in api
        .list("/apis/networking.k8s.io/v1", namespace, "ingresses")
        .await?
    {
        ingress_routes(&ingress, &settings.class, &mut routes);
    }
    if settings.gateway_api {
        let group = "/apis/gateway.networking.k8s.io/v1";
        let gateways = api.list(group, namespace, "gateways").await?;
        let http = api.list(group, namespace, "httproutes").await?;
        gateway_routes(&http, &gateways, &settings.class, &mut routes);
    }
    // A host belongs to the oldest object that names it, so that nobody takes over the host of
    // someone else by making a new one.
    routes.sort_by(|a, b| {
        (&a.host, &a.created, &a.namespace, &a.service).cmp(&(
            &b.host,
            &b.created,
            &b.namespace,
            &b.service,
        ))
    });
    let mut domains: HashSet<String> = base
        .apps
        .iter()
        .flat_map(|app| app.domains.iter().map(|domain| domain.to_ascii_lowercase()))
        .collect();
    let mut names: HashSet<String> = base.apps.iter().map(|app| app.name.clone()).collect();
    let mut apps = Vec::new();
    let mut certificates = Vec::new();
    let mut used = BTreeMap::new();
    for route in routes {
        let named = is_name(&route.host)
            && is_name(&route.namespace)
            && is_name(&route.service)
            && route.secret.as_ref().is_none_or(|secret| is_name(secret));
        if !named || !domains.insert(route.host.clone()) {
            tracing::warn!(
                host = route.host,
                "route skipped: no usable host, or it is taken"
            );
            continue;
        }
        let port = match port_of(api, &route).await {
            Ok(port) => port,
            Err(error) => {
                tracing::warn!(host = route.host, error, "route skipped");
                continue;
            }
        };
        let tls = match &route.secret {
            Some(secret) => {
                let key = (route.namespace.clone(), secret.clone());
                if !used.contains_key(&key) {
                    let tls =
                        certificate(api, data, &route.namespace, secret, &mut certificates).await;
                    used.insert(key.clone(), tls);
                }
                match used.get(&key) {
                    Some(Ok(tls)) => Some(tls.clone()),
                    Some(Err(error)) => {
                        tracing::warn!(host = route.host, error, "served without TLS");
                        None
                    }
                    None => None,
                }
            }
            None => None,
        };
        let mut app = AppConfig::example();
        app.name = app_name(&route.host, &mut names);
        app.domains = vec![route.host];
        app.upstreams = vec![UpstreamConfig {
            address: format!(
                "{}.{}.svc.{}:{port}",
                route.service, route.namespace, settings.cluster_domain
            ),
            weight: 1,
            backup: false,
        }];
        // Kubernetes already checks the pods behind a service.
        app.health_check = None;
        app.tls = tls;
        app.mode = route.mode;
        apps.push(app);
    }
    Ok((apps, certificates))
}

impl Manager {
    /// Keeps the applications in step with the cluster. Returns right away without `kubernetes`
    /// in the configuration.
    pub async fn run_ingress(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let Some(settings) = self.started.kubernetes.clone() else {
            return;
        };
        let api = match Api::new() {
            Ok(api) => api,
            Err(error) => return tracing::error!(error, "Kubernetes unavailable"),
        };
        let base = self.started.clone();
        let data = match crate::backup::data_folder(&base) {
            Ok(data) => data,
            Err(error) => return tracing::error!(error, "Kubernetes unavailable"),
        };
        // Compared as text: applications have no equality of their own.
        let mut present = String::new();
        let mut problem = String::new();
        loop {
            // While the API cannot be reached, the last applications keep being served.
            let outcome = match discover(&api, &settings, &base, &data).await {
                Ok(found) if present == format!("{found:?}") => Ok(()),
                Ok(found) => match self.take_apps(&base, &found.0).await {
                    Ok(()) => {
                        tracing::info!(apps = found.0.len(), "applications from Kubernetes");
                        present = format!("{found:?}");
                        Ok(())
                    }
                    Err(error) => Err(error),
                },
                Err(error) => Err(error),
            };
            let now = outcome.err().unwrap_or_default();
            if !now.is_empty() && now != problem {
                tracing::warn!(problem = now, "keeping the present applications");
            }
            problem = now;
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(settings.interval_seconds.into())) => {}
                _ = shutdown.wait_for(|stop| *stop) => return,
            }
        }
    }

    async fn take_apps(&self, base: &Config, found: &[AppConfig]) -> Result<(), String> {
        let mut config = base.clone();
        config.apps.extend(found.iter().cloned());
        let (config, yaml) = config.assemble().map_err(|error| error.to_string())?;
        let additions = match self.store.get() {
            Some(store) => store.additions().await.map_err(|error| error.to_string())?,
            None => Additions::default(),
        };
        self.adopt(yaml, config, additions)
            .await
            .map(drop)
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_ingresses_and_routes_of_its_own_class() {
        let ingress = |class: &str| {
            json!({
                "metadata": { "namespace": "shop", "annotations": { "rakitra.io/mode": "block" } },
                "spec": {
                    "ingressClassName": class,
                    "tls": [{ "hosts": ["shop.test"], "secretName": "shop-tls" }],
                    "rules": [{ "host": "shop.test", "http": { "paths": [
                        { "path": "/api", "backend": { "service": { "name": "api", "port": { "number": 1 } } } },
                        { "path": "/", "backend": { "service": { "name": "web", "port": { "number": 80 } } } }
                    ] } }]
                }
            })
        };
        let mut found = Vec::new();
        ingress_routes(&ingress("other"), "rakitra", &mut found);
        assert!(found.is_empty());
        ingress_routes(&ingress("rakitra"), "rakitra", &mut found);
        let route = &found[0];
        assert_eq!((&*route.service, &*route.namespace), ("web", "shop"));
        assert_eq!(route.secret.as_deref(), Some("shop-tls"));
        assert_eq!(route.mode, ModeName::Block);

        let gateway = json!({
            "metadata": { "name": "edge", "namespace": "infra" },
            "spec": { "gatewayClassName": "rakitra",
                      "listeners": [{ "tls": { "certificateRefs": [{ "name": "secret" }] } }] }
        });
        let mut open = gateway.clone();
        open["spec"]["listeners"][0]["allowedRoutes"] = json!({ "namespaces": { "from": "All" } });
        let http = json!({
            "metadata": { "namespace": "shop" },
            "spec": {
                "parentRefs": [{ "name": "edge", "namespace": "infra" }],
                "hostnames": ["blog.test"],
                "rules": [{ "backendRefs": [{ "name": "blog", "port": 8080 }] }]
            }
        });
        let mut found = Vec::new();
        // A gateway of another namespace does not take the route unless it says so.
        gateway_routes(
            std::slice::from_ref(&http),
            &[gateway],
            "rakitra",
            &mut found,
        );
        assert!(found.is_empty());
        let mut elsewhere = http.clone();
        elsewhere["spec"]["rules"][0]["backendRefs"][0]["namespace"] = json!("other");
        gateway_routes(
            &[elsewhere],
            std::slice::from_ref(&open),
            "rakitra",
            &mut found,
        );
        assert!(found.is_empty());
        gateway_routes(&[http], &[open], "rakitra", &mut found);
        // A route does not get the certificate of a gateway in another namespace.
        assert_eq!(found[0].secret, None);
        assert_eq!(found[0].mode, ModeName::Detect);
    }

    #[test]
    fn names_that_could_leave_a_path_are_refused() {
        for name in ["shop", "a.b-c"] {
            assert!(is_name(name), "{name}");
        }
        for name in ["", "..", "a/b", "a..b", "A", "a?x=1", "a%2f"] {
            assert!(!is_name(name), "{name}");
        }
    }
}
