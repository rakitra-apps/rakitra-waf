// SPDX-License-Identifier: AGPL-3.0-only
//! Opens and closes the panel for other computers.

use std::net::{IpAddr, SocketAddr};

use rakitra_client::{Plan, RemoteAccess, RemoteChange};
use rakitra_rules::{ClusterRole, Config, RemoteConfig, edit_acme, edit_remote};

use super::{Manager, Outcome, Refusal, Target, running};

/// For a panel that cannot share the address of the proxy.
const OWN_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 9443);

impl Manager {
    pub(crate) fn set_panel_certificate(&self, chain: &[u8], key: &[u8]) -> Result<(), String> {
        self.plane.set_panel_certificate(chain, key)
    }

    /// Absent when it is closed.
    pub(crate) async fn remote_access(&self) -> Option<RemoteAccess> {
        let config = self.active.lock().await.config.clone();
        let remote = config.admin.remote.as_ref()?;
        let port = match config.shared_panel() {
            Some(_) => config.proxy.https_port,
            None => remote.listen.port(),
        };
        let port = match port {
            443 => String::new(),
            port => format!(":{port}"),
        };
        let url = |name: &String| match name.contains(':') {
            true => format!("https://[{name}]{port}"),
            false => format!("https://{name}{port}"),
        };
        let found = crate::remote::inspect(&config, remote);
        let (certificate, error) = match found {
            Ok(found) => (Some(found), None),
            Err(error) => (None, Some(error)),
        };
        Some(RemoteAccess {
            listen: remote.listen.to_string(),
            urls: remote.names.iter().map(url).collect(),
            allow: remote.allow.iter().map(ToString::to_string).collect(),
            acme: remote.acme,
            own_certificate: certificate.as_ref().is_some_and(|(_, own)| *own),
            days_left: certificate.as_ref().map(|(info, _)| info.days_left),
            fingerprint: certificate.map(|(info, _)| info.fingerprint),
            error,
        })
    }

    pub(crate) async fn set_remote_access(
        &self,
        change: &RemoteChange,
        actor: &str,
    ) -> Outcome<Plan> {
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let old = active.config.admin.remote.as_ref();
        let mut yaml = active.yaml.clone();
        let new = change
            .enabled
            .then(|| remote(change, old, &active.config))
            .transpose()?;
        if let Some(new) = &new {
            let mut proxy = active.config.proxy.listen_tls.iter();
            let shared = proxy.any(|address| *address == new.listen);
            if !shared && old.is_none_or(|old| old.listen != new.listen) {
                rakitra_proxy::check_address(new.listen).map_err(|error| {
                    Refusal::Invalid(format!("{} cannot be used: {error}", new.listen))
                })?;
            }
            if new.acme && active.config.acme.is_none() {
                let consent = change.consent.as_ref().ok_or_else(|| {
                    Refusal::Invalid("accept the terms of Let's Encrypt first".into())
                })?;
                yaml = edit_acme(&yaml, &self.acme(consent)?)?;
            }
        }
        yaml = edit_remote(&yaml, new.as_ref())?;
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &yaml,
            exceptions: running(&all),
            note: if change.enabled {
                "changed access to the panel from other computers"
            } else {
                "closed the panel for other computers"
            },
            actor,
        };
        let (dry_run, accept) = (change.dry_run, change.accept_loosening);
        self.change(&mut active, store, all, target, dry_run, accept)
            .await
    }
}

/// Where the panel is when nobody chose an address. The proxy recognizes it by its domain, so that
/// no other port has to be open. That does not work with an IP.
fn usual_address(names: &[String], config: &Config) -> SocketAddr {
    let has_ip = names
        .iter()
        .any(|name| name.trim().parse::<IpAddr>().is_ok());
    let controller =
        (config.cluster.as_ref()).is_some_and(|cluster| cluster.role == ClusterRole::Controller);
    match config.proxy.listen_tls.first() {
        Some(address) if !has_ip && !controller => *address,
        _ => OWN_ADDRESS,
    }
}

fn remote(
    change: &RemoteChange,
    old: Option<&RemoteConfig>,
    config: &Config,
) -> Outcome<RemoteConfig> {
    let listen = match change.listen.trim() {
        "" => usual_address(&change.names, config),
        listen => listen.parse().map_err(|_| {
            Refusal::Invalid(format!(
                "address \"{listen}\" must be written as IP:port, e.g. 0.0.0.0:443"
            ))
        })?,
    };
    let network = |text: &String| {
        let text = text.trim();
        let single = || text.parse::<IpAddr>().map(Into::into);
        text.parse().or_else(|_| single()).map_err(|_| {
            Refusal::Invalid(format!(
                "\"{text}\" is not an IP or a network such as 203.0.113.0/24"
            ))
        })
    };
    // Files that a person chose stay, unless Let's Encrypt takes over.
    let files = old.filter(|_| !change.acme);
    Ok(RemoteConfig {
        listen,
        names: change
            .names
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect(),
        acme: change.acme,
        certificate: files.and_then(|old| old.certificate.clone()),
        key: files.and_then(|old| old.key.clone()),
        allow: change.allow.iter().map(network).collect::<Outcome<_>>()?,
    })
}
