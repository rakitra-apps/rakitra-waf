// SPDX-License-Identifier: AGPL-3.0-only
//! Opens and closes the panel for other computers.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use rakitra_client::{
    PanelCertificate, Plan, RemoteAccess, RemoteChange, VpnAccess, VpnChange, VpnPanel,
};
use rakitra_rules::{
    ClientIpConfig, ClusterRole, Config, RemoteConfig, VpnConfig, edit_acme, edit_remote, edit_vpn,
    is_internal,
};

use super::certificates::{Saved, distrust};
use super::{Manager, Outcome, Refusal, Target, running};
use crate::doctor::own_addresses;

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
        let problem = self.plane.panel_problem().filter(|_| remote.acme);
        Some(RemoteAccess {
            listen: remote.listen.to_string(),
            urls: remote.names.iter().map(url).collect(),
            allow: remote.allow.iter().map(ToString::to_string).collect(),
            trusted_proxies: (remote.client_ip.trusted_proxies.iter())
                .map(ToString::to_string)
                .collect(),
            client_ip_header: remote.client_ip.header.clone(),
            acme: remote.acme,
            own_certificate: certificate.as_ref().is_some_and(|(_, own)| *own),
            certificate: (remote.certificate.as_ref()).map(|path| path.display().to_string()),
            key: (remote.key.as_ref()).map(|path| path.display().to_string()),
            days_left: certificate.as_ref().map(|(info, _)| info.days_left),
            fingerprint: certificate.map(|(info, _)| info.fingerprint),
            error,
            acme_error: problem.as_ref().map(|problem| problem.error.clone()),
            acme_retry: problem.and_then(|problem| {
                let time = problem.retry.duration_since(std::time::UNIX_EPOCH).ok()?;
                i64::try_from(time.as_millis()).ok()
            }),
            level: level(remote).into(),
        })
    }

    pub(crate) fn vpn(&self) -> &crate::vpn::Listener {
        &self.vpn
    }

    /// Where the panel is on this server, also in the VPN.
    pub(crate) fn panel_port(&self) -> u16 {
        self.started.admin.listen.port()
    }

    pub(crate) async fn vpn_access(&self) -> VpnAccess {
        let vpn = self.active.lock().await.config.admin.vpn.clone();
        VpnAccess {
            open: vpn.map(|vpn| VpnPanel {
                address: vpn.address.to_string(),
                url: format!("http://{}", SocketAddr::new(vpn.address, self.panel_port())),
                allow: vpn.allow.iter().map(ToString::to_string).collect(),
                error: self.vpn.error(),
            }),
            interfaces: crate::vpn::interfaces(&own_addresses()),
        }
    }

    pub(crate) async fn set_vpn_access(&self, change: &VpnChange, actor: &str) -> Outcome<Plan> {
        let new = change.enabled.then(|| vpn(change)).transpose()?;
        let mut active = self.active.lock().await;
        let store = self.store()?;
        if new.is_some() && !active.config.admin.web_ui {
            return Err(Refusal::Invalid(
                "the web panel is off (admin.web_ui)".into(),
            ));
        }
        let yaml = edit_vpn(&active.yaml, new.as_ref())?;
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &yaml,
            exceptions: running(&all),
            note: match new {
                Some(_) => "changed access to the panel in the VPN",
                None => "closed the panel in the VPN",
            },
            actor,
        };
        let (dry_run, accept) = (change.dry_run, change.accept_loosening);
        self.change(&mut active, store, all, target, dry_run, accept)
            .await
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
        let mut new = change
            .enabled
            .then(|| remote(change, old, &active.config))
            .transpose()?;
        let upload = change.upload.as_ref();
        let upload = upload.filter(|_| change.source == Some(PanelCertificate::Upload));
        let checked = match (new.as_mut(), upload) {
            (Some(new), Some(upload)) => {
                let checked = self.check_upload("_panel", &new.names, upload)?;
                new.certificate = Some(checked.certificate.clone());
                new.key = Some(checked.key.clone());
                Some(checked)
            }
            _ => None,
        };
        let mut warnings = Vec::new();
        if let (Some(new), Some(PanelCertificate::Files)) = (&new, change.source) {
            let (info, chain) = crate::remote::chosen(new)
                .map_err(|error| Refusal::Invalid(format!("certificate: {error}")))?;
            if !info.uncovered.is_empty() {
                warnings.push(format!(
                    "the certificate is not valid for {}, so browsers will reject it",
                    info.uncovered.join(", ")
                ));
            }
            warnings.extend(distrust(&chain));
        }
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
                    Refusal::Invalid(
                        "accept the terms of Let's Encrypt first (--accept-terms)".into(),
                    )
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
        let mut saved = Saved::default();
        if let Some(checked) = checked.as_ref().filter(|_| !dry_run) {
            checked.save(&mut saved)?;
        }
        let mut plan = self
            .change(&mut active, store, all, target, dry_run, accept)
            .await?;
        if plan.applied {
            saved.keep();
        }
        if dry_run {
            plan.warnings.extend(warnings);
            plan.warnings
                .extend(checked.into_iter().flat_map(|item| item.warnings));
        }
        Ok(plan)
    }
}

/// How many people can reach the sign-in page.
fn level(remote: &RemoteConfig) -> &'static str {
    match remote.allow.as_slice() {
        [] => "danger",
        some if some.iter().all(is_internal) => "safe",
        _ => "warning",
    }
}

fn vpn(change: &VpnChange) -> Outcome<VpnConfig> {
    let address = change.address.trim();
    let address: IpAddr = address.parse().map_err(|_| {
        Refusal::Invalid(format!(
            "\"{address}\" must be the IP of this server in the VPN, e.g. 10.8.0.1"
        ))
    })?;
    // Behind NAT, the internet also reaches private addresses.
    if own_addresses().contains(&address) {
        return Err(Refusal::Invalid(format!(
            "{address} leads to the internet, so it is not the address in the VPN. Without TLS, \
             passwords could be read there"
        )));
    }
    Ok(VpnConfig {
        address,
        allow: change.allow.iter().map(network).collect::<Outcome<_>>()?,
    })
}

fn network(text: impl AsRef<str>) -> Outcome<ipnet::IpNet> {
    let text = text.as_ref().trim();
    let single = || text.parse::<IpAddr>().map(Into::into);
    text.parse().or_else(|_| single()).map_err(|_| {
        Refusal::Invalid(format!(
            "\"{text}\" is not an IP or a network such as 203.0.113.0/24"
        ))
    })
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
    let mut client_ip = old.map(|old| old.client_ip.clone()).unwrap_or_default();
    if let Some(proxies) = &change.trusted_proxies {
        client_ip.trusted_proxies = proxies.iter().map(network).collect::<Outcome<_>>()?;
    }
    if let Some(header) = &change.client_ip_header {
        client_ip.header = match header.trim() {
            "" => ClientIpConfig::default().header,
            header => header.to_ascii_lowercase(),
        };
    }
    let is_ip = |name: &String| name.trim().parse::<IpAddr>().is_ok();
    let path = |text: &Option<String>| {
        let text = text.as_deref().map(str::trim);
        text.filter(|text| !text.is_empty()).map(PathBuf::from)
    };
    let present = |old: &RemoteConfig| (old.acme, old.certificate.clone(), old.key.clone());
    let (acme, certificate, key) = match change.source {
        Some(PanelCertificate::Keep) => match old {
            Some(old) => present(old),
            None => (!change.names.iter().any(is_ip), None, None),
        },
        Some(PanelCertificate::Acme) => (true, None, None),
        Some(PanelCertificate::Own) => (false, None, None),
        Some(PanelCertificate::Upload) if change.upload.is_none() => {
            return Err(Refusal::Invalid("choose a certificate and its key".into()));
        }
        Some(PanelCertificate::Upload) => (false, None, None),
        Some(PanelCertificate::Files) => {
            let (Some(certificate), Some(key)) = (path(&change.certificate), path(&change.key))
            else {
                return Err(Refusal::Invalid("choose a certificate and its key".into()));
            };
            (false, Some(certificate), Some(key))
        }
        None if change.acme => (true, None, None),
        // Files that a person chose stay.
        None => match old {
            Some(old) => (false, old.certificate.clone(), old.key.clone()),
            None => (false, None, None),
        },
    };
    Ok(RemoteConfig {
        listen,
        names: change
            .names
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect(),
        acme,
        certificate,
        key,
        allow: change.allow.iter().map(network).collect::<Outcome<_>>()?,
        client_ip,
    })
}
