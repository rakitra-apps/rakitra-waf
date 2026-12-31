// SPDX-License-Identifier: AGPL-3.0-only
//! Providers whose DNS records can be managed from here.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::is_internal;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Where visitors reach this server. A server behind NAT cannot see that itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<DnsProviderConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProviderConfig {
    pub name: String,
    pub kind: DnsKind,
    /// The token, or a JSON object when the provider wants more than one value.
    pub token_file: PathBuf,
    /// Only for a proxy of one's own in front of the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsKind {
    Cloudflare,
    Route53,
    Porkbun,
    Infomaniak,
    Ovhcloud,
    Digitalocean,
    Azure,
    Alibaba,
    Tencent,
    Spaceship,
    Hetzner,
}

impl DnsKind {
    pub const ALL: [Self; 11] = [
        Self::Cloudflare,
        Self::Route53,
        Self::Porkbun,
        Self::Infomaniak,
        Self::Ovhcloud,
        Self::Digitalocean,
        Self::Azure,
        Self::Alibaba,
        Self::Tencent,
        Self::Spaceship,
        Self::Hetzner,
    ];

    /// How the configuration and the API write it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Route53 => "route53",
            Self::Porkbun => "porkbun",
            Self::Infomaniak => "infomaniak",
            Self::Ovhcloud => "ovhcloud",
            Self::Digitalocean => "digitalocean",
            Self::Azure => "azure",
            Self::Alibaba => "alibaba",
            Self::Tencent => "tencent",
            Self::Spaceship => "spaceship",
            Self::Hetzner => "hetzner",
        }
    }

    pub fn find(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Where its API is. OVHcloud has one for each region, and this is the one of Europe.
    pub fn api(self) -> &'static str {
        match self {
            Self::Cloudflare => "https://api.cloudflare.com/client/v4",
            Self::Route53 => "https://route53.amazonaws.com",
            Self::Porkbun => "https://api.porkbun.com/api/json/v3",
            Self::Infomaniak => "https://api.infomaniak.com",
            Self::Ovhcloud => "https://eu.api.ovh.com/1.0",
            Self::Digitalocean => "https://api.digitalocean.com",
            Self::Azure => "https://management.azure.com",
            Self::Alibaba => "https://alidns.aliyuncs.com",
            Self::Tencent => "https://dnspod.tencentcloudapi.com",
            Self::Spaceship => "https://spaceship.dev/api",
            Self::Hetzner => "https://api.hetzner.cloud/v1",
        }
    }
}

impl DnsProviderConfig {
    pub fn api(&self) -> &str {
        match &self.api {
            Some(api) => api.trim_end_matches('/'),
            None => self.kind.api(),
        }
    }
}

impl DnsConfig {
    pub(crate) fn problems(&self, problems: &mut Vec<String>) {
        for address in &self.addresses {
            if is_internal(&(*address).into()) || address.is_unspecified() {
                problems.push(format!(
                    "dns.addresses: {address} is not public, so visitors cannot reach it"
                ));
            }
        }
        for (index, provider) in self.providers.iter().enumerate() {
            let name = &provider.name;
            let valid = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
            if name.is_empty() || name.len() > 40 || !name.bytes().all(valid) {
                problems.push(format!(
                    "dns.providers: name \"{name}\" may only have letters, digits, - and _"
                ));
            }
            if self.providers[..index].iter().any(|one| one.name == *name) {
                problems.push(format!("dns.providers: name \"{name}\" is used twice"));
            }
            // The token goes there.
            let api = provider.api();
            let near = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"];
            if !api.starts_with("https://") && !near.iter().any(|start| api.starts_with(start)) {
                problems.push(format!(
                    "dns.providers {name}: api must start with https://"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_one_name_for_each_kind() {
        for kind in DnsKind::ALL {
            let written = serde_json::to_value(kind).unwrap();
            assert_eq!(written, kind.name());
            assert_eq!(DnsKind::find(kind.name()), Some(kind));
            assert!(kind.api().starts_with("https://"));
        }
        assert_eq!(DnsKind::find("namecheap"), None);
    }
}
