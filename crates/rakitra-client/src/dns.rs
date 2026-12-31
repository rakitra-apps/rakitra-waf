// SPDX-License-Identifier: AGPL-3.0-only
//! DNS records at a provider.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::ToSchema;

/// What is set up, without tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DnsOverview {
    /// Public addresses of this server.
    pub addresses: Vec<String>,
    pub providers: Vec<DnsProvider>,
    /// Every provider that can be connected, and how it does things.
    pub kinds: Vec<DnsProviderKind>,
}

impl DnsOverview {
    pub fn kind(&self, name: &str) -> Option<&DnsProviderKind> {
        self.kinds.iter().find(|one| one.kind == name)
    }
}

/// What is different from provider to provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DnsProviderKind {
    #[schema(example = "cloudflare")]
    pub kind: String,
    #[schema(example = "Cloudflare")]
    pub title: String,
    /// What has to be entered to connect it, in the words of the provider.
    pub credentials: Vec<DnsCredential>,
    /// How to get that there.
    pub steps: Vec<String>,
    /// The page where the first step begins.
    pub link: String,
    /// Kinds of records that can be made.
    pub types: Vec<DnsType>,
    /// What the provider calls the name of a record.
    pub name_label: String,
    pub value_label: String,
    /// Absent when records cannot have a comment.
    pub comment_label: Option<String>,
    pub ttl: DnsTtl,
    /// Whether visitors can go through its proxy.
    pub proxy: bool,
    pub tags: bool,
    /// Whether a CNAME can be answered with an IP.
    pub flatten: bool,
    /// Whether DNSSEC can be turned on and off here.
    pub dnssec: bool,
    /// Records of the same name and type always have the same TTL.
    pub sets: bool,
}

/// One value of an account, for example a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsCredential {
    #[schema(example = "token")]
    pub name: String,
    #[schema(example = "API token")]
    pub label: String,
    pub secret: bool,
    /// The only values that are possible, unless it is empty.
    pub choices: Vec<DnsChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsChoice {
    pub value: String,
    pub label: String,
    /// Its page for the first step, when that is another one.
    pub link: String,
}

/// Seconds that others may remember a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsTtl {
    pub min: u32,
    pub max: u32,
    /// For a new record.
    pub usual: u32,
    /// Whether 1 lets the provider choose.
    pub automatic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsProvider {
    pub name: String,
    #[schema(example = "cloudflare")]
    pub kind: String,
    /// Why its token cannot be read.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DnsType {
    #[schema(example = "MX")]
    pub name: String,
    /// Whether visitors can go through the proxy of the provider.
    pub proxiable: bool,
    /// Whether `priority` is needed.
    pub priority: bool,
    /// The largest priority that the provider accepts.
    pub priority_max: u16,
    /// What `data` consists of. When it is empty, the value is in `content`.
    pub fields: Vec<DnsField>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct DnsField {
    pub name: String,
    pub number: bool,
    pub min: f64,
    pub max: f64,
    /// The only values that are possible, unless it is empty.
    pub choices: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsSettingsChange {
    /// Public addresses of this server. When it is absent, they stay as they are.
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    /// Added, or changed when there is one with this name.
    #[serde(default)]
    pub provider: Option<DnsProviderChange>,
    /// Name of a provider that is not used any more. Its records stay.
    #[serde(default)]
    pub remove: Option<String>,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsProviderChange {
    #[schema(example = "cloudflare")]
    pub name: String,
    #[schema(example = "cloudflare")]
    pub kind: String,
    /// All values in `credentials` of its kind. The present ones stay when it is absent. They are
    /// never sent back.
    #[serde(default)]
    pub credentials: Option<BTreeMap<String, String>>,
}

/// One of both: a provider that is set up, or credentials to try first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsTest {
    #[serde(default)]
    pub provider: Option<String>,
    /// Needed with `credentials`, unless there is such a provider already.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub credentials: Option<BTreeMap<String, String>>,
}

/// The addresses that the internet sees when this server connects to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsAddresses {
    pub found: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsZones {
    pub zones: Vec<DnsZone>,
    /// Providers that did not answer, and why.
    pub problems: Vec<String>,
}

/// A domain at a provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsZone {
    pub provider: String,
    #[schema(example = "cloudflare")]
    pub kind: String,
    #[schema(example = "example.com")]
    pub name: String,
    /// `active` when the internet asks this provider, and `unknown` when that could not be found
    /// out.
    pub status: String,
    /// The proxy is paused for the whole domain.
    pub paused: bool,
    pub name_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsZoneDetail {
    pub zone: DnsZone,
    pub dnssec: Option<Dnssec>,
    /// Whether every CNAME is answered with an IP. Only on paid plans, and absent when the provider
    /// cannot do it.
    pub flatten_all: Option<bool>,
    /// What could not be read, and why.
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Dnssec {
    /// `active`, `pending`, `disabled`, `pending-disabled` or `error`.
    pub status: String,
    /// For the company where the domain was bought.
    pub ds: Option<String>,
    pub key_tag: Option<u32>,
    pub algorithm: Option<String>,
    pub digest_type: Option<String>,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsQuery {
    /// A part of the name, value or comment.
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub proxied: Option<bool>,
    /// From 1.
    #[serde(default)]
    pub page: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsRecords {
    pub records: Vec<DnsRecord>,
    pub total: u64,
    pub page: u32,
    pub pages: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsRecord {
    /// Absent for a new one.
    #[serde(default)]
    pub id: Option<String>,
    #[schema(example = "A")]
    pub kind: String,
    /// The whole name, only its beginning, or `@` for the domain itself.
    #[schema(example = "shop.example.com")]
    pub name: String,
    #[serde(default)]
    pub content: String,
    /// For kinds with `fields`.
    #[serde(default)]
    #[schema(value_type = Option<std::collections::HashMap<String, Value>>)]
    pub data: Option<Map<String, Value>>,
    #[serde(default)]
    pub priority: Option<u16>,
    /// Seconds, or 1 to let the provider choose.
    #[serde(default = "automatic")]
    pub ttl: u32,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default)]
    pub comment: String,
    /// `name:value`. Only on paid plans.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Answer a CNAME with an IP. Only on paid plans.
    #[serde(default)]
    pub flatten: bool,
    /// The proxy only answers with IPv4.
    #[serde(default)]
    pub ipv4_only: bool,
    #[serde(default)]
    pub ipv6_only: bool,
    /// When it was changed, as the provider writes it.
    #[serde(default)]
    pub modified: String,
    /// Why it can only be changed at the provider.
    #[serde(default)]
    pub locked: Option<String>,
    /// It is turned off at the provider, so nobody gets it as an answer.
    #[serde(default)]
    pub off: bool,
}

fn automatic() -> u32 {
    1
}

impl DnsRecord {
    /// The value and everything that differs from an ordinary record, in one line.
    pub fn text(&self) -> String {
        let mut text = self.content.clone();
        if let Some(data) = self.data.as_ref().filter(|_| text.is_empty()) {
            text = data_text(data);
        }
        let mut more = Vec::new();
        more.extend(self.priority.map(|priority| format!("priority {priority}")));
        more.extend(self.proxied.then(|| "proxied".into()));
        more.extend((self.ttl > 1).then(|| format!("TTL {}", self.ttl)));
        more.extend(self.flatten.then(|| "flattened".into()));
        more.extend(self.ipv4_only.then(|| "only IPv4".into()));
        more.extend(self.ipv6_only.then(|| "only IPv6".into()));
        more.extend((!self.tags.is_empty()).then(|| format!("tags {}", self.tags.join(", "))));
        more.extend(self.off.then(|| "turned off".into()));
        more.extend(
            self.locked
                .is_some()
                .then(|| "cannot be changed here".into()),
        );
        more.extend((!self.comment.is_empty()).then(|| format!("comment \"{}\"", self.comment)));
        if !more.is_empty() {
            text = format!("{text} ({})", more.join(", "));
        }
        text
    }
}

/// Everything happens, or nothing does. Providers that take one change at a time are brought back
/// to where they were when a later one fails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsChange {
    #[serde(default)]
    pub add: Vec<DnsRecord>,
    #[serde(default)]
    pub change: Vec<DnsReplacement>,
    /// As they were shown. They only go when nobody changed them since.
    #[serde(default)]
    pub remove: Vec<DnsRecord>,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    /// Go on although the preview had warnings.
    #[serde(default)]
    pub accept_warnings: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsReplacement {
    /// As it was shown. It only changes when nobody else changed it since.
    pub before: DnsRecord,
    pub after: DnsRecord,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsImport {
    /// In the format of BIND.
    pub file: String,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_warnings: bool,
}

/// What is absent stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsZoneChange {
    #[serde(default)]
    pub dnssec: Option<bool>,
    #[serde(default)]
    pub flatten_all: Option<bool>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_warnings: bool,
}

/// Asks where domains lead, or makes them lead to this server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsLinkRequest {
    #[schema(example = json!(["shop.example.com"]))]
    pub domains: Vec<String>,
    /// Whether visitors go through the proxy of the provider. Its usual choice when absent.
    #[serde(default)]
    pub proxied: Option<bool>,
    /// To the address of the panel in the VPN, instead of the public addresses. Never proxied.
    #[serde(default)]
    pub vpn: bool,
    /// Records in `before` of the check that may go. Other records that lead elsewhere stay.
    #[serde(default)]
    pub replace: Vec<DnsRecord>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsLinks {
    pub domains: Vec<DnsLink>,
    /// Present when visitors of one of the domains come through a proxy of the provider. The
    /// application has to trust it, or all visitors seem to have the same address.
    pub proxy: Option<DnsProxy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsLink {
    pub domain: String,
    /// `here`: nothing to do. `add`: the records in `after` are missing. `elsewhere`: the records
    /// in `before` lead to another place. `manual`: no provider here has the domain, so the records
    /// in `after` have to be made by hand. `unknown`: a CDN is in front, which hides where it
    /// leads. `done`: the records were made. `failed`: see `note`.
    #[schema(example = "add")]
    pub state: String,
    /// Where the domain is managed.
    pub zone: Option<String>,
    pub before: Vec<DnsRecord>,
    pub after: Vec<DnsRecord>,
    /// Whether visitors come through the proxy of the provider, now or afterwards.
    pub proxied: bool,
    /// Whether that can be chosen for the records in `after`.
    pub proxiable: bool,
    pub note: Option<String>,
}

impl DnsLinks {
    /// Whether something is left to do for someone, or for the provider.
    pub fn has(&self, state: &str) -> bool {
        self.domains.iter().any(|link| link.state == state)
    }

    /// Whether new records can go through a proxy of the provider, and whether they would.
    pub fn proxy_choice(&self) -> Option<bool> {
        let new = |link: &&DnsLink| link.proxiable && matches!(&*link.state, "add" | "elsewhere");
        let mut new = self.domains.iter().filter(new).peekable();
        new.peek().is_some().then(|| new.any(|link| link.proxied))
    }

    /// The proxy to trust, when new records are or are not proxied.
    pub fn trusted(&self, proxied: bool) -> Option<&DnsProxy> {
        let present = |link: &DnsLink| link.proxied && matches!(&*link.state, "here" | "unknown");
        let any = proxied || self.domains.iter().any(present);
        self.proxy.as_ref().filter(|_| any)
    }

    /// All that lead elsewhere, to replace them.
    pub fn others(&self) -> Vec<DnsRecord> {
        let links = self.domains.iter().filter(|link| link.state == "elsewhere");
        links.flat_map(|link| link.before.clone()).collect()
    }

    /// Some lines for each domain. Records look like in a diff.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for link in &self.domains {
            let says = match link.state.as_str() {
                "here" => "✓ leads here already",
                "add" => "+ has no record yet",
                "elsewhere" => "! leads somewhere else",
                "manual" => "! make these records where you manage the domain",
                "unknown" => "? cannot be determined",
                "done" => "✓ leads here now",
                _ => "✕ failed",
            };
            let (mark, says) = says.split_once(' ').unwrap_or_default();
            text += &format!("{mark} {}: {says}\n", link.domain);
            for (sign, records) in [("-", &link.before), ("+", &link.after)] {
                for one in records {
                    text += &format!("{sign}   {} {} {}\n", one.kind, one.name, one.text());
                }
            }
            if let Some(note) = &link.note {
                text += &format!("    {note}\n");
            }
        }
        text
    }
}

/// Fits in `client_ip` of an application.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsProxy {
    #[schema(example = "cf-connecting-ip")]
    pub header: String,
    pub networks: Vec<String>,
}

impl DnsProxy {
    /// Lets an application trust the proxy. A header that was chosen for another proxy stays.
    pub fn trust(&self, settings: &mut Value) {
        let present = settings["client_ip"]["trusted_proxies"].as_array().cloned();
        let mut networks = present.unwrap_or_default();
        if networks.is_empty() {
            settings["client_ip"]["header"] = self.header.clone().into();
        }
        for network in &self.networks {
            if !networks.iter().any(|one| one == network) {
                networks.push(network.clone().into());
            }
        }
        settings["client_ip"]["trusted_proxies"] = networks.into();
    }
}

/// Where visitors come from who pass the proxy of Cloudflare, and who does not know that yet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsNetworks {
    pub networks: Vec<String>,
    /// Applications that trust Cloudflare, but not all of its present networks.
    pub apps: Vec<String>,
    /// Whether that is so for the panel.
    pub panel: bool,
}

/// Adds the networks that are missing. Without a choice, to everything in [`DnsNetworks`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsNetworksChange {
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub panel: bool,
    /// Only show what would change.
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub accept_loosening: bool,
}

/// Removes the records that Rakitra WAF made for domains that nothing here uses any more.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsUnlinkRequest {
    pub domains: Vec<String>,
    /// Only show what would go, also for domains that are still used.
    #[serde(default)]
    pub dry_run: bool,
}

/// What happens at the provider. A rollback of the configuration does not undo it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsPlan {
    pub changes: Vec<DnsDifference>,
    pub warnings: Vec<String>,
    pub applied: bool,
    /// What to do or know afterwards.
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DnsDifference {
    /// `add`, `change` or `remove`.
    pub action: String,
    /// `A`, or `DNSSEC` for example.
    pub kind: String,
    pub name: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl DnsPlan {
    /// One line for each value that goes or comes, like a diff.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for one in &self.changes {
            let what = [one.kind.as_str(), one.name.as_str()].join(" ");
            for (sign, value) in [("-", &one.before), ("+", &one.after)] {
                if let Some(value) = value {
                    let line = format!("{} {}", what.trim(), value);
                    text += &format!("{sign} {}\n", line.trim());
                }
            }
        }
        text
    }
}

/// Reads `port=443; target=a.example.com`, the way [`data_text`] writes it.
pub fn parse_data(text: &str) -> Result<Map<String, Value>, String> {
    let parts = text
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty());
    parts
        .map(|part| match part.split_once('=') {
            Some((name, value)) => Ok((name.trim().to_owned(), value.trim().into())),
            None => Err(format!("\"{part}\" must be written as name=value")),
        })
        .collect()
}

pub fn data_text(data: &Map<String, Value>) -> String {
    let parts = data.iter().map(|(name, value)| match value {
        Value::String(value) => format!("{name}={value}"),
        value => format!("{name}={value}"),
    });
    parts.collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_parts_it_writes() {
        let data = parse_data("port=443; value=alpn=\"h2,h3\" x=1;").unwrap();
        assert_eq!(data["port"], "443");
        assert_eq!(data["value"], "alpn=\"h2,h3\" x=1");
        assert_eq!(parse_data(&data_text(&data)), Ok(data));
        assert!(parse_data("port").is_err());
    }

    #[test]
    fn trusts_the_proxy_only_when_visitors_use_it() {
        let link = |state: &str| DnsLink {
            state: state.into(),
            proxied: true,
            before: vec![DnsRecord::default()],
            ..DnsLink::default()
        };
        let links = |state: &str| DnsLinks {
            domains: vec![link(state)],
            proxy: Some(DnsProxy::default()),
        };
        assert!(links("add").trusted(true).is_some());
        assert!(links("add").trusted(false).is_none());
        assert!(links("here").trusted(false).is_some());
        assert_eq!(links("elsewhere").others().len(), 1);
        assert!(links("here").others().is_empty());
    }

    #[test]
    fn trusts_a_proxy_once() {
        let proxy = DnsProxy {
            header: "cf-connecting-ip".into(),
            networks: vec!["192.0.2.0/24".into()],
        };
        let mut settings = serde_json::json!({ "name": "shop" });
        proxy.trust(&mut settings);
        proxy.trust(&mut settings);
        let own = &settings["client_ip"];
        assert_eq!(own["header"], "cf-connecting-ip");
        assert_eq!(own["trusted_proxies"], serde_json::json!(["192.0.2.0/24"]));

        let mut behind = serde_json::json!({ "client_ip":
            { "header": "x-real-ip", "trusted_proxies": ["10.0.0.1"] } });
        proxy.trust(&mut behind);
        assert_eq!(behind["client_ip"]["header"], "x-real-ip");
        assert_eq!(behind["client_ip"]["trusted_proxies"][1], "192.0.2.0/24");
    }

    #[test]
    fn shows_what_goes_and_what_comes() {
        let record = DnsRecord {
            kind: "A".into(),
            content: "192.0.2.1".into(),
            proxied: true,
            ttl: 1,
            ..DnsRecord::default()
        };
        let plan = DnsPlan {
            changes: vec![DnsDifference {
                action: "change".into(),
                kind: "A".into(),
                name: "a.test".into(),
                before: Some("192.0.2.9".into()),
                after: Some(record.text()),
            }],
            ..DnsPlan::default()
        };
        assert_eq!(
            plan.text(),
            "- A a.test 192.0.2.9\n+ A a.test 192.0.2.1 (proxied)\n"
        );
    }
}
