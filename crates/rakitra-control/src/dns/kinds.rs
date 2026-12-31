// SPDX-License-Identifier: AGPL-3.0-only
//! What is different from provider to provider: what they want to connect, and what their records
//! can have. All forms are made from this. Taken from the documentation of each provider.

use std::collections::BTreeMap;

use rakitra_client::{DnsChoice, DnsCredential, DnsProviderKind, DnsTtl};
use rakitra_rules::DnsKind;
use serde_json::Value;

use super::{Outcome, types};
use crate::manager::Refusal;
use crate::secrets;

const fn ttl(min: u32, max: u32, usual: u32) -> DnsTtl {
    DnsTtl {
        min,
        max,
        usual,
        automatic: usual == 1,
    }
}

const MOST: u32 = 2_147_483_647;

/// The name, what the provider calls it, and whether it is secret.
type Wanted = (&'static str, &'static str, bool);

pub(crate) struct Facts {
    pub title: &'static str,
    credentials: &'static [Wanted],
    steps: &'static [&'static str],
    link: &'static str,
    /// Told when the provider refuses what was entered.
    pub needs: &'static str,
    pub types: &'static [&'static str],
    name: &'static str,
    value: &'static str,
    /// What a comment is called there, and how long it may be.
    pub comment: Option<(&'static str, usize)>,
    pub ttl: DnsTtl,
    pub proxy: bool,
    pub dnssec: bool,
    pub sets: bool,
    /// The largest priority of an MX record.
    pub priority: u16,
}

const PLAIN: Facts = Facts {
    title: "",
    credentials: &[],
    steps: &[],
    link: "",
    needs: "",
    types: &[],
    name: "Name",
    value: "Value",
    comment: None,
    ttl: ttl(1, MOST, 3600),
    proxy: false,
    dnssec: false,
    sets: false,
    priority: u16::MAX,
};

/// The regions of OVHcloud, and where their API is.
pub(super) const REGIONS: [(&str, &str, &str); 3] = [
    ("eu", "Europe", "https://eu.api.ovh.com/1.0"),
    ("ca", "Canada and Asia", "https://ca.api.ovh.com/1.0"),
    ("us", "United States", "https://api.us.ovhcloud.com/1.0"),
];

pub(crate) fn facts(kind: DnsKind) -> &'static Facts {
    match kind {
        DnsKind::Cloudflare => {
            const {
                &Facts {
                    title: "Cloudflare",
                    credentials: &[("token", "API token", true)],
                    steps: &[
                        "At Cloudflare, open My Profile, API Tokens, and press Create Token.",
                        "Choose the template \"Edit zone DNS\". It has the permissions Zone Read and DNS Edit.",
                        "Under Zone Resources, choose only the domains that you want to manage here.",
                        "Create the token, copy it, and paste it here.",
                    ],
                    link: "https://dash.cloudflare.com/profile/api-tokens",
                    needs: "It needs the permissions Zone Read and DNS Edit for this domain, and may not \
                    have expired",
                    types: &[
                        "A",
                        "AAAA",
                        "CNAME",
                        "TXT",
                        "MX",
                        "NS",
                        "SRV",
                        "CAA",
                        "HTTPS",
                        "SVCB",
                        "PTR",
                        "TLSA",
                        "SSHFP",
                        "DS",
                        "DNSKEY",
                        "NAPTR",
                        "URI",
                        "SMIMEA",
                        "CERT",
                        "OPENPGPKEY",
                        "LOC",
                    ],
                    value: "Content",
                    comment: Some(("Comment", 500)),
                    ttl: ttl(30, 86_400, 1),
                    proxy: true,
                    dnssec: true,
                    ..PLAIN
                }
            }
        }
        DnsKind::Route53 => {
            const {
                &Facts {
                    title: "AWS Route 53",
                    credentials: &[
                        ("access_key_id", "Access key ID", false),
                        ("secret_access_key", "Secret access key", true),
                    ],
                    steps: &[
                        "At AWS, open IAM, Users, and create a user only for this server.",
                        "Allow it these actions: route53:ListHostedZones, route53:GetHostedZone, route53:ListResourceRecordSets and route53:ChangeResourceRecordSets.",
                        "Open the user, then Security credentials, and press Create access key.",
                        "Copy the access key ID and the secret access key, and paste them here.",
                    ],
                    link: "https://console.aws.amazon.com/iam/home#/users",
                    needs: "The user needs the actions ListHostedZones, GetHostedZone, \
                    ListResourceRecordSets and ChangeResourceRecordSets of Route 53, and the clock \
                    of this server must be right",
                    types: &[
                        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "HTTPS", "SVCB",
                        "PTR", "TLSA", "SSHFP", "DS", "NAPTR",
                    ],
                    name: "Record name",
                    ttl: ttl(0, MOST, 300),
                    sets: true,
                    ..PLAIN
                }
            }
        }
        DnsKind::Porkbun => {
            const {
                &Facts {
                    title: "Porkbun",
                    credentials: &[
                        ("api_key", "API key", true),
                        ("secret_api_key", "Secret API key", true),
                    ],
                    steps: &[
                        "At Porkbun, open Account, API Access, and create an API key.",
                        "Copy the API key and the secret API key, and paste them here.",
                        "Under Domain Management, open the details of each domain that you want to manage here, and turn on API Access.",
                    ],
                    link: "https://porkbun.com/account/api",
                    needs: "Check both keys, and that API Access is on for this domain at Porkbun",
                    types: &[
                        "A",
                        "AAAA",
                        "CNAME",
                        "ALIAS",
                        "TXT",
                        "MX",
                        "NS",
                        "SRV",
                        "CAA",
                        "HTTPS",
                        "SVCB",
                        "TLSA",
                        "SSHFP",
                        "DS",
                        "SMIMEA",
                        "OPENPGPKEY",
                    ],
                    name: "Host",
                    value: "Answer / Value",
                    comment: Some(("Notes", 255)),
                    ttl: ttl(600, MOST, 600),
                    ..PLAIN
                }
            }
        }
        DnsKind::Infomaniak => {
            const {
                &Facts {
                    title: "Infomaniak",
                    credentials: &[("token", "API token", true)],
                    steps: &[
                        "At Infomaniak, open the Manager, then Developer, API tokens, and create a token.",
                        "Choose the scopes domain:read, dns:read and dns:write. To turn DNSSEC on and off here, add domain:write.",
                        "Copy the token, and paste it here.",
                    ],
                    link: "https://manager.infomaniak.com/v3/infomaniak-api",
                    needs: "It needs the scopes domain:read, dns:read and dns:write, and may not have \
                    expired",
                    types: &[
                        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "DNAME", "TLSA",
                        "SSHFP", "DS", "SMIMEA",
                    ],
                    name: "Source",
                    value: "Target",
                    ttl: ttl(60, MOST, 3600),
                    dnssec: true,
                    ..PLAIN
                }
            }
        }
        DnsKind::Ovhcloud => {
            const {
                &Facts {
                    title: "OVHcloud",
                    credentials: &[
                        ("region", "Region of the account", false),
                        ("application_key", "Application key", false),
                        ("application_secret", "Application secret", true),
                        ("consumer_key", "Consumer key", true),
                    ],
                    steps: &[
                        "Open the page to create keys for the region of your account, and sign in there.",
                        "Choose the validity Unlimited. Otherwise the keys stop working after some time.",
                        "Under Rights, add GET, POST, PUT and DELETE, each with the path /domain/zone*.",
                        "Press Create keys, and copy all three keys here.",
                    ],
                    link: "https://eu.api.ovh.com/createToken/",
                    needs: "The keys need the rights GET, POST, PUT and DELETE for /domain/zone*, have to \
                    be of the chosen region, and may not have expired",
                    types: &[
                        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "HTTPS", "SVCB",
                        "PTR", "DNAME", "TLSA", "SSHFP", "NAPTR",
                    ],
                    name: "Sub-domain",
                    value: "Target",
                    ttl: ttl(60, MOST, 1),
                    dnssec: true,
                    ..PLAIN
                }
            }
        }
        DnsKind::Digitalocean => {
            const {
                &Facts {
                    title: "DigitalOcean DNS",
                    credentials: &[("token", "Personal access token", true)],
                    steps: &[
                        "At DigitalOcean, open API, Tokens, and press Generate New Token.",
                        "Choose Custom Scopes, and allow create, read, update and delete for domain.",
                        "Copy the token, and paste it here. Renew it before it expires.",
                    ],
                    link: "https://cloud.digitalocean.com/account/api/tokens",
                    needs: "It needs the scopes create, read, update and delete for domain, and may not \
                    have expired",
                    types: &["A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA"],
                    name: "Hostname",
                    ttl: ttl(30, MOST, 1800),
                    ..PLAIN
                }
            }
        }
        DnsKind::Azure => {
            const {
                &Facts {
                    title: "Azure DNS",
                    credentials: &[
                        ("subscription_id", "Subscription ID", false),
                        ("tenant_id", "Directory (tenant) ID", false),
                        ("client_id", "Application (client) ID", false),
                        ("client_secret", "Client secret", true),
                    ],
                    steps: &[
                        "At Azure, open Microsoft Entra ID, App registrations, and register an application for this server. Its overview has the tenant ID and the client ID.",
                        "Under Certificates & secrets, make a new client secret, and copy its value.",
                        "Open the DNS zone, then Access control (IAM), and give the application the role DNS Zone Contributor.",
                        "The overview of the DNS zone has the subscription ID.",
                    ],
                    link: "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
                    needs: "The application needs the role DNS Zone Contributor for the DNS zone, and its \
                    secret may not have expired",
                    types: &["A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "PTR"],
                    comment: Some(("Metadata \"comment\"", 255)),
                    ttl: ttl(1, MOST, 3600),
                    sets: true,
                    ..PLAIN
                }
            }
        }
        DnsKind::Alibaba => {
            const {
                &Facts {
                    title: "Alibaba Cloud DNS",
                    credentials: &[
                        ("access_key_id", "AccessKey ID", false),
                        ("access_key_secret", "AccessKey secret", true),
                    ],
                    steps: &[
                        "At Alibaba Cloud, open RAM, Users, and create a user with programmatic access only for this server.",
                        "Give it the permission AliyunDNSFullAccess.",
                        "Create an AccessKey for the user, and paste its ID and secret here.",
                    ],
                    link: "https://ram.console.aliyun.com/users",
                    needs: "The RAM user needs the permission AliyunDNSFullAccess, and the clock of this \
                    server must be right",
                    types: &["A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA"],
                    name: "Hostname (RR)",
                    comment: Some(("Remark", 50)),
                    ttl: ttl(1, 86_400, 600),
                    priority: 50,
                    ..PLAIN
                }
            }
        }
        DnsKind::Tencent => {
            const {
                &Facts {
                    title: "Tencent Cloud DNS (DNSPod)",
                    credentials: &[
                        ("secret_id", "SecretId", false),
                        ("secret_key", "SecretKey", true),
                    ],
                    steps: &[
                        "At Tencent Cloud, open Cloud Access Management, Users, and create a user with programmatic access only for this server.",
                        "Give it the policy QcloudDNSPodFullAccess.",
                        "Create an API key for the user, and paste its SecretId and SecretKey here.",
                    ],
                    link: "https://console.tencentcloud.com/cam",
                    needs: "The user needs the policy QcloudDNSPodFullAccess, and the clock of this server \
                    must be right",
                    types: &[
                        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "HTTPS", "SVCB",
                    ],
                    name: "Host",
                    comment: Some(("Remark", 200)),
                    ttl: ttl(1, 604_800, 600),
                    ..PLAIN
                }
            }
        }
        DnsKind::Spaceship => {
            const {
                &Facts {
                    title: "Spaceship",
                    credentials: &[
                        ("api_key", "API key", false),
                        ("api_secret", "API secret", true),
                    ],
                    steps: &[
                        "At Spaceship, open the API Manager, and create a new API key.",
                        "Allow reading of domains, and reading and writing of DNS records.",
                        "Copy the API key and the API secret, and paste them here.",
                    ],
                    link: "https://www.spaceship.com/application/api-manager/",
                    needs: "The key needs the scopes domains:read, dnsrecords:read and dnsrecords:write",
                    types: &[
                        "A", "AAAA", "CNAME", "ALIAS", "TXT", "MX", "NS", "SRV", "CAA", "HTTPS",
                        "SVCB", "PTR", "TLSA",
                    ],
                    name: "Host",
                    ttl: ttl(60, 3600, 3600),
                    ..PLAIN
                }
            }
        }
        DnsKind::Hetzner => {
            const {
                &Facts {
                    title: "Hetzner DNS",
                    credentials: &[("token", "API token", true)],
                    steps: &[
                        "At the Hetzner Console, open the project with your DNS zones.",
                        "Open Security, API tokens, and press Generate API token.",
                        "Choose Read & Write, copy the token, and paste it here.",
                    ],
                    link: "https://console.hetzner.com/projects",
                    needs: "It needs the permission Read & Write, and has to be of the project with the \
                    DNS zones",
                    types: &[
                        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA", "HTTPS", "SVCB",
                        "PTR", "TLSA", "DS",
                    ],
                    comment: Some(("Comment", 255)),
                    ttl: ttl(60, MOST, 1),
                    sets: true,
                    ..PLAIN
                }
            }
        }
    }
}

pub(crate) fn all() -> Vec<DnsProviderKind> {
    let kinds = DnsKind::ALL.iter();
    kinds.map(|kind| shown(*kind, facts(*kind))).collect()
}

fn shown(kind: DnsKind, facts: &Facts) -> DnsProviderKind {
    let regions = |name: &str| match name {
        "region" => REGIONS
            .iter()
            .map(|(value, label, api)| DnsChoice {
                link: api.replace("/1.0", "/createToken/"),
                value: (*value).into(),
                label: (*label).into(),
            })
            .collect(),
        _ => Vec::new(),
    };
    let credentials = facts.credentials.iter();
    let cloudflare = kind == DnsKind::Cloudflare;
    DnsProviderKind {
        kind: kind.name().into(),
        title: facts.title.into(),
        credentials: credentials
            .map(|(name, label, secret)| DnsCredential {
                name: (*name).into(),
                label: (*label).into(),
                secret: *secret,
                choices: regions(name),
            })
            .collect(),
        steps: facts.steps.iter().map(ToString::to_string).collect(),
        link: facts.link.into(),
        types: types(facts),
        name_label: facts.name.into(),
        value_label: facts.value.into(),
        comment_label: facts.comment.map(|(label, _)| label.into()),
        ttl: facts.ttl,
        proxy: facts.proxy,
        tags: cloudflare,
        flatten: cloudflare,
        dnssec: facts.dnssec,
        sets: facts.sets,
    }
}

/// The values that connect an account.
pub(crate) type Credentials = BTreeMap<String, String>;

/// Checks what someone entered. All values are needed, and nothing else.
pub(crate) fn check(kind: DnsKind, given: &Credentials) -> Outcome<Credentials> {
    let facts = facts(kind);
    let invalid = |text: String| Err(Refusal::Invalid(text));
    let known = |name: &String| facts.credentials.iter().any(|(one, ..)| one == name);
    if let Some(unknown) = given.keys().find(|name| !known(name)) {
        return invalid(format!("{} has no \"{unknown}\"", facts.title));
    }
    let mut checked = Credentials::new();
    for (name, label, _) in facts.credentials {
        let value = given.get(*name).map_or("", String::as_str);
        let value = match secrets::check(value) {
            Ok(value) => value,
            Err(_) if value.trim().is_empty() => {
                return invalid(format!("{}: enter {label}", facts.title));
            }
            Err(problem) => return invalid(format!("{}: {label} {problem}", facts.title)),
        };
        if *name == "region" && !REGIONS.iter().any(|(region, ..)| *region == value) {
            return invalid(format!("{label} must be eu, ca or us"));
        }
        // It becomes a part of an address.
        let id = matches!(*name, "subscription_id" | "tenant_id");
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.');
        if id && !value.bytes().all(plain) {
            return invalid(format!("{label} may only have letters, digits, - and ."));
        }
        checked.insert((*name).into(), value);
    }
    Ok(checked)
}

/// The text of the file. A single value is there as it is, more than one as JSON.
pub(crate) fn write(given: &Credentials) -> String {
    match given.values().collect::<Vec<_>>().as_slice() {
        [one] => (*one).clone(),
        _ => serde_json::to_string(given).unwrap_or_default(),
    }
}

/// Reads what [`write`] wrote, or what someone wrote by hand. The error says nothing about what
/// is in the file.
pub(crate) fn read(kind: DnsKind, text: &str) -> Result<Credentials, String> {
    let wanted = facts(kind).credentials;
    if let [(name, ..)] = wanted {
        let only = [((*name).to_owned(), text.trim().to_owned())];
        return check(kind, &only.into()).map_err(|error| error.to_string());
    }
    let names: Vec<_> = wanted.iter().map(|(name, ..)| *name).collect();
    let wrong = || format!("it must be a JSON object with {}", names.join(", "));
    let parsed: Value = serde_json::from_str(text).map_err(|_| wrong())?;
    let parsed = parsed.as_object().ok_or_else(wrong)?;
    let parsed = parsed.iter().filter_map(|(name, value)| {
        let value = value.as_str()?;
        Some((name.clone(), value.to_owned()))
    });
    check(kind, &parsed.collect()).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_provider_is_described() {
        for kind in all() {
            let name = &kind.kind;
            assert!(!kind.title.is_empty() && kind.steps.len() >= 3, "{name}");
            assert!(kind.link.starts_with("https://"), "{name}");
            assert!(
                kind.credentials.iter().any(|one| one.secret),
                "{name} has a secret"
            );
            let types: Vec<_> = kind.types.iter().map(|one| one.name.as_str()).collect();
            for usual in ["A", "AAAA", "CNAME", "TXT", "MX", "CAA"] {
                assert!(types.contains(&usual), "{name}: {usual}");
            }
            let ttl = kind.ttl;
            assert!(ttl.automatic || (ttl.min..=ttl.max).contains(&ttl.usual));
            assert_eq!(kind.proxy, name == "cloudflare");
            assert_eq!(types.len(), facts(DnsKind::find(name).unwrap()).types.len());
        }
    }

    #[test]
    fn credentials_survive_the_file() {
        for kind in DnsKind::ALL {
            let given: Credentials = facts(kind)
                .credentials
                .iter()
                .map(|(name, ..)| {
                    let value = if *name == "region" { "eu" } else { "a-value" };
                    ((*name).to_owned(), value.to_owned())
                })
                .collect();
            let text = write(&check(kind, &given).unwrap());
            assert!(secrets::check(&text).is_ok(), "{text}");
            assert_eq!(read(kind, &text).unwrap(), given);
            let mut less = given.clone();
            less.pop_last();
            assert!(check(kind, &less).is_err());
            less.insert("other".into(), "x".into());
            assert!(check(kind, &less).is_err());
        }
        let error = read(DnsKind::Route53, "hidden").unwrap_err();
        assert!(!error.contains("hidden") && error.contains("access_key_id"));
    }
}
