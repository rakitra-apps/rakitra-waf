// SPDX-License-Identifier: AGPL-3.0-only
//! Handlers for DNS providers and their records.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use rakitra_client::{
    DnsAddresses, DnsChange, DnsImport, DnsLinkRequest, DnsLinks, DnsNetworks, DnsNetworksChange,
    DnsOverview, DnsPlan, DnsQuery, DnsRecord, DnsRecords, DnsSettingsChange, DnsTest,
    DnsUnlinkRequest, DnsZoneChange, DnsZoneDetail, DnsZones, Done, Failure, Plan,
};

use crate::Status;
use crate::access::Caller;
use crate::api::{Answer, Problem, describe_plan};
use crate::manager::Refusal;

type Shared = State<Arc<Status>>;

/// Providers and public addresses, without tokens.
#[utoipa::path(get, path = "/api/v1/dns", responses((status = 200, body = DnsOverview)))]
pub(crate) async fn dns(State(status): Shared) -> Json<DnsOverview> {
    Json(status.manager.dns().await)
}

/// Changes the configuration. Records stay as they are.
#[utoipa::path(post, path = "/api/v1/dns", request_body = DnsSettingsChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<DnsSettingsChange>,
) -> Answer<Plan> {
    let change = status.manager.set_dns(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let name = request.provider.as_ref().map(|one| &one.name);
    let name = name.or(request.remove.as_ref()).map_or("", |name| name);
    status
        .audited_with(&caller, "dns.settings", name, change, describe_plan)
        .await
}

/// Asks Cloudflare which addresses this server has on the internet.
#[utoipa::path(get, path = "/api/v1/dns/addresses", responses((status = 200, body = DnsAddresses)))]
pub(crate) async fn dns_addresses(State(status): Shared) -> Json<DnsAddresses> {
    Json(status.manager.dns_addresses().await)
}

/// Whether a token works. Changes nothing.
#[utoipa::path(post, path = "/api/v1/dns/test", request_body = DnsTest, responses((status = 200, body = Done), (status = "4XX", body = Failure)))]
pub(crate) async fn test_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<DnsTest>,
) -> Answer<Done> {
    let name = request.provider.clone().unwrap_or_default();
    let test = status.manager.test_dns(&request);
    status.audited(&caller, "dns.test", &name, test).await
}

/// Where domains lead, and which records are missing. Changes nothing.
#[utoipa::path(post, path = "/api/v1/dns/check", request_body = DnsLinkRequest, responses((status = 200, body = DnsLinks), (status = "4XX", body = Failure)))]
pub(crate) async fn check_dns(
    State(status): Shared,
    Json(request): Json<DnsLinkRequest>,
) -> Answer<DnsLinks> {
    let found = status.manager.link_dns(&request, false).await;
    found.map(Json).map_err(Problem)
}

/// The networks of Cloudflare, and where they are out of date.
#[utoipa::path(get, path = "/api/v1/dns/networks", responses((status = 200, body = DnsNetworks), (status = "4XX", body = Failure)))]
pub(crate) async fn dns_networks(State(status): Shared) -> Answer<DnsNetworks> {
    let found = status.manager.dns_networks().await;
    found.map(Json).map_err(Problem)
}

/// Trusts the networks of Cloudflare, so that the addresses of real visitors are known.
#[utoipa::path(post, path = "/api/v1/dns/networks", request_body = DnsNetworksChange, responses((status = 200, body = Plan), (status = "4XX", body = Failure)))]
pub(crate) async fn trust_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<DnsNetworksChange>,
) -> Answer<Plan> {
    let change = status.manager.trust_dns(&request, &caller.name);
    if request.dry_run {
        return change.await.map(Json).map_err(Problem);
    }
    let object = request.apps.join(", ");
    status
        .audited_with(&caller, "dns.trust", &object, change, describe_plan)
        .await
}

/// Makes domains lead to this server. Records that lead elsewhere only go when they are in
/// `replace`.
#[utoipa::path(post, path = "/api/v1/dns/link", request_body = DnsLinkRequest, responses((status = 200, body = DnsLinks), (status = "4XX", body = Failure)))]
pub(crate) async fn link_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<DnsLinkRequest>,
) -> Answer<DnsLinks> {
    let done = status.manager.link_dns(&request, true).await;
    let done = done.map_err(Problem)?;
    let texts = |records: &[DnsRecord]| match records {
        [] => "-".into(),
        some => {
            let texts = some
                .iter()
                .map(|one| format!("{} {}", one.kind, one.text()));
            let text = texts.collect::<Vec<_>>().join(", ");
            text.chars().take(230).collect::<String>()
        }
    };
    for link in &done.domains {
        let (outcome, detail) = match link.state.as_str() {
            "done" => (
                "ok",
                format!("{} → {}", texts(&link.before), texts(&link.after)),
            ),
            "failed" => ("refused", link.note.clone().unwrap_or_default()),
            _ => continue,
        };
        status
            .record(&caller, "dns.link", &link.domain, outcome, &detail)
            .await;
    }
    Ok(Json(done))
}

/// Removes the records that Rakitra WAF made, for domains that nothing here uses any more.
#[utoipa::path(post, path = "/api/v1/dns/unlink", request_body = DnsUnlinkRequest, responses((status = 200, body = DnsPlan), (status = "4XX", body = Failure)))]
pub(crate) async fn unlink_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Json(request): Json<DnsUnlinkRequest>,
) -> Answer<DnsPlan> {
    let done = status.manager.unlink_dns(&request).await;
    let domains = request.domains.join(", ");
    status
        .recorded(&caller, &domains, request.dry_run, done)
        .await
}

#[utoipa::path(get, path = "/api/v1/dns/zones", responses((status = 200, body = DnsZones)))]
pub(crate) async fn dns_zones(State(status): Shared) -> Json<DnsZones> {
    Json(status.manager.dns_zones().await)
}

#[utoipa::path(get, path = "/api/v1/dns/zones/{zone}", params(("zone" = String, Path)), responses((status = 200, body = DnsZoneDetail), (status = "4XX", body = Failure)))]
pub(crate) async fn dns_zone(
    State(status): Shared,
    Path(zone): Path<String>,
) -> Answer<DnsZoneDetail> {
    let found = status.manager.dns_zone(&zone).await;
    found.map(Json).map_err(Problem)
}

/// Turns DNSSEC or CNAME flattening on or off.
#[utoipa::path(post, path = "/api/v1/dns/zones/{zone}", request_body = DnsZoneChange, params(("zone" = String, Path)), responses((status = 200, body = DnsPlan), (status = "4XX", body = Failure)))]
pub(crate) async fn set_dns_zone(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(zone): Path<String>,
    Json(request): Json<DnsZoneChange>,
) -> Answer<DnsPlan> {
    let done = status.manager.change_zone(&zone, &request).await;
    status.recorded(&caller, &zone, request.dry_run, done).await
}

#[utoipa::path(post, path = "/api/v1/dns/zones/{zone}/search", request_body = DnsQuery, params(("zone" = String, Path)), responses((status = 200, body = DnsRecords), (status = "4XX", body = Failure)))]
pub(crate) async fn dns_records(
    State(status): Shared,
    Path(zone): Path<String>,
    Json(query): Json<DnsQuery>,
) -> Answer<DnsRecords> {
    let found = status.manager.dns_records(&zone, &query).await;
    found.map(Json).map_err(Problem)
}

/// Adds, changes and removes records, all at once.
#[utoipa::path(post, path = "/api/v1/dns/zones/{zone}/records", request_body = DnsChange, params(("zone" = String, Path)), responses((status = 200, body = DnsPlan), (status = "4XX", body = Failure)))]
pub(crate) async fn change_dns(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(zone): Path<String>,
    Json(request): Json<DnsChange>,
) -> Answer<DnsPlan> {
    let done = status.manager.change_dns(&zone, &request).await;
    status.recorded(&caller, &zone, request.dry_run, done).await
}

/// Adds the records of a zone file.
#[utoipa::path(post, path = "/api/v1/dns/zones/{zone}/import", request_body = DnsImport, params(("zone" = String, Path)), responses((status = 200, body = DnsPlan), (status = "4XX", body = Failure)))]
pub(crate) async fn dns_import(
    State(status): Shared,
    Extension(caller): Extension<Caller>,
    Path(zone): Path<String>,
    Json(request): Json<DnsImport>,
) -> Answer<DnsPlan> {
    let import = status.manager.import_dns(&zone, &request);
    if request.dry_run {
        return import.await.map(Json).map_err(Problem);
    }
    // One entry for the whole file.
    status
        .audited_with(&caller, "dns.import", &zone, import, |plan| {
            plan.note.clone().unwrap_or_default()
        })
        .await
}

/// All records as a zone file in the format of BIND.
#[utoipa::path(get, path = "/api/v1/dns/zones/{zone}/export", params(("zone" = String, Path)), responses((status = 200, body = String, content_type = "text/plain"), (status = "4XX", body = Failure)))]
pub(crate) async fn dns_export(
    State(status): Shared,
    Path(zone): Path<String>,
) -> Result<impl IntoResponse, Problem> {
    let file = status.manager.export_dns(&zone).await.map_err(Problem)?;
    let headers = [
        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"zone.txt\"",
        ),
    ];
    Ok((headers, file))
}

impl Status {
    /// One entry in the audit log for each record, with what it was and what it is.
    async fn recorded(
        &self,
        caller: &Caller,
        zone: &str,
        dry_run: bool,
        done: Result<DnsPlan, Refusal>,
    ) -> Answer<DnsPlan> {
        match done {
            Ok(plan) if plan.applied => {
                let short = |text: &Option<String>| match text {
                    Some(text) => text.chars().take(230).collect::<String>(),
                    None => "-".into(),
                };
                for one in &plan.changes {
                    let action = format!("dns.{}", one.action);
                    let object = format!("{} {}", one.kind, one.name);
                    let detail = format!("{} → {}", short(&one.before), short(&one.after));
                    self.record(caller, &action, &object, "ok", &detail).await;
                }
                Ok(Json(plan))
            }
            done if dry_run => done.map(Json).map_err(Problem),
            done => {
                self.audited(caller, "dns.change", zone, std::future::ready(done))
                    .await
            }
        }
    }
}
