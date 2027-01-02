// SPDX-License-Identifier: AGPL-3.0-only

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, StatusCode, header};
use pingora::http::ResponseHeader;
use pingora::prelude::{
    Error, ErrorSource, ErrorType, HttpPeer, ProxyHttp, RequestHeader, Result, Session,
};
use pingora::proxy::FailToProxy;
use rakitra_bot::{
    Attempt, Locked, Lockout, LoginGuard, Quota, RateLimiter, Visitor, dynamic, form_field, now,
    random, username,
};
use rakitra_engine::{
    Action, Client, EngineError, Hit, Location, Mode, Request, Response, Source, Verdict,
};
use rakitra_rules::{
    AppConfig, BotAction, ChallengeWhen, GateKind, ModeName, OnEngineError, Panel, Snapshot,
};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;

use crate::acme::{CHALLENGE_PATH, Challenges, DnsProof};
use crate::geo::{GeoDatabase, Origin};
use crate::messages::{Learned, Messages, is_grpc};
use crate::observer::{Finished, Observation, Observer};
use crate::pool::{EndpointStatus, Lease};
use crate::shield::{self, Reply, Shield, Who, binding, cookie, set_cookie};
use crate::state::{AppRef, State, StateError};
use crate::tls::{Certificate, ServerName};
use crate::{block_page, client_ip, framing, pages};

/// Upstream connections tried for one request before giving up.
const MAX_ATTEMPTS: usize = 3;
/// How long an idle client connection stays open.
const IDLE_SECONDS: u64 = 60;
/// Longest silence of a client that is sending a body.
const BODY_SILENCE: Duration = Duration::from_secs(30);
/// Pingora repeats request bodies up to this size.
const REPLAY_BYTES: usize = 64 * 1024;
/// Tells the control plane which address a request for the panel came from. What a visitor sends
/// under this name is replaced.
pub const PANEL_CLIENT_HEADER: &str = "x-rakitra-waf-client";
const HSTS: &str = "max-age=31536000";
/// Largest form that the pages of this server send.
const FORM_BYTES: usize = 16 * 1024;
/// Forms that one address may send to them.
const FORMS: Quota = Quota {
    requests: 30,
    window: Duration::from_secs(60),
};
/// Largest page or script that dynamic protection rewrites.
const REWRITE_BYTES: usize = 2 * 1024 * 1024;

/// Routes requests by host name, inspects them, and forwards or rejects them.
#[derive(Clone)]
pub struct Gateway {
    state: Arc<ArcSwap<State>>,
    challenges: Challenges,
    observer: Arc<dyn Observer>,
    /// Kept across reloads, so that a new configuration does not forgive anyone.
    limiter: Arc<RateLimiter>,
    /// Also kept across reloads, with the logins that are locked.
    shield: Arc<Shield>,
    /// And what was learned about the APIs.
    pub(crate) learned: Arc<Learned>,
    /// Certificate of the panel. The control plane takes care of it.
    panel: Arc<ArcSwapOption<Certificate>>,
    /// Why the authority gave no certificate for the panel.
    panel_problem: Arc<ArcSwapOption<IssueProblem>>,
    /// Set once, by the control plane.
    dns: Arc<OnceLock<Arc<dyn DnsProof>>>,
}

/// The last attempt to get a certificate failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueProblem {
    pub error: String,
    /// When it is tried again.
    pub retry: SystemTime,
}

/// State of one application, for display.
#[derive(Debug, Clone)]
pub struct AppStatus {
    pub name: String,
    pub domains: Vec<String>,
    pub mode: rakitra_engine::Mode,
    pub endpoints: Vec<EndpointStatus>,
    /// `None` when the application does not use TLS.
    pub certificate: Option<CertificateStatus>,
}

#[derive(Debug, Clone)]
pub struct CertificateStatus {
    pub acme: bool,
    /// `None` while there is no certificate yet.
    pub days_left: Option<i32>,
    pub fingerprint: Option<String>,
    pub error: Option<String>,
}

impl Gateway {
    /// Blocks while names are resolved. Also returns problems that are not fatal.
    pub fn new(
        snapshot: Snapshot,
        observer: Arc<dyn Observer>,
    ) -> Result<(Self, Vec<String>), StateError> {
        let (state, warnings) = State::new(snapshot, None)?;
        let state = Arc::new(ArcSwap::from_pointee(state));
        Ok((
            Self {
                state,
                challenges: Challenges::default(),
                observer,
                limiter: Arc::default(),
                learned: Arc::default(),
                panel: Arc::default(),
                panel_problem: Arc::default(),
                dns: Arc::default(),
                shield: Arc::new(
                    Shield::new(Arc::new(LoginGuard::default())).map_err(StateError::General)?,
                ),
            },
            warnings,
        ))
    }

    /// Replaces the configuration without a restart. Requests in flight keep the old one, and a
    /// configuration that cannot be used leaves the current one active. Blocks like [`Self::new`].
    pub fn replace(&self, snapshot: Snapshot) -> Result<Vec<String>, StateError> {
        let (state, warnings) = State::new(snapshot, Some(&self.state()))?;
        self.state.store(Arc::new(state));
        Ok(warnings)
    }

    pub fn status(&self) -> Vec<AppStatus> {
        let describe = |app: AppRef<'_>| AppStatus {
            name: app.config.name.clone(),
            domains: app.config.domains.clone(),
            mode: app.policy.mode,
            endpoints: app.runtime.pool.status(),
            certificate: app.config.tls.as_ref().map(|tls| {
                let certificate = app.runtime.certificate.load();
                let error = app
                    .runtime
                    .acme_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                CertificateStatus {
                    acme: tls.acme,
                    days_left: certificate.as_ref().map(|found| found.days_left()),
                    fingerprint: certificate.as_ref().map(|found| found.fingerprint()),
                    error: error.clone(),
                }
            }),
        };
        self.state().apps().map(describe).collect()
    }

    /// Who is locked out after failed logins.
    pub fn locks(&self) -> Vec<Locked> {
        self.shield.logins.locked()
    }

    /// Returns whether there was such a lock.
    pub fn unlock(&self, id: u64) -> bool {
        self.shield.logins.unlock(id)
    }

    /// What was learned about the API of an application, as an OpenAPI document.
    pub fn schema(&self, app: &str) -> Option<serde_json::Value> {
        self.learned.document(app)
    }

    /// The databases for countries and networks that are in use.
    pub fn databases(&self) -> Vec<GeoDatabase> {
        self.state().geo.databases()
    }

    /// Where an address comes from, as far as the databases know.
    pub fn origin(&self, ip: IpAddr) -> Origin {
        self.state().geo.origin(ip)
    }

    /// Uses a certificate and its key, both PEM, for the panel.
    pub fn set_panel_certificate(&self, chain: &[u8], key: &[u8]) -> Result<(), String> {
        let certificate = Certificate::from_pem(chain, key)?;
        self.panel.store(Some(Arc::new(certificate)));
        Ok(())
    }

    /// Absent while the panel has a certificate, or needs none from an authority.
    pub fn panel_problem(&self) -> Option<IssueProblem> {
        self.panel_problem.load().as_deref().cloned()
    }

    /// Lets certificates be requested with DNS records.
    pub fn set_dns(&self, dns: Arc<dyn DnsProof>) {
        // A second one would do the same.
        let _ = self.dns.set(dns);
    }

    pub(crate) fn dns(&self) -> Option<Arc<dyn DnsProof>> {
        self.dns.get().cloned()
    }

    pub(crate) fn set_panel_problem(&self, problem: Option<IssueProblem>) {
        self.panel_problem.store(problem.map(Arc::new));
    }

    pub(crate) fn panel_certificate(&self) -> Option<Arc<Certificate>> {
        self.panel.load_full()
    }

    pub(crate) fn state(&self) -> Arc<State> {
        self.state.load_full()
    }

    pub(crate) fn challenges(&self) -> &Challenges {
        &self.challenges
    }
}

/// State of one request. It keeps the configuration the request started with.
pub struct Context {
    /// Messages of a WebSocket or gRPC stream that are inspected as they arrive.
    pub(crate) messages: Option<Messages>,
    /// A body that was held, kept for learning the schema.
    held_body: Option<Bytes>,
    state: Arc<State>,
    started: Instant,
    app: Option<usize>,
    /// The socket of the panel, for a request that goes there. It has no application.
    panel: Option<std::path::PathBuf>,
    client: Option<IpAddr>,
    https: bool,
    host: String,
    websocket: bool,
    /// Present while the request occupies an upstream.
    lease: Option<Lease>,
    tried: Vec<SocketAddr>,
    origin: Origin,
    body: Body,
    /// Memory taken by `body`.
    memory: Vec<OwnedSemaphorePermit>,
    /// The answer to a request that was refused after the upstream was contacted.
    refusal: Option<Refusal>,
    /// Beginning of the response, while it is held for inspection.
    response: Option<HeldResponse>,
    /// Time spent on inspecting the request and the response.
    inspection: Duration,
    pub(crate) found: bool,
    refused: bool,
    /// What was found, for whoever watches the traffic.
    event: Option<Event>,
    /// Ids of what besides the rules was found: rate limits, login protection and bot checks.
    over_limit: Vec<String>,
    /// Seconds to wait, when one of them refuses the request.
    retry_after: Option<u64>,
    /// Logins that wait for the answer of the application.
    attempts: Vec<Login>,
    /// Something besides the rules refuses the request.
    deny: bool,
    /// The visitor has to pass a challenge first.
    challenge: bool,
    /// The same, once something is found.
    challenge_if_flagged: bool,
    /// Cookies that go with the answer of the application.
    cookies: Vec<String>,
    /// The answers to this visitor are counted for behaviour detection.
    watched: bool,
    /// The request used an anti-replay token, so its answer brings the next one.
    spent_token: bool,
    /// Dynamic protection applies to this address.
    dynamic: bool,
    rewrite: Option<(Rewrite, BytesMut)>,
}

#[derive(Default)]
struct Event {
    id: String,
    rules: Vec<String>,
    score: u32,
}

impl Event {
    /// A request and its answer can both have one. The one that refused it says more.
    fn add(&mut self, id: &str, result: &Result<Verdict, EngineError>, decision: &Decision) {
        if self.id.is_empty() || matches!(decision, Decision::Reject(_)) {
            id.clone_into(&mut self.id);
        }
        let Ok(verdict) = result else { return };
        self.score = self.score.max(verdict.score);
        for hit in &verdict.hits {
            if !self.rules.contains(&hit.rule_id) {
                self.rules.push(hit.rule_id.clone());
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Rewrite {
    Html,
    Script,
}

/// A login that is counted once the application answered it.
struct Login {
    attempt: Attempt,
    failure_status: Vec<u16>,
    /// The attempt is counted for one account, not for everyone at an address.
    one_account: bool,
}

/// What happens to the request body on its way to the upstream.
enum Body {
    /// Forwarded as it arrives.
    Pass,
    /// Received and accepted before the upstream was contacted.
    Accepted(Bytes),
    /// Its length is not known in advance. It is held until it is complete and accepted.
    Held(BytesMut),
}

struct Refusal {
    id: String,
    status: StatusCode,
}

struct HeldResponse {
    status: u16,
    body: BytesMut,
}

impl Context {
    pub(crate) fn sent_body(&self) -> Option<&Bytes> {
        match &self.body {
            Body::Accepted(body) => Some(body),
            _ => self.held_body.as_ref(),
        }
    }

    pub(crate) fn app(&self) -> Option<AppRef<'_>> {
        self.state.app(self.app?)
    }

    /// Evaluates the request with the given body, or as much of it as there is.
    fn evaluate(
        &mut self,
        header: &RequestHeader,
        body: &[u8],
        body_too_large: bool,
    ) -> Result<Verdict, EngineError> {
        let Some(app) = self.app() else {
            return Err(EngineError::Panicked);
        };
        let started = Instant::now();
        let headers = header_list(header);
        let result = app
            .policy
            .evaluate(&self.request(header, &headers, body, body_too_large));
        self.inspection += started.elapsed();
        result
    }

    pub(crate) fn request<'a>(
        &'a self,
        header: &'a RequestHeader,
        headers: &'a [(&'a str, &'a [u8])],
        body: &'a [u8],
        body_too_large: bool,
    ) -> Request<'a> {
        let (path, query) = split_target(header.raw_path());
        Request {
            method: header.method.as_str(),
            path,
            query,
            headers,
            body,
            body_too_large,
            client: Client {
                ip: self.client,
                country: self.origin.country.as_deref(),
                asn: self.origin.asn,
            },
        }
    }

    /// Adds what was found besides the rules.
    fn apply_limits(&mut self, result: &mut Result<Verdict, EngineError>) {
        let Ok(verdict) = result else { return };
        for rule_id in &self.over_limit {
            verdict.hits.push(Hit {
                rule_id: rule_id.clone(),
                location: Location::new(Source::Request, "ip"),
            });
        }
        if self.retry_after.is_some() || self.deny {
            verdict.action = Action::Block;
        } else if !self.over_limit.is_empty() && verdict.action == Action::Allow {
            verdict.action = Action::Flag;
        }
        self.challenge |= self.challenge_if_flagged && verdict.action == Action::Flag;
    }

    /// Reserves memory for part of a body. Fails when all of it is in use.
    fn reserve(&mut self, bytes: usize) -> bool {
        let kilobytes = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX);
        let permit = self
            .state
            .body_memory
            .clone()
            .try_acquire_many_owned(kilobytes);
        permit.map(|permit| self.memory.push(permit)).is_ok()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Forward,
    Reject(StatusCode),
}

fn decide(result: &Result<Verdict, EngineError>, on_error: OnEngineError) -> Decision {
    match result {
        Ok(verdict) if verdict.action == Action::Block => Decision::Reject(block_status(verdict)),
        Ok(_) => Decision::Forward,
        Err(_) if on_error == OnEngineError::Pass => Decision::Forward,
        Err(_) => Decision::Reject(StatusCode::SERVICE_UNAVAILABLE),
    }
}

/// Requests that are only too large or too many are told so, because ordinary visitors send them
/// too.
fn block_status(verdict: &Verdict) -> StatusCode {
    let too_many =
        |hit: &Hit| hit.rule_id.starts_with("rate:") || hit.rule_id.starts_with("login:");
    if !verdict.hits.is_empty() && verdict.hits.iter().all(too_many) {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    let mut limits = verdict.hits.iter().filter(|hit| hit.rule_id == "limit");
    match limits.next() {
        Some(limit) if verdict.hits.iter().all(|hit| hit.rule_id == "limit") => {
            match limit.location.name.as_str() {
                "url" => StatusCode::URI_TOO_LONG,
                "header" | "headers" => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "body" | "text" => StatusCode::PAYLOAD_TOO_LARGE,
                "encoding" => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                _ => StatusCode::BAD_REQUEST,
            }
        }
        _ => StatusCode::FORBIDDEN,
    }
}

impl Gateway {
    /// Inspects a request before the upstream is contacted. Returns whether it was answered.
    async fn inspect(&self, session: &mut Session, ctx: &mut Context, mode: Mode) -> Result<bool> {
        let length = session
            .req_header()
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        let limit = ctx.app().map_or(0, |app| app.policy.limits.body_bytes);
        let has_body = !ctx.websocket && !session.as_mut().is_body_empty();
        let too_large = has_body && length.is_some_and(|length| length > limit);

        // The part before the body is cheap to check, and often enough to refuse the request.
        let mut result = ctx.evaluate(session.req_header(), &[], too_large);
        self.limit(session.req_header(), ctx, mode).await;
        self.protect(session.req_header(), ctx, mode);
        // With a body still to read, the username is not known yet.
        if (!has_body || too_large) && ctx.retry_after.is_none() {
            self.guard_login(session.req_header(), ctx, mode, &[]);
        }
        ctx.apply_limits(&mut result);
        let decision = self.decide(ctx, &result);
        // A stream may never end, so its messages are inspected one by one.
        if has_body && is_grpc(session.req_header()) && decision == Decision::Forward {
            ctx.messages = Some(Messages::Grpc(rakitra_api::Frames::default()));
            return self
                .conclude(session, ctx, &[], true, &result, decision)
                .await;
        }
        if !has_body || too_large || decision != Decision::Forward || ctx.challenge {
            return self
                .conclude(session, ctx, &[], has_body, &result, decision)
                .await;
        }
        if mode == Mode::Detect && result.is_err() {
            return self
                .conclude(session, ctx, &[], true, &result, decision)
                .await;
        }

        let expects = session.req_header().headers.get(header::EXPECT);
        if expects.is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue")) {
            session.write_continue_response().await?;
            session.req_header_mut().remove_header(&header::EXPECT);
        }
        let Some(length) = length else {
            ctx.body = Body::Held(BytesMut::new());
            return Ok(false);
        };
        if !ctx.reserve(length) {
            tracing::error!("body memory is used up, see proxy.body_memory_mb");
            return refuse(session, 503).await;
        }
        let Some(body) = read_body(session, length).await? else {
            return refuse(session, 408).await;
        };
        let mut result = ctx.evaluate(session.req_header(), &body, false);
        // A request that the rules refuse never reaches the login.
        if !matches!(&result, Ok(verdict) if verdict.action == Action::Block) {
            self.guard_login(session.req_header(), ctx, mode, &body);
        }
        ctx.apply_limits(&mut result);
        ctx.body = Body::Accepted(body.clone());
        let decision = self.decide(ctx, &result);
        self.conclude(session, ctx, &body, false, &result, decision)
            .await
    }

    /// Counts the request against every limit that fits it, once.
    async fn limit(&self, header: &RequestHeader, ctx: &mut Context, mode: Mode) {
        let Some(app) = ctx.state.app(ctx.app.unwrap_or(usize::MAX)) else {
            return;
        };
        if app.config.rate_limits.is_empty() {
            return;
        }
        let headers = header_list(header);
        let request = ctx.request(header, &headers, &[], false);
        if app.policy.trusts(&request.client) {
            return;
        }
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let passed = self.shield.passed(&Who {
            app: app.config,
            address: &address,
            headers: &header.headers,
            https: ctx.https,
        });
        let mut over = Vec::new();
        let mut wait = None;
        let mut challenged = false;
        for limit in &app.config.rate_limits {
            if limit.mode == ModeName::Off
                || !app.policy.within(&request, &limit.path, &limit.methods)
            {
                continue;
            }
            let value = limit.key.strip_prefix("header:").and_then(|name| {
                let value = header.headers.get(name)?;
                Some(value.as_bytes().escape_ascii().to_string())
            });
            let who = match (value, ctx.client) {
                (Some(value), _) => format!("h {value}"),
                (None, Some(ip)) => RateLimiter::address(ip),
                (None, None) => continue,
            };
            let quota = Quota {
                requests: limit.requests,
                window: Duration::from_secs(limit.seconds.into()),
            };
            let key = format!("{} {} {who}", app.config.name, limit.name);
            let shared = match &ctx.state.shared {
                Some(shared) => shared.hit(&key, quota).await,
                None => None,
            };
            if let Err(rest) = shared.unwrap_or_else(|| self.limiter.hit(&key, quota)) {
                let enforced = mode == Mode::Block && limit.mode == ModeName::Block;
                // Those who passed a challenge continue past a limit that only asks for one.
                if limit.action == BotAction::Challenge && passed {
                    continue;
                }
                over.push(format!("rate:{}", limit.name));
                match limit.action {
                    BotAction::Challenge => challenged |= enforced,
                    BotAction::Block if enforced => wait = wait.max(Some(rest.as_secs() + 1)),
                    BotAction::Block => {}
                }
            }
        }
        ctx.over_limit = over;
        ctx.retry_after = wait;
        ctx.challenge = challenged;
    }

    /// Behaviour, anti-replay and the challenge of the application.
    fn protect(&self, header: &RequestHeader, ctx: &mut Context, mode: Mode) {
        let Some(app) = ctx.state.app(ctx.app.unwrap_or(usize::MAX)) else {
            return;
        };
        let config = app.config;
        if config.behavior.is_none() && config.anti_replay.is_none() && config.challenge.is_none() {
            return;
        }
        let headers = header_list(header);
        let request = ctx.request(header, &headers, &[], false);
        if app.policy.trusts(&request.client) {
            return;
        }
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let who = Who {
            app: config,
            address: &address,
            headers: &header.headers,
            https: ctx.https,
        };
        let passed = self.shield.passed(&who);
        let binding = binding(&config.name, &address);
        let enforced = |own: ModeName| mode == Mode::Block && own == ModeName::Block;
        let mut found = Vec::new();
        let (mut deny, mut challenged, mut if_flagged) = (false, false, false);
        let mut watched = false;
        let mut spent = false;

        if let Some(behavior) = &config.behavior
            && behavior.mode != ModeName::Off
        {
            watched = true;
            let excused = behavior.action == BotAction::Challenge && passed;
            if !excused && self.shield.behavior.held(&binding).is_some() {
                found.push("bot:behavior".to_owned());
                match behavior.action {
                    BotAction::Block => deny |= enforced(behavior.mode),
                    BotAction::Challenge => challenged |= enforced(behavior.mode),
                }
            }
        }
        if let Some(replay) = &config.anti_replay
            && replay.mode != ModeName::Off
            && app.policy.within(&request, &replay.path, &replay.methods)
        {
            let at = now();
            let fresh = cookie(&header.headers, shield::ONCE_COOKIE).is_some_and(|token| {
                let read = self.shield.tokens.read("once", &binding, token, at);
                read.is_some_and(|(_, until)| self.shield.once.first(token, until, at))
            });
            spent = fresh;
            if !fresh {
                found.push("bot:replay".to_owned());
                deny |= enforced(replay.mode);
            }
        }
        if let Some(challenge) = &config.challenge
            && !passed
            && app.policy.within(&request, &challenge.path, &[])
            && enforced(challenge.mode)
        {
            match challenge.when {
                ChallengeWhen::Always => challenged = true,
                ChallengeWhen::Suspicious => if_flagged = true,
            }
        }
        ctx.over_limit.extend(found);
        ctx.deny = deny;
        ctx.challenge |= challenged;
        ctx.challenge_if_flagged = if_flagged;
        ctx.watched = watched;
        ctx.spent_token = spent;
    }

    /// Lets a request through to the panel, which signs people in itself. `own_name` says whether
    /// the connection was opened for the panel, and is absent without TLS. Returns whether the
    /// request was answered.
    async fn admit_to_panel(
        &self,
        session: &mut Session,
        ctx: &mut Context,
        panel: &Panel,
        own_name: Option<bool>,
    ) -> Result<bool> {
        if own_name == Some(false) {
            return refuse(session, 421).await;
        }
        let Some(ip) = ctx.client.map(|ip| ip.to_canonical()) else {
            return refuse(session, 403).await;
        };
        let headers = &session.req_header().headers;
        let sources = &panel.remote.client_ip;
        let ip = client_ip::resolve(ip, headers, sources);
        ctx.client = Some(ip);
        if !panel.remote.admits(ip) {
            tracing::info!(target: "rakitra_waf::panel", client = %ip,
                "not in admin.remote.allow");
            let text = client_ip::panel_refusal(ip, headers, sources);
            let kind = "text/plain; charset=utf-8";
            let status = StatusCode::FORBIDDEN;
            return respond(session, status, kind, text.into(), None, None).await;
        }
        if own_name.is_none() {
            // The visitor uses HTTPS already, so a redirect would come back here forever.
            let scheme = headers.get("x-forwarded-proto");
            if scheme.is_some_and(|scheme| scheme.as_bytes() == b"https") {
                let text = "The CDN or proxy in front of this panel connects to the server without \
                            encryption.\nSet it to use HTTPS to the server. In Cloudflare, that is \
                            the encryption mode Full (strict).\n\
                            See https://waf.rakitra.app/docs/installation/cdn/\n";
                let kind = "text/plain; charset=utf-8";
                let status = StatusCode::FORBIDDEN;
                return respond(session, status, kind, text.into(), None, None).await;
            }
            let port = ctx.state.snapshot.https_port;
            let target = https_location(&ctx.host, port, session.req_header().raw_path());
            let Some(target) = target else {
                return refuse(session, 400).await;
            };
            let status = StatusCode::TEMPORARY_REDIRECT;
            let kind = "text/plain";
            return respond(session, status, kind, Bytes::new(), Some(target), None).await;
        }
        let header = session.req_header_mut();
        header.remove_header(&header::UPGRADE);
        header.remove_header("HTTP2-Settings");
        ctx.https = true;
        ctx.panel = Some(panel.socket.clone());
        Ok(false)
    }

    /// Answers the forms of the pages that this server shows.
    async fn reserved(&self, session: &mut Session, ctx: &mut Context) -> Result<bool> {
        let state = ctx.state.clone();
        let Some(app) = ctx.app.and_then(|index| state.app(index)) else {
            return refuse(session, 404).await;
        };
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let (path, query) = split_target(session.req_header().raw_path());
        let page = path
            .strip_prefix(pages::PREFIX)
            .unwrap_or_default()
            .to_vec();
        let query = query.unwrap_or_default().to_vec();
        let posted = session.req_header().method == http::Method::POST;
        let body = if posted {
            let key = format!("form {} {address}", app.config.name);
            if self.limiter.hit(&key, FORMS).is_err() {
                return refuse(session, 429).await;
            }
            let Some(body) = read_form(session).await? else {
                return refuse(session, 400).await;
            };
            body
        } else {
            Vec::new()
        };
        let headers = session.req_header().headers.clone();
        let who = Who {
            app: app.config,
            address: &address,
            headers: &headers,
            https: ctx.https,
        };
        let secret = app.runtime.captcha_secret.as_deref();
        let form = |name: &str| form_field(&body, name);
        let gate = app.config.gate.as_ref();
        let reply = match (page.as_slice(), posted, gate) {
            (b"challenge", true, _) => self.shield.solve(&who, secret, form).await,
            (b"probe", true, _) => {
                let fallback = self.shield.probe(&who).await;
                Reply::page(if fallback { 200 } else { 204 }, String::new())
            }
            (b"login", true, Some(gate)) if gate.kind != GateKind::Oidc => {
                self.shield.log_in(&who, gate, form).await
            }
            (b"oidc", false, Some(gate)) if gate.kind == GateKind::Oidc => {
                let secret = app.runtime.gate_secret.as_deref();
                let field = |name: &str| form_field(&query, name);
                self.shield.finish_oidc(&who, gate, secret, field).await
            }
            _ => return refuse(session, 404).await,
        };
        answer(session, reply).await
    }

    /// The gate and the waiting room. Returns whether the visitor was answered.
    async fn admit(&self, session: &mut Session, ctx: &mut Context, mode: Mode) -> Result<bool> {
        let state = ctx.state.clone();
        let Some(app) = ctx.app.and_then(|index| state.app(index)) else {
            return Ok(false);
        };
        let config = app.config;
        if config.gate.is_none() && config.waiting_room.is_none() {
            return Ok(false);
        }
        let headers = session.req_header().headers.clone();
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let who = Who {
            app: config,
            address: &address,
            headers: &headers,
            https: ctx.https,
        };
        // Also while protection is off, or switching it off would open the application to all.
        let (gate, trusted, back) = {
            let header = session.req_header();
            let list = header_list(header);
            let request = ctx.request(header, &list, &[], false);
            let gate = config.gate.as_ref().filter(|gate| {
                app.policy.within(&request, &gate.path, &[]) && !self.shield.admitted(&who, gate)
            });
            let back = String::from_utf8_lossy(header.raw_path()).into_owned();
            (gate, app.policy.trusts(&request.client), back)
        };
        if let Some(gate) = gate {
            let host = headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map_or_else(|| ctx.host.clone(), str::to_owned);
            let reply = self.shield.ask(&who, gate, &host, &back).await;
            return answer(session, reply).await;
        }
        let Some(room) = config
            .waiting_room
            .as_ref()
            .filter(|_| mode == Mode::Block && !trusted)
        else {
            return Ok(false);
        };
        let at = now();
        let known = cookie(&headers, shield::VISIT_COOKIE)
            .and_then(|token| self.shield.tokens.read("visit", &config.name, token, at))
            .map(|(id, _)| id);
        let fresh = match known {
            Some(_) => None,
            None => random().ok().and_then(|id| {
                let day = 86_400;
                let token = self
                    .shield
                    .tokens
                    .sign("visit", &config.name, at + day, &id)?;
                Some(set_cookie(shield::VISIT_COOKIE, &token, day, ctx.https))
            }),
        };
        let visitor = Visitor {
            id: known.as_deref(),
            address: &address,
        };
        let session_time = Duration::from_secs(room.session_seconds.into());
        match self
            .shield
            .rooms
            .enter(&config.name, visitor, room.max_visitors, session_time)
        {
            Ok(()) => {
                ctx.cookies.extend(fresh);
                Ok(false)
            }
            Err(place) => {
                let mut reply = Reply::page(503, pages::waiting(place));
                reply.cookies.extend(fresh);
                answer(session, reply).await
            }
        }
    }

    /// Counts what the application answered, adds cookies and prepares dynamic protection.
    fn after_answer(
        &self,
        ctx: &mut Context,
        method: &http::Method,
        response: &mut ResponseHeader,
    ) -> Result<()> {
        let state = ctx.state.clone();
        let Some(app) = ctx.app.and_then(|index| state.app(index)) else {
            return Ok(());
        };
        let config: &AppConfig = app.config;
        for cookie in ctx.cookies.drain(..) {
            response.append_header(header::SET_COOKIE, cookie)?;
        }
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let binding = binding(&config.name, &address);
        let status = response.status.as_u16();
        if let Some(behavior) = config.behavior.as_ref().filter(|_| ctx.watched) {
            let (kind, most) = if status == 404 {
                ("404", behavior.not_found)
            } else {
                ("error", behavior.errors)
            };
            if status >= 400 && most > 0 {
                let quota = Quota {
                    requests: most,
                    window: Duration::from_secs(behavior.seconds.into()),
                };
                let hold = Duration::from_secs(behavior.block_seconds.into());
                self.shield.behavior.count(&binding, kind, quota, hold);
            }
        }
        let kind = response
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let html = kind.starts_with("text/html");
        if let Some(replay) = &config.anti_replay
            && replay.mode != ModeName::Off
            && (html || ctx.spent_token)
            && let Ok(nonce) = random()
        {
            let seconds = u64::from(replay.valid_seconds);
            let token = self
                .shield
                .tokens
                .sign("once", &binding, now() + seconds, &nonce);
            if let Some(token) = token {
                let cookie = set_cookie(shield::ONCE_COOKIE, &token, seconds, ctx.https);
                response.append_header(header::SET_COOKIE, cookie)?;
            }
        }
        let Some(dynamic) = config.dynamic.as_ref().filter(|_| ctx.dynamic) else {
            return Ok(());
        };
        let rewrite = if html && dynamic.html {
            Rewrite::Html
        } else if kind.contains("javascript") && dynamic.js {
            Rewrite::Script
        } else {
            return Ok(());
        };
        let other_charset = kind.contains("charset=") && !kind.contains("utf-8");
        let too_long = response
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
            .is_some_and(|length| length > REWRITE_BYTES);
        // A content security policy would keep the rewritten page from running.
        if *method != http::Method::GET
            || status != 200
            || !is_text(response)
            || other_charset
            || too_long
            || response
                .headers
                .contains_key(header::CONTENT_SECURITY_POLICY)
        {
            return Ok(());
        }
        for name in [
            header::CONTENT_LENGTH,
            header::ETAG,
            header::LAST_MODIFIED,
            header::ACCEPT_RANGES,
        ] {
            response.remove_header(&name);
        }
        response.insert_header(header::TRANSFER_ENCODING, "chunked")?;
        response.insert_header(header::CACHE_CONTROL, "no-store")?;
        ctx.rewrite = Some((rewrite, BytesMut::new()));
        Ok(())
    }

    /// Admits the request as a login attempt, or refuses it while its sender is locked out.
    fn guard_login(&self, header: &RequestHeader, ctx: &mut Context, mode: Mode, body: &[u8]) {
        let Some(app) = ctx.state.app(ctx.app.unwrap_or(usize::MAX)) else {
            return;
        };
        let Some(ip) = ctx.client else { return };
        if app.config.login_protection.is_empty() {
            return;
        }
        let headers = header_list(header);
        let request = ctx.request(header, &headers, &[], false);
        if app.policy.trusts(&request.client) {
            return;
        }
        let kind = header
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let address = RateLimiter::address(ip);
        let mut attempts = Vec::new();
        let mut over = Vec::new();
        let mut wait = None;
        for login in &app.config.login_protection {
            if login.mode == ModeName::Off
                || !app.policy.within(&request, &login.path, &login.methods)
            {
                continue;
            }
            let account = login
                .username_field
                .as_deref()
                .and_then(|field| username(kind, body, field));
            let one_account = account.is_some();
            let who = account.unwrap_or_default();
            let initial: String = who.chars().take(1).collect();
            let masked = if one_account {
                format!("{initial}***")
            } else {
                "-".into()
            };
            let label = format!("{}\t{}\t{address}\t{masked}", app.config.name, login.name);
            let key = format!("{} {} {address} {who}", app.config.name, login.name);
            let lockout = Lockout {
                attempts: login.attempts,
                window: Duration::from_secs(login.seconds.into()),
                lock: Duration::from_secs(login.lock_seconds.into()),
            };
            match self.shield.logins.begin(&key, &label, lockout) {
                Ok(attempt) => attempts.push(Login {
                    attempt,
                    failure_status: login.failure_status.clone(),
                    one_account,
                }),
                Err(rest) => {
                    over.push(format!("login:{}", login.name));
                    if mode == Mode::Block && login.mode == ModeName::Block {
                        wait = wait.max(Some(rest.as_secs() + 1));
                    }
                }
            }
        }
        ctx.attempts = attempts;
        ctx.over_limit.extend(over);
        ctx.retry_after = ctx.retry_after.max(wait);
    }

    pub(crate) fn decide(&self, ctx: &Context, result: &Result<Verdict, EngineError>) -> Decision {
        let on_error = ctx
            .app()
            .map_or(OnEngineError::Reject, |app| app.config.on_engine_error);
        match (decide(result, on_error), ctx.app()) {
            (Decision::Reject(status), Some(app)) => {
                Decision::Reject(block_page::status(&app.config.block_page, status))
            }
            (decision, _) => decision,
        }
    }

    /// Records what was found and answers refused requests. Returns whether it was answered.
    async fn conclude(
        &self,
        session: &mut Session,
        ctx: &mut Context,
        body: &[u8],
        body_missing: bool,
        result: &Result<Verdict, EngineError>,
        decision: Decision,
    ) -> Result<bool> {
        let seen = Seen::Request { body, body_missing };
        let id = self.record(session, ctx, &seen, result, &decision)?;
        match (decision, id) {
            (Decision::Reject(status), Some(id)) => {
                refuse_with_page(session, ctx, &id, status).await
            }
            (Decision::Forward, _) if ctx.challenge => self.ask_proof(session, ctx).await,
            _ => Ok(false),
        }
    }

    async fn ask_proof(&self, session: &mut Session, ctx: &Context) -> Result<bool> {
        let Some(app) = ctx.app() else {
            return refuse(session, 403).await;
        };
        let header = session.req_header();
        let address = ctx.client.map(RateLimiter::address).unwrap_or_default();
        let who = Who {
            app: app.config,
            address: &address,
            headers: &header.headers,
            https: ctx.https,
        };
        // Only a page can be returned to. What was sent in a form has to be sent again.
        let back = if header.method == http::Method::GET {
            String::from_utf8_lossy(header.raw_path()).into_owned()
        } else {
            "/".into()
        };
        let secret = app.runtime.captcha_secret.as_deref();
        match self.shield.challenge_page(&who, secret, &back) {
            Some(reply) => answer(session, reply).await,
            None => refuse(session, 503).await,
        }
    }

    /// Tells the event log and the observer. Returns the id of the event, if there is one.
    pub(crate) fn record(
        &self,
        session: &Session,
        ctx: &mut Context,
        seen: &Seen<'_>,
        result: &Result<Verdict, EngineError>,
        decision: &Decision,
    ) -> Result<Option<String>> {
        let nothing = matches!(result, Ok(verdict)
            if verdict.action == Action::Allow && verdict.hits.is_empty());
        ctx.found |= !nothing;
        ctx.refused |= matches!(decision, Decision::Reject(_));
        let id = if nothing {
            None
        } else {
            let id = block_page::new_id().map_err(|error| {
                Error::because(ErrorType::InternalError, "random source", error)
            })?;
            log_event(session, ctx, &id, result, decision);
            let event = ctx.event.get_or_insert_default();
            event.add(&id, result, decision);
            Some(id)
        };
        if let Some(app) = ctx.app() {
            let header = session.req_header();
            let headers = header_list(header);
            let (body, body_missing, is_response) = match seen {
                Seen::Request { body, body_missing } => (*body, *body_missing, false),
                Seen::Response => (&[][..], !matches!(ctx.body, Body::Pass), true),
            };
            self.observer.observe(&Observation {
                app: &app.config.name,
                request: &ctx.request(header, &headers, body, body_missing),
                limits: &app.policy.limits,
                result,
                id: id.as_deref(),
                refused: match decision {
                    Decision::Forward => None,
                    Decision::Reject(status) => Some(status.as_u16()),
                },
                threshold: app.policy.threshold,
                is_response,
            });
        }
        Ok(id)
    }

    /// Holds the beginning of a response until it was inspected (DT-11). The status line may be
    /// on its way already, so refusing means that the connection ends without a body.
    fn inspect_response(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Context,
    ) -> Result<()> {
        let limit = ctx.app().map_or(0, |app| app.config.limits.response_bytes);
        let Some(held) = &mut ctx.response else {
            return Ok(());
        };
        if let Some(chunk) = body.take() {
            held.body.extend_from_slice(&chunk);
        }
        if !end && held.body.len() < limit {
            return Ok(());
        }
        let Some(held) = ctx.response.take() else {
            return Ok(());
        };
        let content = held.body.freeze();
        let started = Instant::now();
        let header = session.req_header();
        let headers = header_list(header);
        let result = match ctx.app() {
            Some(app) => app.policy.evaluate_response(
                &ctx.request(header, &headers, &[], false),
                &Response {
                    status: held.status,
                    body: &content[..content.len().min(limit)],
                },
            ),
            None => Err(EngineError::Panicked),
        };
        ctx.inspection += started.elapsed();
        let decision = match self.decide(ctx, &result) {
            Decision::Reject(_) => Decision::Reject(StatusCode::BAD_GATEWAY),
            forward => forward,
        };
        let id = self.record(session, ctx, &Seen::Response, &result, &decision)?;
        if let (Decision::Reject(status), Some(id)) = (decision, id) {
            ctx.refusal = Some(Refusal { id, status });
            return Err(Error::explain(
                ErrorType::HTTPStatus(status.as_u16()),
                "response refused",
            ));
        }
        *body = (!content.is_empty()).then_some(content);
        Ok(())
    }
}

/// What was inspected.
pub(crate) enum Seen<'a> {
    Request { body: &'a [u8], body_missing: bool },
    Response,
}

/// Reads a body of a known length, so that Pingora still forwards it: it repeats the part it
/// remembers, and [`Gateway::request_body_filter`] replaces that with the whole body. Returns
/// `None` when the client is too slow.
async fn read_body(session: &mut Session, length: usize) -> Result<Option<Bytes>> {
    let mut body = BytesMut::with_capacity(length);
    loop {
        // What is read from here on fits in the part that is remembered, and is not empty.
        if length.saturating_sub(body.len()) <= REPLAY_BYTES {
            session.as_mut().enable_retry_buffering();
        }
        let chunk = session.as_mut().read_request_body();
        let Ok(chunk) = tokio::time::timeout(BODY_SILENCE, chunk).await else {
            return Ok(None);
        };
        match chunk? {
            Some(chunk) => body.extend_from_slice(&chunk),
            None => break,
        }
        if session.as_mut().is_body_done() {
            break;
        }
    }
    Ok(Some(body.freeze()))
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = Context;

    fn new_ctx(&self) -> Context {
        Context {
            state: self.state(),
            started: Instant::now(),
            app: None,
            panel: None,
            client: None,
            https: false,
            host: String::new(),
            websocket: false,
            messages: None,
            held_body: None,
            lease: None,
            tried: Vec::new(),
            origin: Origin::default(),
            body: Body::Pass,
            memory: Vec::new(),
            refusal: None,
            response: None,
            inspection: Duration::ZERO,
            found: false,
            refused: false,
            event: None,
            over_limit: Vec::new(),
            retry_after: None,
            attempts: Vec::new(),
            deny: false,
            challenge: false,
            challenge_if_flagged: false,
            cookies: Vec::new(),
            watched: false,
            spent_token: false,
            dynamic: false,
            rewrite: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Context) -> Result<bool> {
        let state = ctx.state.clone();
        let peer = peer_ip(session);
        ctx.client = peer;
        let header = session.req_header();
        if let Err(reason) = framing::check(header) {
            tracing::warn!(target: "rakitra_waf::event", action = "blocked", client = show(peer),
                reason, "ambiguous request");
            return refuse(session, 400).await;
        }
        // Pingora only reads the first `Connection` header, and keeps idle connections forever.
        let close = header
            .headers
            .get_all(header::CONNECTION)
            .iter()
            .any(|value| {
                value
                    .as_bytes()
                    .split(|byte| *byte == b',')
                    .any(|option| option.trim_ascii().eq_ignore_ascii_case(b"close"))
            });
        if close {
            session.set_keepalive(None);
        } else if session.get_keepalive() == Some(0) {
            session.set_keepalive(Some(IDLE_SECONDS));
        }
        let header = session.req_header();
        let Some(host) = host(header) else {
            return refuse(session, 400).await;
        };
        ctx.host = host.to_ascii_lowercase();

        let secure = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref());
        // Also over TLS, because a CDN in front may send the issuer on to HTTPS.
        if let Some(token) = header.raw_path().strip_prefix(CHALLENGE_PATH)
            && let Some(answer) = std::str::from_utf8(token)
                .ok()
                .and_then(|token| self.challenges.answer(token))
        {
            return respond(
                session,
                StatusCode::OK,
                "text/plain",
                answer.into(),
                None,
                None,
            )
            .await;
        }

        if let Some(panel) = state.snapshot.panel(host) {
            let own_name = secure.map(|digest| {
                let name = digest.extension.get::<ServerName>();
                name.and_then(|name| name.0.as_deref())
                    .is_some_and(|name| state.snapshot.panel(name).is_some())
            });
            return self.admit_to_panel(session, ctx, panel, own_name).await;
        }

        let index = state.snapshot.find(host);
        // A connection is only good for the application whose certificate it was opened with.
        let other_app = secure.is_some_and(|digest| {
            let name = digest
                .extension
                .get::<ServerName>()
                .and_then(|name| name.0.as_deref());
            name.and_then(|name| state.snapshot.find(name)) != index
        });
        let Some((index, app)) = index
            .filter(|_| !other_app)
            .and_then(|index| Some((index, state.app(index)?)))
        else {
            return refuse(session, 421).await;
        };
        ctx.app = Some(index);

        let sources = &app.config.client_ip;
        ctx.https = secure.is_some();
        if let Some(peer) = peer {
            ctx.client = Some(client_ip::resolve(peer, &header.headers, sources));
            if client_ip::is_trusted(peer.to_canonical(), sources) {
                let scheme = header.headers.get("x-forwarded-proto");
                ctx.https |= scheme.is_some_and(|scheme| scheme.as_bytes() == b"https");
            }
        }
        if !ctx.https
            && app.config.tls.as_ref().is_some_and(|tls| tls.redirect)
            && app.runtime.certificate.load().is_some()
        {
            let target = https_location(&ctx.host, state.snapshot.https_port, header.raw_path());
            let Some(target) = target else {
                return refuse(session, 400).await;
            };
            let status = StatusCode::PERMANENT_REDIRECT;
            return respond(
                session,
                status,
                "text/plain",
                Bytes::new(),
                Some(target),
                None,
            )
            .await;
        }

        let upgrade = header.headers.get(header::UPGRADE);
        ctx.websocket =
            upgrade.is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
        if ctx.websocket && !app.config.websocket {
            return refuse(session, 403).await;
        }
        if upgrade.is_some() && !ctx.websocket {
            // Forwarding `Upgrade: h2c` would open a tunnel that is not inspected.
            let header = session.req_header_mut();
            header.remove_header(&header::UPGRADE);
            header.remove_header("HTTP2-Settings");
        }

        if let Some(client) = ctx.client {
            ctx.origin = state.geo.origin(client);
        }
        let reserved = session.req_header().raw_path().starts_with(pages::PREFIX);
        if reserved {
            return self.reserved(session, ctx).await;
        }
        let mode = {
            let headers = header_list(session.req_header());
            app.policy
                .mode_of(&ctx.request(session.req_header(), &headers, &[], false))
        };
        if self.admit(session, ctx, mode).await? {
            return Ok(true);
        }
        if mode == Mode::Off {
            return Ok(false);
        }
        if let Some(dynamic) = &app.config.dynamic {
            let header = session.req_header();
            let headers = header_list(header);
            let request = ctx.request(header, &headers, &[], false);
            ctx.dynamic = !app.policy.trusts(&request.client)
                && app.policy.within(&request, &dynamic.path, &[]);
        }
        let answered = self.inspect(session, ctx, mode).await?;
        let limit = app
            .config
            .api
            .as_ref()
            .and_then(|api| api.websocket.as_ref())
            .map(|websocket| websocket.max_message_bytes);
        if let Some(limit) = limit.filter(|_| ctx.websocket && !answered) {
            // Compressed messages could not be read, so compression is not offered.
            session
                .req_header_mut()
                .remove_header("Sec-WebSocket-Extensions");
            ctx.messages = Some(Messages::WebSocket(rakitra_api::WebSocket::new(limit)));
        }
        Ok(answered)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Context,
    ) -> Result<()> {
        let limit = ctx.app().map_or(0, |app| app.policy.limits.body_bytes);
        let chunk = body.take().unwrap_or_default();
        if ctx.messages.is_some() {
            self.inspect_messages(session, ctx, &chunk)?;
            *body = (!chunk.is_empty() || !end).then_some(chunk);
            return Ok(());
        }
        let too_large = match &mut ctx.body {
            Body::Pass => {
                *body = (!chunk.is_empty() || !end).then_some(chunk);
                return Ok(());
            }
            Body::Accepted(accepted) => {
                *body = Some(if end { accepted.clone() } else { Bytes::new() });
                return Ok(());
            }
            Body::Held(held) => {
                held.extend_from_slice(&chunk);
                held.len() > limit
            }
        };
        if !ctx.reserve(chunk.len()) {
            tracing::error!("body memory is used up, see proxy.body_memory_mb");
            return Err(Error::explain(
                ErrorType::HTTPStatus(503),
                "body memory is used up",
            ));
        }
        if !end && !too_large {
            // An empty chunk is not sent. `None` would end the body.
            *body = Some(Bytes::new());
            return Ok(());
        }
        let Body::Held(held) = std::mem::replace(&mut ctx.body, Body::Pass) else {
            return Ok(());
        };
        let held = held.freeze();
        let inspected = if too_large { &[][..] } else { &held[..] };
        let mut result = ctx.evaluate(session.req_header(), inspected, too_large);
        if !matches!(&result, Ok(verdict) if verdict.action == Action::Block) {
            let mode = {
                let headers = header_list(session.req_header());
                let request = ctx.request(session.req_header(), &headers, &[], false);
                ctx.app().map(|app| app.policy.mode_of(&request))
            };
            if let Some(mode) = mode {
                self.guard_login(session.req_header(), ctx, mode, inspected);
            }
        }
        ctx.apply_limits(&mut result);
        let mut decision = self.decide(ctx, &result);
        // The upstream was contacted already, so there is no page to ask for proof with.
        if ctx.challenge && decision == Decision::Forward {
            decision = Decision::Reject(StatusCode::FORBIDDEN);
        }
        let seen = Seen::Request {
            body: inspected,
            body_missing: too_large,
        };
        let id = self.record(session, ctx, &seen, &result, &decision)?;
        if let (Decision::Reject(status), Some(id)) = (decision, id) {
            ctx.refusal = Some(Refusal { id, status });
            return Err(Error::explain(
                ErrorType::HTTPStatus(status.as_u16()),
                "request refused",
            ));
        }
        ctx.held_body = Some(held.clone());
        *body = (!held.is_empty()).then_some(held);
        Ok(())
    }

    /// Shows the same page as for requests that are refused before the upstream is contacted.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        ctx: &mut Context,
    ) -> FailToProxy {
        let (code, answered) = match &ctx.refusal {
            _ if session.response_written().is_some() => (0, true),
            Some(refusal) => (
                refusal.status.as_u16(),
                refuse_with_page(session, ctx, &refusal.id, refusal.status)
                    .await
                    .is_ok(),
            ),
            None => {
                let code = failure_status(error);
                (code, code == 0 || session.respond_error(code).await.is_ok())
            }
        };
        if !answered {
            tracing::debug!(code, "the client left before it was answered");
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    /// Refused requests are in the event log already.
    fn suppress_error_log(&self, _session: &Session, ctx: &Context, _error: &Error) -> bool {
        ctx.refusal.is_some()
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Context,
    ) -> Result<Box<HttpPeer>> {
        if let Some(socket) = &ctx.panel {
            let path = socket.to_string_lossy();
            return Ok(Box::new(HttpPeer::new_uds(&path, false, String::new())?));
        }
        ctx.lease = None;
        if let Body::Held(held) = &mut ctx.body {
            // After a failed attempt, Pingora repeats the body from its beginning.
            held.clear();
            ctx.memory.clear();
        }
        let selected = ctx
            .app()
            .and_then(|app| app.runtime.pool.select(ctx.client, &ctx.tried));
        let Some((mut peer, lease)) = selected else {
            return Err(Error::explain(
                ErrorType::HTTPStatus(502),
                "no upstream available",
            ));
        };
        if ctx.websocket {
            peer.options.read_timeout = None;
            // WebSocket upgrades as used here only exist in HTTP/1.1.
            peer.options.alpn = pingora::protocols::ALPN::H1;
        }
        ctx.lease = Some(lease);
        Ok(Box::new(peer))
    }

    /// Nothing was sent yet, so another upstream can be tried safely.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Context,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if let Some(lease) = ctx.lease.take() {
            ctx.tried.push(lease.address());
        }
        let more = ctx
            .app()
            .is_some_and(|app| app.runtime.pool.select(ctx.client, &ctx.tried).is_some());
        error.set_retry(more && ctx.tried.len() < MAX_ATTEMPTS);
        error
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream: &mut RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if ctx.panel.is_some() {
            upstream.insert_header(PANEL_CLIENT_HEADER, show(ctx.client))?;
        }
        let Some(app) = ctx.app() else { return Ok(()) };
        let untrusted: Vec<_> = upstream
            .headers
            .keys()
            .filter(|name| client_ip::is_forwarding_header(name.as_str(), &app.config.client_ip))
            .cloned()
            .collect();
        for name in untrusted {
            upstream.remove_header(&name);
        }
        if let Some(ip) = ctx.client {
            upstream.insert_header("X-Forwarded-For", ip.to_string())?;
        }
        upstream.insert_header(
            "X-Forwarded-Proto",
            if ctx.https { "https" } else { "http" },
        )?;
        upstream.insert_header("X-Forwarded-Host", ctx.host.as_str())?;
        if app.policy.inspects_responses() || ctx.dynamic {
            // Only plain responses can be inspected or rewritten.
            upstream.insert_header(header::ACCEPT_ENCODING, "identity")?;
        }
        if ctx.dynamic {
            // Every visit needs the whole page again.
            for name in [
                header::IF_NONE_MATCH,
                header::IF_MODIFIED_SINCE,
                header::RANGE,
            ] {
                upstream.remove_header(&name);
            }
        }
        strip_cookies(upstream)?;
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        let status = response.status.as_u16();
        for login in ctx.attempts.drain(..) {
            if login.failure_status.contains(&status) {
                login.attempt.failed();
            } else if status < 400 && login.one_account {
                login.attempt.succeeded();
            }
        }
        self.learn(session, ctx, status);
        let method = session.req_header().method.clone();
        self.after_answer(ctx, &method, response)?;
        let hsts = ctx
            .app()
            .and_then(|app| app.config.tls.as_ref())
            .is_some_and(|tls| tls.hsts);
        if ctx.https && hsts {
            response.insert_header(header::STRICT_TRANSPORT_SECURITY, HSTS)?;
        }
        let inspects = ctx.app().is_some_and(|app| app.policy.inspects_responses());
        if inspects && session.req_header().method != http::Method::HEAD && is_text(response) {
            ctx.response = Some(HeldResponse {
                status: response.status.as_u16(),
                body: BytesMut::new(),
            });
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Context,
    ) -> Result<Option<Duration>> {
        self.inspect_response(session, body, end, ctx)?;
        rewrite(body, end, ctx);
        Ok(None)
    }

    async fn logging(&self, session: &mut Session, _error: Option<&Error>, ctx: &mut Context) {
        let elapsed: Duration = ctx.started.elapsed();
        let status = session
            .response_written()
            .map(|response| response.status.as_u16());
        if let Some(app) = ctx.app() {
            let header = session.req_header();
            let field = |name| {
                let value = header.headers.get(name);
                value.map_or(&[][..], http::HeaderValue::as_bytes)
            };
            let event = ctx.event.as_ref();
            self.observer.finish(&Finished {
                app: &app.config.name,
                status,
                refused: ctx.refused,
                found: ctx.found,
                method: header.method.as_str(),
                event: event.map(|event| event.id.as_str()),
                rules: event.map_or(&[], |event| &event.rules),
                score: event.map_or(0, |event| event.score),
                threshold: app.policy.threshold,
                inspection: ctx.inspection,
                total: (!ctx.websocket).then_some(elapsed),
                visitor: crate::observer::Visitor {
                    client: ctx.client,
                    country: ctx.origin.country.as_deref(),
                    host: &ctx.host,
                    path: split_target(header.raw_path()).0,
                    user_agent: field(header::USER_AGENT),
                    referrer: field(header::REFERER),
                },
            });
        }
        if !ctx.state.snapshot.access_log {
            return;
        }
        let header = session.req_header();
        let (path, query) = split_target(header.raw_path());
        tracing::info!(
            target: "rakitra_waf::access",
            app = ctx.app().map(|app| app.config.name.as_str()),
            client = show(ctx.client),
            method = header.method.as_str(),
            path = %path.escape_ascii(),
            query = query.map(|query| ctx.state.snapshot.masker.query(query)),
            protocol = ?header.version,
            status,
            bytes = session.body_bytes_sent(),
            duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            upstream = ctx.lease.as_ref().map(|lease| lease.address().to_string()),
        );
    }

    /// Pingora writes this to its own error log, so it must not contain the query (SC-04).
    fn request_summary(&self, session: &Session, _ctx: &Context) -> String {
        let header = session.req_header();
        let (path, _) = split_target(header.raw_path());
        format!("{} {}", header.method, path.escape_ascii())
    }
}

/// The status Pingora uses for errors, by who caused them. 0 when nobody is there to read it.
fn failure_status(error: &Error) -> u16 {
    match (error.etype(), error.esource()) {
        (ErrorType::HTTPStatus(code), _) => *code,
        (_, ErrorSource::Upstream) => 502,
        (
            ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed,
            ErrorSource::Downstream,
        ) => 0,
        (_, ErrorSource::Downstream) => 400,
        _ => 500,
    }
}

/// Rewrites a page or script for dynamic protection once it is complete.
fn rewrite(body: &mut Option<Bytes>, end: bool, ctx: &mut Context) {
    let Some((kind, mut held)) = ctx.rewrite.take() else {
        return;
    };
    if let Some(chunk) = body.take() {
        held.extend_from_slice(&chunk);
    }
    if held.len() > REWRITE_BYTES {
        // Too large after all: what is here goes on unchanged, and the rest follows.
        *body = Some(held.freeze());
    } else if end {
        let changed = match kind {
            Rewrite::Html => dynamic::html(&held),
            Rewrite::Script => dynamic::script(&held),
        };
        *body = Some(changed.map_or_else(|| held.freeze(), Bytes::from));
    } else {
        ctx.rewrite = Some((kind, held));
    }
}

/// The cookies of this server are none of the application's business.
fn strip_cookies(upstream: &mut RequestHeader) -> Result<()> {
    let own = |pair: &[u8]| pair.starts_with(b"rakitra_");
    let pairs: Vec<Vec<u8>> = upstream
        .headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .map(|pair| pair.trim_ascii().to_vec())
        .collect();
    if !pairs.iter().any(|pair| own(pair)) {
        return Ok(());
    }
    upstream.remove_header(&header::COOKIE);
    let kept: Vec<Vec<u8>> = pairs.into_iter().filter(|pair| !own(pair)).collect();
    if !kept.is_empty() {
        let value = http::HeaderValue::from_bytes(&kept.join(&b"; "[..]))
            .map_err(|error| Error::because(ErrorType::InternalError, "cookie", error))?;
        upstream.insert_header(header::COOKIE, value)?;
    }
    Ok(())
}

/// A form that was sent to this server. `None` when it is too large or too slow.
async fn read_form(session: &mut Session) -> Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let chunk = session.as_mut().read_request_body();
        let Ok(chunk) = tokio::time::timeout(BODY_SILENCE, chunk).await else {
            return Ok(None);
        };
        let Some(chunk) = chunk? else {
            return Ok(Some(body));
        };
        if body.len() + chunk.len() > FORM_BYTES {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
        if session.as_mut().is_body_done() {
            return Ok(Some(body));
        }
    }
}

/// Sends a page or redirect of this server.
async fn answer(session: &mut Session, reply: Reply) -> Result<bool> {
    let status = StatusCode::from_u16(reply.status)
        .map_err(|error| Error::because(ErrorType::InternalError, "status", error))?;
    let body = Bytes::from(reply.body);
    let mut response = ResponseHeader::build(status, Some(8))?;
    response.insert_header(header::CONTENT_TYPE, "text/html; charset=utf-8")?;
    response.insert_header(header::CONTENT_LENGTH, body.len())?;
    response.insert_header(header::CACHE_CONTROL, "no-store")?;
    response.insert_header("X-Content-Type-Options", "nosniff")?;
    response.insert_header("Referrer-Policy", "same-origin")?;
    if let Some(location) = reply.location {
        response.insert_header(header::LOCATION, location)?;
    }
    for cookie in reply.cookies {
        response.append_header(header::SET_COOKIE, cookie)?;
    }
    session.set_keepalive(None);
    let head = session.req_header().method == http::Method::HEAD || body.is_empty();
    session
        .write_response_header(Box::new(response), head)
        .await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}

pub(crate) fn header_list(header: &RequestHeader) -> Vec<(&str, &[u8])> {
    header
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect()
}

/// Whether the response is text that can be held back. Event streams have to flow.
fn is_text(response: &ResponseHeader) -> bool {
    let kind = response
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let plain = response
        .headers
        .get(header::CONTENT_ENCODING)
        .is_none_or(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"));
    let text = (kind.starts_with("text/") && !kind.starts_with("text/event-stream"))
        || kind.contains("json")
        || kind.contains("xml")
        || kind.contains("javascript");
    plain && text && response.status != StatusCode::SWITCHING_PROTOCOLS
}

/// Host name without port, or `None` when it is missing or ambiguous.
fn host(header: &RequestHeader) -> Option<&str> {
    let mut hosts = header.headers.get_all(header::HOST).iter();
    let value = match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.to_str().ok()?,
        (None, _) => header.uri.authority()?.as_str(),
        (Some(_), Some(_)) => return None,
    };
    let name = match value.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => value,
    };
    (!name.is_empty()).then_some(name)
}

fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    match target.iter().position(|byte| *byte == b'?') {
        Some(index) => (&target[..index], Some(&target[index + 1..])),
        None => (target, None),
    }
}

fn peer_ip(session: &Session) -> Option<IpAddr> {
    Some(session.client_addr()?.as_inet()?.ip())
}

fn show(ip: Option<IpAddr>) -> String {
    ip.map(|ip| ip.to_string()).unwrap_or_default()
}

/// Address of the same page over HTTPS. `host` belongs to a configured application or the panel,
/// so this cannot be used to send visitors elsewhere.
fn https_location(host: &str, port: u16, target: &[u8]) -> Option<String> {
    let target = std::str::from_utf8(target).ok()?;
    if !target.starts_with('/') {
        return None;
    }
    let port = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    Some(format!("https://{host}{port}{target}"))
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json") && !accept.contains("text/html"))
}

/// Rejects without explanation and closes the connection.
async fn refuse(session: &mut Session, status: u16) -> Result<bool> {
    session.set_keepalive(None);
    session.respond_error(status).await?;
    Ok(true)
}

/// Rejects with a page that shows the id of the event.
async fn refuse_with_page(
    session: &mut Session,
    ctx: &Context,
    id: &str,
    status: StatusCode,
) -> Result<bool> {
    let Some(app) = ctx.app() else {
        return refuse(session, status.as_u16()).await;
    };
    let json = wants_json(&session.req_header().headers);
    let page = app.runtime.page.render(id, json);
    respond(
        session,
        status,
        page.content_type,
        page.body,
        None,
        ctx.retry_after,
    )
    .await
}

/// Answers instead of the application.
async fn respond(
    session: &mut Session,
    status: StatusCode,
    content_type: &str,
    body: Bytes,
    location: Option<String>,
    retry_after: Option<u64>,
) -> Result<bool> {
    let mut response = ResponseHeader::build(status, Some(7))?;
    response.insert_header(header::CONTENT_TYPE, content_type)?;
    response.insert_header(header::CONTENT_LENGTH, body.len())?;
    response.insert_header(header::CACHE_CONTROL, "no-store")?;
    response.insert_header("X-Content-Type-Options", "nosniff")?;
    if let Some(location) = location {
        response.insert_header(header::LOCATION, location)?;
    }
    if let Some(seconds) = retry_after {
        response.insert_header(header::RETRY_AFTER, seconds)?;
    }
    // The request body was not read, so the connection cannot be reused.
    session.set_keepalive(None);
    let head = session.req_header().method == http::Method::HEAD || body.is_empty();
    session
        .write_response_header(Box::new(response), head)
        .await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}

/// Records where a rule matched, never the value: it may hold passwords or tokens (SC-04).
fn log_event(
    session: &Session,
    ctx: &Context,
    id: &str,
    result: &Result<Verdict, EngineError>,
    decision: &Decision,
) {
    let header = session.req_header();
    let (path, _) = split_target(header.raw_path());
    let action = if *decision == Decision::Forward {
        "flagged"
    } else {
        "blocked"
    };
    let client = show(ctx.client);
    let app = ctx.app().map(|app| app.config.name.as_str());
    let method = header.method.as_str();
    let path = path.escape_ascii();
    match result {
        Ok(verdict) => {
            let rules: Vec<_> = verdict
                .hits
                .iter()
                .map(|hit| format!("{} {}", hit.rule_id, hit.location))
                .collect();
            tracing::info!(target: "rakitra_waf::event", id, app, action, client, method, %path,
                score = verdict.score, rules = rules.join(","));
        }
        Err(error) => {
            tracing::error!(target: "rakitra_waf::event", id, app, action, client, method, %path,
                %error, "inspection failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_errors_fail_closed_unless_configured() {
        let error = Err(EngineError::Panicked);
        assert_eq!(
            decide(&error, OnEngineError::Reject),
            Decision::Reject(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(decide(&error, OnEngineError::Pass), Decision::Forward);
    }

    #[test]
    fn reads_the_host() {
        let host_of = |values: &[&str]| {
            let mut header = RequestHeader::build("GET", b"/", None).unwrap();
            for value in values {
                header.append_header("Host", *value).unwrap();
            }
            host(&header).map(str::to_owned)
        };
        assert_eq!(host_of(&["a.test:8080"]).as_deref(), Some("a.test"));
        assert_eq!(host_of(&["a.test"]).as_deref(), Some("a.test"));
        assert_eq!(host_of(&["a.test", "b.test"]), None);
        assert_eq!(host_of(&[]), None);
        assert_eq!(host_of(&[":80"]), None);
    }
}
