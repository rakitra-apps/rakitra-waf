// SPDX-License-Identifier: AGPL-3.0-only

use std::net::IpAddr;
use std::time::Duration;

use rakitra_engine::{EngineError, Limits, Request, Verdict};

/// One inspected request or response.
pub struct Observation<'a> {
    pub app: &'a str,
    pub request: &'a Request<'a>,
    pub limits: &'a Limits,
    pub result: &'a Result<Verdict, EngineError>,
    /// Present when something was found. The visitor of a refused request sees it.
    pub id: Option<&'a str>,
    /// The status the request was refused with.
    pub refused: Option<u16>,
    pub threshold: u32,
    /// It was the response that was inspected. The request was observed before.
    pub is_response: bool,
}

/// A request that is over, also one that was not inspected.
#[derive(Debug, Clone, Copy)]
pub struct Finished<'a> {
    pub app: &'a str,
    /// Absent when the client left before it was answered.
    pub status: Option<u16>,
    pub refused: bool,
    /// Something was found in the request or the response.
    pub found: bool,
    pub method: &'a str,
    /// The id of the event, when something was found.
    pub event: Option<&'a str>,
    /// Ids of what matched.
    pub rules: &'a [String],
    pub score: u32,
    /// The score from which requests are refused.
    pub threshold: u32,
    /// What the inspection added to the time.
    pub inspection: Duration,
    /// From the request to the end of the answer. Absent for WebSocket, which has no such end.
    pub total: Option<Duration>,
    pub visitor: Visitor<'a>,
}

/// Who sent a request, and what for. Everything except the address and the country is as the
/// visitor wrote it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Visitor<'a> {
    pub client: Option<IpAddr>,
    pub country: Option<&'a str>,
    /// Without a port.
    pub host: &'a str,
    /// Without the query.
    pub path: &'a [u8],
    pub user_agent: &'a [u8],
    pub referrer: &'a [u8],
}

/// Learns about traffic while it is handled, so it must return at once (NF-04).
pub trait Observer: Send + Sync + 'static {
    fn observe(&self, observation: &Observation<'_>);
    fn finish(&self, finished: &Finished<'_>);
}
