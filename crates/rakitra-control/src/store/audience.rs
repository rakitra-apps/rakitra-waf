// SPDX-License-Identifier: AGPL-3.0-only
//! Who visits, from where, and what they open (OP-04). Only counts are kept: nothing here leads
//! back to an address.

use std::collections::HashMap;

use rakitra_client::{Audience, Counted, PopularPage};
use rakitra_proxy::Finished;
use sqlx::any::AnyRow;
use sqlx::{Any, Row, Transaction};

use super::{DAY, HOUR, Result, Slice, Store, place, signed, unsigned};

const KEPT: i64 = 31 * DAY;
/// Names of one kind that an application can have in an hour. Visitors choose most of them, so
/// without a limit they could fill the database. Later ones are not counted.
const NAMES: usize = 250;
const LONGEST: usize = 200;
/// Rows in lists of what occurs most.
const TOP: u32 = 10;
/// More than there are countries.
const ALL: u32 = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Country,
    Status,
    Browser,
    System,
    Referrer,
    Page,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Country => "country",
            Self::Status => "status",
            Self::Browser => "browser",
            Self::System => "system",
            Self::Referrer => "referrer",
            Self::Page => "page",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Count {
    requests: u64,
    blocked: u64,
}

/// One request, reduced to what is counted. Made before the counters are locked.
pub(super) struct Seen {
    names: Vec<(Kind, String)>,
    blocked: bool,
    address: Option<u64>,
    visitor: Option<u64>,
}

impl Seen {
    pub fn new(finished: &Finished<'_>) -> Self {
        let visitor = &finished.visitor;
        let agent = visitor.user_agent;
        let agent = String::from_utf8_lossy(&agent[..agent.len().min(512)]).to_ascii_lowercase();
        let mut names = vec![
            (
                Kind::Country,
                visitor.country.unwrap_or_default().to_owned(),
            ),
            (Kind::Browser, browser(&agent).to_owned()),
            (Kind::System, system(&agent).to_owned()),
        ];
        if let Some(status) = finished.status {
            names.push((Kind::Status, status.to_string()));
        }
        if !finished.refused {
            names.extend(
                referrer(visitor.referrer, visitor.host).map(|name| (Kind::Referrer, name)),
            );
            // Others are mostly scanners that try addresses.
            if matches!(finished.status, Some(200..=299 | 304)) {
                names.extend(page(visitor.path).map(|name| (Kind::Page, name)));
            }
        }
        let address = visitor.client.map(|ip| ip.to_canonical().to_string());
        Self {
            names,
            blocked: finished.refused,
            address: address.as_ref().map(|address| hash(&[address.as_bytes()])),
            visitor: address
                .as_ref()
                .map(|address| hash(&[address.as_bytes(), b" ", visitor.user_agent])),
        }
    }
}

/// The site that a visitor came from, unless it is this one.
fn referrer(value: &[u8], host: &str) -> Option<String> {
    let value = std::str::from_utf8(value).ok()?;
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))?;
    let site = rest.split(['/', '?', '#']).next()?;
    let site = site.rsplit('@').next()?;
    // Leaves out the port, but not a part of an IPv6 address.
    let site = match site.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => site,
    };
    let known = |byte: u8| byte.is_ascii_alphanumeric() || b".-_[]:".contains(&byte);
    let fits = !site.is_empty() && site.len() <= LONGEST && site.bytes().all(known);
    (fits && !site.eq_ignore_ascii_case(host)).then(|| site.to_ascii_lowercase())
}

/// A page, but not the images, scripts and styles that belong to it.
fn page(path: &[u8]) -> Option<String> {
    const PARTS: [&str; 19] = [
        "js",
        "mjs",
        "css",
        "map",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "webp",
        "avif",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "mp4",
        "webm",
        "webmanifest",
    ];
    let path = std::str::from_utf8(path).ok()?;
    let last = path.rsplit('/').next()?;
    let part = last.rsplit_once('.').is_some_and(|(_, extension)| {
        PARTS
            .iter()
            .any(|part| extension.eq_ignore_ascii_case(part))
    });
    (path.len() <= LONGEST && !part).then(|| place(path))
}

/// Browser and operating system.
pub(crate) fn describe_agent(agent: &[u8]) -> (&'static str, &'static str) {
    let agent = String::from_utf8_lossy(&agent[..agent.len().min(512)]).to_ascii_lowercase();
    (browser(&agent), system(&agent))
}

/// `agent` is in lower case. Browsers name the ones they are compatible with too, so the order
/// matters.
fn browser(agent: &str) -> &'static str {
    const KNOWN: [(&[&str], &str); 13] = [
        (&["bot", "crawl", "spider", "slurp"], "Bots"),
        (&["edg/", "edge/", "edga/", "edgios/"], "Edge"),
        (&["opr/", "opera"], "Opera"),
        (&["samsungbrowser/"], "Samsung Internet"),
        (&["firefox/", "fxios/"], "Firefox"),
        (&["chrome/", "crios/", "chromium/"], "Chrome"),
        (&["safari/"], "Safari"),
        (&["curl/"], "curl"),
        (&["wget/"], "Wget"),
        (&["python"], "Python"),
        (&["go-http-client"], "Go"),
        (&["java/", "okhttp", "apache-httpclient"], "Java"),
        (&["node", "axios", "undici"], "Node.js"),
    ];
    recognize(agent, &KNOWN)
}

fn system(agent: &str) -> &'static str {
    const KNOWN: [(&[&str], &str); 6] = [
        (&["windows"], "Windows"),
        (&["android"], "Android"),
        (&["iphone", "ipad", "ipod"], "iOS"),
        (&["mac os x", "macintosh"], "macOS"),
        (&["cros "], "ChromeOS"),
        (&["linux", "x11"], "Linux"),
    ];
    recognize(agent, &KNOWN)
}

fn recognize(agent: &str, known: &[(&[&str], &'static str)]) -> &'static str {
    if agent.is_empty() {
        return "Unknown";
    }
    let found = known
        .iter()
        .find(|(parts, _)| parts.iter().any(|part| agent.contains(part)));
    found.map_or("Other", |(_, name)| name)
}

/// FNV-1a, with the end of `SplitMix64` so that every bit counts. Has to stay the same, because
/// what is made of it is stored.
fn hash(parts: &[&[u8]]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in parts.iter().copied().flatten() {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    hash ^ (hash >> 31)
}

/// Estimates how many different things were added (`HyperLogLog`). Those of several hours can be
/// put together, and what was added cannot be read from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sketch(Vec<u8>);

impl Sketch {
    const BITS: u32 = 10;
    const SIZE: usize = 1 << Self::BITS;
    /// First byte of the two ways to store it.
    const FULL: u8 = 0;
    const SPARSE: u8 = 1;

    fn raise(&mut self, index: usize, rank: u8) {
        if self.0.is_empty() {
            self.0.resize(Self::SIZE, 0);
        }
        if let Some(register) = self.0.get_mut(index) {
            *register = rank.max(*register);
        }
    }

    fn add(&mut self, hash: u64) {
        let index = usize::try_from(hash >> (64 - Self::BITS)).unwrap_or(0);
        let zeros = (hash << Self::BITS).leading_zeros().min(64 - Self::BITS);
        self.raise(index, u8::try_from(zeros + 1).unwrap_or(u8::MAX));
    }

    fn merge(&mut self, other: &Self) {
        for (index, rank) in other.used() {
            self.raise(index, rank);
        }
    }

    fn used(&self) -> impl Iterator<Item = (usize, u8)> {
        let all = self.0.iter().copied().enumerate();
        all.filter(|(_, rank)| *rank > 0)
    }

    fn estimate(&self) -> u64 {
        if self.0.is_empty() {
            return 0;
        }
        let size = f64::from(1_u32 << Self::BITS);
        let sum: f64 = self.0.iter().map(|rank| 0.5_f64.powi((*rank).into())).sum();
        let mut estimate = 0.7213 / (1.0 + 1.079 / size) * size * size / sum;
        let empty = self.0.iter().filter(|rank| **rank == 0).count();
        if estimate <= 2.5 * size && empty > 0 {
            estimate = size * (size / f64::from(u32::try_from(empty).unwrap_or(1))).ln();
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let estimate = estimate.round() as u64;
        estimate
    }

    /// Most hours of most applications have few visitors, so then only what is used is stored.
    fn encode(&self) -> Vec<u8> {
        if self.used().count() * 3 >= Self::SIZE {
            return [&[Self::FULL], self.0.as_slice()].concat();
        }
        let mut bytes = vec![Self::SPARSE];
        for (index, rank) in self.used() {
            bytes.extend(u16::try_from(index).unwrap_or(0).to_le_bytes());
            bytes.push(rank);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut sketch = Self::default();
        match bytes.split_first() {
            Some((&Self::FULL, registers)) => {
                for (index, rank) in registers.iter().enumerate() {
                    sketch.raise(index, *rank);
                }
            }
            Some((_, entries)) => {
                for [low, high, rank] in entries.as_chunks::<3>().0 {
                    sketch.raise(u16::from_le_bytes([*low, *high]).into(), *rank);
                }
            }
            None => {}
        }
        sketch
    }
}

/// Requests of one application, by who sent them and what they were for.
#[derive(Debug, Clone, Default)]
pub(crate) struct Breakdown {
    counts: HashMap<Kind, HashMap<String, Count>>,
    addresses: Sketch,
    visitors: Sketch,
}

impl Breakdown {
    pub(super) fn add(&mut self, seen: Seen) {
        for (kind, name) in seen.names {
            let names = self.counts.entry(kind).or_default();
            if names.len() >= NAMES && !names.contains_key(&name) {
                continue;
            }
            let count = names.entry(name).or_default();
            count.requests += 1;
            count.blocked += u64::from(seen.blocked);
        }
        if let Some(hash) = seen.address {
            self.addresses.add(hash);
        }
        if let Some(hash) = seen.visitor {
            self.visitors.add(hash);
        }
    }
}

pub(super) async fn add(
    change: &mut Transaction<'_, Any>,
    time: i64,
    app: &str,
    new: &Breakdown,
) -> Result<()> {
    let hour = time - time.rem_euclid(HOUR);
    for (kind, names) in &new.counts {
        let known: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM breakdowns WHERE kind = $1 AND time = $2 AND app = $3",
        )
        .bind(kind.name())
        .bind(hour)
        .bind(app)
        .fetch_one(&mut **change)
        .await?;
        let mut room = NAMES.saturating_sub(usize::try_from(known).unwrap_or(NAMES));
        for (name, count) in names {
            let updated = sqlx::query(
                "UPDATE breakdowns SET requests = requests + $1, blocked = blocked + $2
                 WHERE kind = $3 AND time = $4 AND app = $5 AND name = $6",
            )
            .bind(signed(count.requests))
            .bind(signed(count.blocked))
            .bind(kind.name())
            .bind(hour)
            .bind(app)
            .bind(name)
            .execute(&mut **change)
            .await?;
            if updated.rows_affected() > 0 || room == 0 {
                continue;
            }
            room -= 1;
            sqlx::query(
                "INSERT INTO breakdowns (kind, time, app, name, requests, blocked)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(kind.name())
            .bind(hour)
            .bind(app)
            .bind(name)
            .bind(signed(count.requests))
            .bind(signed(count.blocked))
            .execute(&mut **change)
            .await?;
        }
    }
    for (kind, sketch) in [("addresses", &new.addresses), ("visitors", &new.visitors)] {
        let stored: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT registers FROM sketches WHERE kind = $1 AND time = $2 AND app = $3",
        )
        .bind(kind)
        .bind(hour)
        .bind(app)
        .fetch_optional(&mut **change)
        .await?;
        let mut sum = Sketch::decode(&stored.unwrap_or_default());
        sum.merge(sketch);
        sqlx::query(
            "INSERT INTO sketches (kind, time, app, registers) VALUES ($1, $2, $3, $4)
             ON CONFLICT (kind, time, app) DO UPDATE SET registers = excluded.registers",
        )
        .bind(kind)
        .bind(hour)
        .bind(app)
        .bind(sum.encode())
        .execute(&mut **change)
        .await?;
    }
    Ok(())
}

impl Store {
    pub(super) async fn clean_audience(&self, time: i64) -> Result<()> {
        for statement in [
            "DELETE FROM breakdowns WHERE time < $1",
            "DELETE FROM sketches WHERE time < $1",
        ] {
            sqlx::query(statement)
                .bind(time - KEPT)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Whether there is a database for countries is not known here.
    pub(crate) async fn audience(&self, of: &Slice) -> Result<Audience> {
        let pages = sqlx::query(
            "SELECT name, CAST(SUM(requests) AS BIGINT) AS total, app FROM breakdowns
             WHERE kind = $1 AND time >= $2 AND time < $3
               AND ($4 IS NULL OR app IN (SELECT value FROM json_each($4)))
             GROUP BY app, name ORDER BY total DESC, app, name LIMIT $5",
        )
        .bind(Kind::Page.name())
        .bind(of.since)
        .bind(of.until)
        .bind(of.apps.as_deref())
        .bind(i64::from(TOP))
        .fetch_all(&self.pool)
        .await?;
        let page = |row: &AnyRow| -> Result<PopularPage> {
            Ok(PopularPage {
                app: row.try_get(2)?,
                path: row.try_get(0)?,
                requests: unsigned(row.try_get(1)?),
            })
        };
        let attackers: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT client) FROM events WHERE time >= $1 AND time < $2
               AND ($3 IS NULL OR app IN (SELECT value FROM json_each($3)))",
        )
        .bind(of.since)
        .bind(of.until)
        .bind(of.apps.as_deref())
        .fetch_one(&self.pool)
        .await?;
        Ok(Audience {
            since: of.since,
            country_database: false,
            addresses: self.different("addresses", of).await?,
            visitors: self.different("visitors", of).await?,
            attackers: unsigned(attackers),
            countries: self.counted(Kind::Country, of, ALL).await?,
            statuses: self.counted(Kind::Status, of, TOP).await?,
            browsers: self.counted(Kind::Browser, of, TOP).await?,
            systems: self.counted(Kind::System, of, TOP).await?,
            referrers: self.counted(Kind::Referrer, of, TOP).await?,
            pages: pages.iter().map(page).collect::<Result<_>>()?,
        })
    }

    async fn counted(&self, kind: Kind, of: &Slice, limit: u32) -> Result<Vec<Counted>> {
        let rows = sqlx::query(
            "SELECT name, CAST(SUM(requests) AS BIGINT) AS total, CAST(SUM(blocked) AS BIGINT)
             FROM breakdowns WHERE kind = $1 AND time >= $2 AND time < $3
               AND ($4 IS NULL OR app IN (SELECT value FROM json_each($4)))
             GROUP BY name ORDER BY total DESC, name LIMIT $5",
        )
        .bind(kind.name())
        .bind(of.since)
        .bind(of.until)
        .bind(of.apps.as_deref())
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(Counted {
                    name: row.try_get(0)?,
                    requests: unsigned(row.try_get(1)?),
                    blocked: unsigned(row.try_get(2)?),
                })
            })
            .collect()
    }

    async fn different(&self, kind: &str, of: &Slice) -> Result<u64> {
        let stored: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT registers FROM sketches WHERE kind = $1 AND time >= $2 AND time < $3
               AND ($4 IS NULL OR app IN (SELECT value FROM json_each($4)))",
        )
        .bind(kind)
        .bind(of.since)
        .bind(of.until)
        .bind(of.apps.as_deref())
        .fetch_all(&self.pool)
        .await?;
        let mut sum = Sketch::default();
        for registers in stored {
            sum.merge(&Sketch::decode(&registers));
        }
        Ok(sum.estimate())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rakitra_proxy::Visitor;

    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";

    #[test]
    fn estimates_are_close_also_after_storing() {
        for count in [0_u32, 1, 10, 500, 3000, 100_000] {
            let mut halves = [Sketch::default(), Sketch::default()];
            for n in 0..count {
                let hash = hash(&[&n.to_le_bytes()]);
                halves[usize::from(n % 2 == 0)].add(hash);
                // Some are in both, and all are added twice.
                halves[usize::from(n % 3 == 0)].add(hash);
            }
            let [mut sum, other] = halves.map(|half| {
                let stored = Sketch::decode(&half.encode());
                assert_eq!(stored.estimate(), half.estimate());
                stored
            });
            sum.merge(&other);
            #[allow(clippy::cast_precision_loss)]
            let found = sum.estimate() as f64;
            let expected = f64::from(count);
            assert!(
                (found - expected).abs() <= expected * 0.1,
                "{count}: {found}"
            );
        }
        Sketch::decode(&[1, 0xff, 0xff, 9, 3]);
        Sketch::decode(&[0; 5000]);
    }

    #[test]
    fn recognizes_programs() {
        let edge = format!("{CHROME} Edg/140.0");
        let phone =
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1";
        let google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        for (agent, expected) in [
            (CHROME, ("Chrome", "Windows")),
            (&edge, ("Edge", "Windows")),
            (phone, ("Safari", "iOS")),
            (google, ("Bots", "Other")),
            ("curl/8.9", ("curl", "Other")),
            ("", ("Unknown", "Unknown")),
        ] {
            let agent = agent.to_ascii_lowercase();
            assert_eq!((browser(&agent), system(&agent)), expected, "{agent}");
        }
    }

    #[test]
    fn keeps_other_sites_and_pages_only() {
        let from = |value: &str| referrer(value.as_bytes(), "shop.test");
        assert_eq!(
            from("https://News.test:8443/a?b=secret"),
            Some("news.test".into())
        );
        assert_eq!(
            from("https://user:pass@news.test/"),
            Some("news.test".into())
        );
        for value in [
            "https://shop.test/cart",
            "",
            "news.test",
            "https://",
            "https://<b>/",
        ] {
            assert_eq!(from(value), None, "{value}");
        }
        assert_eq!(page(b"/products"), Some("/products".into()));
        assert_eq!(page(b"/app/main.JS"), None);
        assert_eq!(page(&[b'a'; 300]), None);
    }

    #[test]
    fn a_visitor_cannot_add_names_without_end() {
        let mut breakdown = Breakdown::default();
        for n in 0..2 * NAMES {
            let path = format!("/{}", "x".repeat(n % LONGEST) + &"y".repeat(n / LONGEST));
            breakdown.add(Seen::new(&Finished {
                app: "shop",
                status: Some(200),
                refused: false,
                found: false,
                method: "GET",
                event: None,
                rules: &[],
                score: 0,
                threshold: 5,
                inspection: Duration::ZERO,
                total: None,
                visitor: Visitor {
                    path: path.as_bytes(),
                    ..Visitor::default()
                },
            }));
        }
        assert!(breakdown.counts[&Kind::Page].len() <= NAMES);
        let unknown = breakdown.counts[&Kind::Country][""];
        assert_eq!(unknown.requests, u64::try_from(2 * NAMES).unwrap());
    }
}
