// SPDX-License-Identifier: AGPL-3.0-only
//! Numbers over time (OP-11). They cover every request, also those that are not recorded.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use rakitra_client::{Pulse, Ranked, TopClient, TopPath, TopRule};
use rakitra_proxy::Finished;
use sqlx::any::AnyRow;
use sqlx::{Any, Row, Transaction};

use super::{DAY, Result, Store, signed, unsigned};

pub(crate) const MINUTE: i64 = 60 * 1000;
pub(crate) const HOUR: i64 = 60 * MINUTE;
/// Two times 24 hours, to compare with the day before, and some more.
pub(crate) const MINUTES_KEPT: i64 = 3 * DAY;
const HOURS_KEPT: i64 = 100 * DAY;
/// Seconds that are kept in memory.
pub(crate) const PULSES: i64 = 60;
/// Rows in lists of what occurs most.
const TOP: u32 = 10;
/// More than an hour, in microseconds.
const LONGEST: u64 = (1 << 32) - 1;

/// Counts durations in steps that grow with the duration, four for each doubling. That is exact
/// to about 10 percent, and the histograms of several periods can be added up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Histogram(Vec<u64>);

impl Histogram {
    fn index(micros: u64) -> usize {
        let micros = micros.min(LONGEST);
        let index = match micros {
            0..4 => micros,
            _ => {
                let doubling = u64::from(micros.ilog2()) - 2;
                4 + 4 * doubling + ((micros >> doubling) & 3)
            }
        };
        usize::try_from(index).unwrap_or(0)
    }

    /// The shortest duration of a step, in microseconds.
    fn start(index: usize) -> u64 {
        let index = u64::try_from(index).unwrap_or(0);
        match index {
            0..4 => index,
            _ => (4 + index % 4) << (index / 4 - 1),
        }
    }

    pub fn add(&mut self, duration: Duration) {
        let index = Self::index(u64::try_from(duration.as_micros()).unwrap_or(LONGEST));
        if self.0.len() <= index {
            self.0.resize(index + 1, 0);
        }
        self.0[index] += 1;
    }

    pub fn merge(&mut self, other: &Self) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (count, more) in self.0.iter_mut().zip(&other.0) {
            *count = count.saturating_add(*more);
        }
    }

    /// How many were shorter than a power of two, in microseconds. Exact, because a step starts
    /// there.
    pub fn below(&self, micros: u64) -> u64 {
        self.0.iter().take(Self::index(micros)).sum()
    }

    pub fn count(&self) -> u64 {
        self.0.iter().sum()
    }

    /// The duration in milliseconds that this many percent of the requests did not exceed.
    pub fn percentile(&self, percent: u64) -> Option<f64> {
        let all = self.0.iter().fold(0_u64, |sum, n| sum.saturating_add(*n));
        let rank = all.saturating_mul(percent).div_ceil(100).max(1);
        let mut seen = 0_u64;
        let index = self.0.iter().position(|count| {
            seen = seen.saturating_add(*count);
            seen >= rank
        })?;
        let middle = Self::start(index) + Self::start(index + 1);
        #[allow(clippy::cast_precision_loss)]
        let micros = middle as f64 / 2.0;
        Some(micros / 1000.0)
    }

    /// Seven bits per byte, the lowest first. The highest bit says that more follow.
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.0.len());
        for count in &self.0 {
            let mut rest = *count;
            while rest >= 0x80 {
                bytes.push(rest.to_le_bytes()[0] | 0x80);
                rest >>= 7;
            }
            bytes.push(rest.to_le_bytes()[0]);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut counts = Vec::new();
        let (mut count, mut shift) = (0_u64, 0);
        for byte in bytes {
            count |= u64::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
            shift += 7;
            if byte & 0x80 == 0 {
                counts.push(count);
                (count, shift) = (0, 0);
            }
        }
        counts.truncate(Self::index(LONGEST) + 1);
        Self(counts)
    }
}

/// Requests of one application in one period.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    pub requests: u64,
    pub blocked: u64,
    pub flagged: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    pub inspection: Histogram,
    pub total: Histogram,
    /// Not stored. The database only keeps the histograms.
    pub inspection_sum: Duration,
    pub total_sum: Duration,
}

impl Tally {
    pub fn add(&mut self, finished: &Finished<'_>) {
        self.requests += 1;
        self.blocked += u64::from(finished.refused);
        self.flagged += u64::from(finished.found && !finished.refused);
        match finished.status {
            Some(400..500) if !finished.refused => self.client_errors += 1,
            Some(500..600) if !finished.refused => self.server_errors += 1,
            _ => {}
        }
        self.inspection.add(finished.inspection);
        self.inspection_sum += finished.inspection;
        if let Some(total) = finished.total {
            self.total.add(total);
            self.total_sum += total;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        self.requests += other.requests;
        self.blocked += other.blocked;
        self.flagged += other.flagged;
        self.client_errors += other.client_errors;
        self.server_errors += other.server_errors;
        self.inspection.merge(&other.inspection);
        self.total.merge(&other.total);
        self.inspection_sum += other.inspection_sum;
        self.total_sum += other.total_sum;
    }

    fn from(row: &AnyRow) -> Result<Self> {
        Ok(Self {
            requests: unsigned(row.try_get("requests")?),
            blocked: unsigned(row.try_get("blocked")?),
            flagged: unsigned(row.try_get("flagged")?),
            client_errors: unsigned(row.try_get("client_errors")?),
            server_errors: unsigned(row.try_get("server_errors")?),
            inspection: Histogram::decode(row.try_get::<Vec<u8>, _>("inspection")?.as_slice()),
            total: Histogram::decode(row.try_get::<Vec<u8>, _>("total")?.as_slice()),
            ..Self::default()
        })
    }
}

/// The last seconds, for display while they happen.
#[derive(Debug, Default)]
pub(crate) struct Pulses(VecDeque<(i64, HashMap<String, Pulse>)>);

impl Pulses {
    /// `time` is in milliseconds.
    pub fn add(&mut self, time: i64, finished: &Finished<'_>) {
        let second = time / 1000;
        // The clock may have been set back.
        while self.0.back().is_some_and(|(last, _)| *last > second) {
            self.0.pop_back();
        }
        if self.0.back().is_none_or(|(last, _)| *last < second) {
            self.0.push_back((second, HashMap::new()));
        }
        while self
            .0
            .front()
            .is_some_and(|(first, _)| *first < second - PULSES)
        {
            self.0.pop_front();
        }
        let Some((_, apps)) = self.0.back_mut() else {
            return;
        };
        if !apps.contains_key(finished.app) {
            apps.insert(finished.app.to_owned(), Pulse::default());
        }
        if let Some(pulse) = apps.get_mut(finished.app) {
            pulse.requests += 1;
            pulse.blocked += u64::from(finished.refused);
            pulse.flagged += u64::from(finished.found && !finished.refused);
        }
    }

    /// One entry for each second from `from` until before `to`, for the chosen applications.
    pub fn read(&self, from: i64, to: i64, chosen: impl Fn(&str) -> bool) -> Vec<Pulse> {
        let seconds = from..to;
        let mut pulses: Vec<_> = seconds
            .clone()
            .map(|second| Pulse {
                time: second * 1000,
                ..Pulse::default()
            })
            .collect();
        for (second, apps) in &self.0 {
            let place = usize::try_from(second - from).ok();
            let Some(sum) = place.and_then(|place| pulses.get_mut(place)) else {
                continue;
            };
            for (_, pulse) in apps.iter().filter(|(app, _)| chosen(app)) {
                sum.requests += pulse.requests;
                sum.blocked += pulse.blocked;
                sum.flagged += pulse.flagged;
            }
        }
        pulses
    }
}

/// What a list of statistics is about.
#[derive(Debug, Clone)]
pub(crate) struct Slice {
    /// JSON list. All applications when absent.
    pub apps: Option<String>,
    pub since: i64,
    pub until: i64,
}

/// What occurs most between the events of a period.
#[derive(Debug, Clone, Default)]
pub(crate) struct Tops {
    pub categories: Vec<Ranked>,
    pub countries: Vec<Ranked>,
    pub clients: Vec<TopClient>,
    pub paths: Vec<TopPath>,
    pub rules: Vec<TopRule>,
}

/// The events of a slice.
macro_rules! of_slice {
    ($select:literal, $rest:literal) => {
        concat!(
            $select,
            " WHERE events.time >= $1 AND events.time < $2
              AND ($3 IS NULL OR events.app IN (SELECT value FROM json_each($3))) ",
            $rest,
            " LIMIT $4"
        )
    };
}

pub(super) async fn add(
    change: &mut Transaction<'_, Any>,
    time: i64,
    app: &str,
    new: &Tally,
) -> Result<()> {
    for step in [MINUTE, HOUR] {
        let start = time - time.rem_euclid(step);
        let row =
            sqlx::query("SELECT * FROM statistics WHERE step = $1 AND time = $2 AND app = $3")
                .bind(step)
                .bind(start)
                .bind(app)
                .fetch_optional(&mut **change)
                .await?;
        let mut tally = row
            .as_ref()
            .map(Tally::from)
            .transpose()?
            .unwrap_or_default();
        tally.merge(new);
        sqlx::query(
            "INSERT INTO statistics (step, time, app, requests, blocked, flagged,
                 client_errors, server_errors, inspection, total)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (step, time, app) DO UPDATE SET requests = excluded.requests,
             blocked = excluded.blocked, flagged = excluded.flagged,
             client_errors = excluded.client_errors, server_errors = excluded.server_errors,
             inspection = excluded.inspection, total = excluded.total",
        )
        .bind(step)
        .bind(start)
        .bind(app)
        .bind(signed(tally.requests))
        .bind(signed(tally.blocked))
        .bind(signed(tally.flagged))
        .bind(signed(tally.client_errors))
        .bind(signed(tally.server_errors))
        .bind(tally.inspection.encode())
        .bind(tally.total.encode())
        .execute(&mut **change)
        .await?;
    }
    Ok(())
}

impl Store {
    pub(super) async fn clean_statistics(&self, time: i64) -> Result<()> {
        for (step, kept) in [(MINUTE, MINUTES_KEPT), (HOUR, HOURS_KEPT)] {
            sqlx::query("DELETE FROM statistics WHERE step = $1 AND time < $2")
                .bind(step)
                .bind(time - kept)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Start, application and numbers of each period of `step`, the oldest first.
    pub(crate) async fn tallies(&self, step: i64, of: &Slice) -> Result<Vec<(i64, String, Tally)>> {
        let rows = sqlx::query(
            "SELECT * FROM statistics WHERE step = $1 AND time >= $2 AND time < $3
               AND ($4 IS NULL OR app IN (SELECT value FROM json_each($4)))
             ORDER BY time",
        )
        .bind(step)
        .bind(of.since)
        .bind(of.until)
        .bind(&of.apps)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok((row.try_get("time")?, row.try_get("app")?, Tally::from(row)?)))
            .collect()
    }

    /// When counting in periods of `step` began, as far as that is still known.
    pub(crate) async fn counted_since(&self, step: i64) -> Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT MIN(time) FROM statistics WHERE step = $1")
                .bind(step)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    /// Blocked requests of each application since a time, exact to an hour.
    pub(crate) async fn blocked_since(&self, since: i64) -> Result<HashMap<String, u64>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT app, CAST(SUM(blocked) AS BIGINT) FROM statistics WHERE step = $1 AND time > $2 GROUP BY app",
        )
        .bind(HOUR)
        .bind(since - HOUR)
        .fetch_all(&self.pool)
        .await?;
        let rows = rows.into_iter();
        Ok(rows.map(|(app, count)| (app, unsigned(count))).collect())
    }

    /// `categories` is a JSON object with the category of each rule. Others are `removed`.
    pub(crate) async fn tops(&self, of: &Slice, categories: &str) -> Result<Tops> {
        let select = |statement: &'static str| {
            sqlx::query(statement)
                .bind(of.since)
                .bind(of.until)
                .bind(of.apps.as_deref())
                .bind(i64::from(TOP))
        };
        let ranked = |row: &AnyRow| -> Result<Ranked> {
            Ok(Ranked {
                name: row.try_get(0)?,
                events: unsigned(row.try_get(1)?),
                blocked: unsigned(row.try_get(2)?),
            })
        };
        // An event can have several rules, and a rule can match at several places.
        let rows = select(of_slice!(
            "WITH category (rule, name) AS MATERIALIZED (SELECT key, value FROM json_each($5))
             SELECT COALESCE(category.name, 'removed'), COUNT(DISTINCT events.id) AS total,
                    COUNT(DISTINCT CASE WHEN blocked <> 0 THEN events.id END)
             FROM events JOIN hits ON hits.event = events.id
                  LEFT JOIN category ON category.rule = hits.rule",
            "GROUP BY 1 ORDER BY total DESC, 1"
        ))
        .bind(categories)
        .fetch_all(&self.pool)
        .await?;
        let categories = rows.iter().map(ranked).collect::<Result<_>>()?;

        let rows = select(of_slice!(
            "SELECT country, COUNT(*) AS total, CAST(SUM(blocked) AS BIGINT) FROM events",
            "AND country IS NOT NULL GROUP BY country ORDER BY total DESC, country"
        ))
        .fetch_all(&self.pool)
        .await?;
        let countries = rows.iter().map(ranked).collect::<Result<_>>()?;

        let rows = select(of_slice!(
            "SELECT client, COUNT(*) AS total, CAST(SUM(blocked) AS BIGINT), MAX(country), MAX(asn) FROM events",
            "AND client IS NOT NULL GROUP BY client ORDER BY total DESC, client"
        ))
        .fetch_all(&self.pool)
        .await?;
        let client = |row: &AnyRow| -> Result<TopClient> {
            Ok(TopClient {
                ip: row.try_get(0)?,
                events: unsigned(row.try_get(1)?),
                blocked: unsigned(row.try_get(2)?),
                country: row.try_get(3)?,
                asn: row
                    .try_get::<Option<i64>, _>(4)?
                    .and_then(|asn| asn.try_into().ok()),
            })
        };
        let clients = rows.iter().map(client).collect::<Result<_>>()?;

        let rows = select(of_slice!(
            "SELECT app, place, COUNT(*) AS total, CAST(SUM(blocked) AS BIGINT) FROM events",
            "GROUP BY app, place ORDER BY total DESC, app, place"
        ))
        .fetch_all(&self.pool)
        .await?;
        let path = |row: &AnyRow| -> Result<TopPath> {
            Ok(TopPath {
                app: row.try_get(0)?,
                path: row.try_get(1)?,
                events: unsigned(row.try_get(2)?),
                blocked: unsigned(row.try_get(3)?),
            })
        };
        let paths = rows.iter().map(path).collect::<Result<_>>()?;

        let rows = select(of_slice!(
            "SELECT hits.rule, COUNT(DISTINCT events.id) AS total,
                    COUNT(DISTINCT CASE WHEN blocked <> 0 THEN events.id END),
                    (SELECT COUNT(*) FROM judgements
                     WHERE judgements.rule = hits.rule AND verdict = 'mistake'
                       AND ($3 IS NULL OR app IN (SELECT value FROM json_each($3))))
             FROM events JOIN hits ON hits.event = events.id",
            "GROUP BY hits.rule ORDER BY total DESC, hits.rule"
        ))
        .fetch_all(&self.pool)
        .await?;
        let rule = |row: &AnyRow| -> Result<TopRule> {
            Ok(TopRule {
                id: row.try_get(0)?,
                name: None,
                events: unsigned(row.try_get(1)?),
                blocked: unsigned(row.try_get(2)?),
                mistakes: unsigned(row.try_get(3)?),
            })
        };
        let rules = rows.iter().map(rule).collect::<Result<_>>()?;
        Ok(Tops {
            categories,
            countries,
            clients,
            paths,
            rules,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finished(app: &str) -> Finished<'_> {
        Finished {
            app,
            status: Some(200),
            refused: false,
            found: false,
            method: "GET",
            event: None,
            rules: &[],
            score: 0,
            threshold: 5,
            inspection: Duration::from_micros(20),
            total: Some(Duration::from_millis(40)),
            visitor: rakitra_proxy::Visitor::default(),
        }
    }

    #[test]
    fn steps_follow_each_other() {
        for index in 0..=Histogram::index(LONGEST) {
            let (start, next) = (Histogram::start(index), Histogram::start(index + 1));
            assert_eq!(Histogram::index(start), index);
            assert_eq!(Histogram::index(next - 1), index, "{start} to {next}");
        }
    }

    #[test]
    fn percentiles_are_close_also_after_storing() {
        let mut histogram = Histogram::default();
        assert_eq!(histogram.percentile(99), None);
        (1..=1000).for_each(|n| histogram.add(Duration::from_micros(n * 10)));
        let stored = Histogram::decode(&histogram.encode());
        assert_eq!(stored, histogram);
        let mut both = stored.clone();
        both.merge(&histogram);
        for histogram in [stored, both] {
            for (percent, expected) in [(50, 5.0), (95, 9.5), (99, 9.9)] {
                let found = histogram.percentile(percent).unwrap();
                assert!((found / expected - 1.0).abs() < 0.13, "{percent}: {found}");
            }
        }
    }

    #[test]
    fn large_counts_and_broken_bytes_can_be_read() {
        let histogram = Histogram(vec![0, 1, 127, 128, 1 << 40, u64::MAX]);
        assert_eq!(Histogram::decode(&histogram.encode()), histogram);
        Histogram::decode(&[0xff; 4096]);
        assert!(Histogram::decode(&[1; 4096]).0.len() < 200);
    }

    #[test]
    fn blocked_requests_are_not_errors() {
        let mut tally = Tally::default();
        tally.add(&finished("a"));
        for (status, refused, found) in [(403, true, true), (404, false, true), (502, false, false)]
        {
            tally.add(&Finished {
                status: Some(status),
                refused,
                found,
                total: None,
                ..finished("a")
            });
        }
        assert_eq!((tally.requests, tally.blocked, tally.flagged), (4, 1, 1));
        assert_eq!((tally.client_errors, tally.server_errors), (1, 1));
        assert_eq!(tally.total.0.iter().sum::<u64>(), 1);
    }

    #[test]
    fn shows_the_last_seconds_of_chosen_applications() {
        let mut pulses = Pulses::default();
        for (time, app) in [(1_000, "a"), (100_000, "a"), (100_999, "b"), (102_000, "a")] {
            pulses.add(time, &finished(app));
        }
        assert_eq!(pulses.0.len(), 2, "forgets what is too old");
        let count = |chosen: &str| {
            let read = pulses.read(99, 103, |app| chosen.contains(app));
            assert_eq!(read[0].time, 99_000);
            read.iter().map(|pulse| pulse.requests).collect::<Vec<_>>()
        };
        assert_eq!(count("ab"), [0, 2, 0, 1]);
        assert_eq!(count("b"), [0, 1, 0, 0]);
        pulses.add(50_000, &finished("a"));
        assert_eq!(pulses.read(100, 103, |_| true)[0].requests, 0);
    }
}
