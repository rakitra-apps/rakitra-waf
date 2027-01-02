// SPDX-License-Identifier: AGPL-3.0-only
//! The database: SQLite in Lite mode, PostgreSQL in Standard mode. Every query is written so
//! that both accept it.

mod access;
mod accounts;
mod advice;
mod audience;
mod chat;
mod feed;
mod incidents;
mod pauses;
mod recorder;
mod shares;
mod similar;
mod statistics;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fs::{DirBuilder, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rakitra_engine::{Location, Recorded};
use rakitra_rules::{Additions, AppException, StorageConfig};
use sqlx::any::{AnyPoolOptions, AnyRow};
use sqlx::sqlite::{SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode};
use sqlx::{Any, AnyPool, Connection, Row, Transaction};

pub(crate) use access::StoredAccess;
pub(crate) use accounts::{Account, Audit, AuditFilter, Hash, Invitation, SESSION, Token, User};
pub(crate) use advice::StoredAdvice;
pub(crate) use audience::{Breakdown, describe_agent};
pub(crate) use chat::{Counted, StoredChat, StoredMessage};
pub(crate) use incidents::{IncidentFilter, Moment, StoredIncident, StoredStage};
pub(crate) use pauses::Pause;
pub use recorder::Recorder;
pub(crate) use shares::StoredShare;
pub(crate) use similar::Found;
#[cfg(test)]
pub(crate) use similar::Similar;
pub(crate) use statistics::{HOUR, Histogram, MINUTE, MINUTES_KEPT, PULSES, Slice, Tally, Tops};

/// Each script brings the database to the next version.
const SCHEMA: [&str; 13] = [
    include_str!("schema.sql"),
    include_str!("accounts.sql"),
    include_str!("pauses.sql"),
    include_str!("access.sql"),
    include_str!("statistics.sql"),
    include_str!("audience.sql"),
    include_str!("user_apps.sql"),
    include_str!("advice.sql"),
    include_str!("advice_next.sql"),
    include_str!("advice_about.sql"),
    include_str!("incidents.sql"),
    include_str!("chat.sql"),
    include_str!("shares.sql"),
];
/// Version of the database that this program writes.
pub(crate) const SCHEMA_VERSION: i64 = SCHEMA.len() as i64;
pub(crate) const DAY: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot open {path}: {reason}")]
    Open { path: String, reason: String },
    #[error("the database was created by a newer rakitra-waf (schema {0})")]
    Newer(i64),
    #[error("database: {0}")]
    Query(#[from] sqlx::Error),
}

type Result<T> = std::result::Result<T, StoreError>;

#[derive(Clone)]
pub struct Store {
    pool: AnyPool,
    postgres: bool,
}

/// PostgreSQL began with version 5. Later scripts bring it to the next version.
const POSTGRES: [&str; 9] = [
    include_str!("postgres.sql"),
    include_str!("audience_postgres.sql"),
    include_str!("user_apps.sql"),
    include_str!("advice.sql"),
    include_str!("advice_next.sql"),
    include_str!("advice_about.sql"),
    include_str!("incidents.sql"),
    include_str!("chat.sql"),
    include_str!("shares.sql"),
];
const POSTGRES_START: i64 = 5;
/// Keeps two control planes from creating the tables at the same time.
const MIGRATING: i64 = 0x7261_6b69_7472_6101;
const COUNTING: i64 = MIGRATING + 1;

pub(crate) struct NewEvent {
    pub code: String,
    pub blocked: bool,
    pub status: Option<u16>,
    pub score: u32,
    pub threshold: u32,
    pub hits: Vec<(String, String)>,
    pub error: Option<String>,
}

pub(crate) struct NewEntry {
    pub time: i64,
    pub app: String,
    pub client: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub path: String,
    pub event: Option<NewEvent>,
    pub request: Option<Recorded>,
}

#[derive(Debug, Clone)]
pub(crate) struct Event {
    pub id: i64,
    pub code: String,
    pub time: i64,
    pub app: String,
    pub blocked: bool,
    pub status: Option<u16>,
    pub client: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub path: String,
    pub place: String,
    pub score: u32,
    pub threshold: u32,
    pub error: Option<String>,
    /// Rule and location.
    pub hits: Vec<(String, String)>,
    pub incident: Option<String>,
}

/// A recorded request.
#[derive(Debug, Clone)]
pub(crate) struct Recording {
    pub id: i64,
    pub time: i64,
    pub code: Option<String>,
    pub app: String,
    pub client: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub method: String,
    pub request: Recorded,
}

#[derive(Debug, Default)]
pub(crate) struct EventFilter {
    /// All applications when empty.
    pub apps: Vec<String>,
    pub rule: Option<String>,
    pub category: Option<Category>,
    pub client: Option<String>,
    pub country: Option<String>,
    pub blocked: Option<bool>,
    pub incident: Option<String>,
    pub since: i64,
    /// Only events after this one, oldest first.
    pub after: Option<i64>,
    pub limit: u32,
}

/// Rules of one kind.
#[derive(Debug)]
pub(crate) struct Category {
    /// JSON list.
    pub rules: String,
    /// It is about all other rules instead.
    pub others: bool,
}

/// What makes events similar.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GroupKey {
    pub app: String,
    pub method: String,
    pub place: String,
    pub rule: String,
    pub location: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Group {
    pub key: GroupKey,
    pub count: u64,
    pub clients: u64,
    /// Clients that never triggered any other rule.
    pub harmless_clients: u64,
    pub first: i64,
    pub last: i64,
    pub example: String,
    pub verdict: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredException {
    pub id: i64,
    pub app: String,
    pub path: String,
    pub methods: Vec<String>,
    pub rules: Vec<String>,
    pub location: Option<String>,
    pub owner: String,
    pub reason: String,
    pub event: Option<String>,
    pub created: i64,
    pub expires: i64,
    pub revoked: Option<i64>,
    pub used: u64,
    pub last_used: Option<i64>,
}

impl StoredException {
    pub fn is_active(&self) -> bool {
        self.revoked.is_none() && self.expires > now()
    }

    /// `None` when the location cannot be read. The exception then has no effect.
    pub fn compile(&self) -> Option<AppException> {
        let location = match &self.location {
            Some(text) => Some(Location::parse(text)?),
            None => None,
        };
        let expires = Duration::from_millis(u64::try_from(self.expires).ok()?);
        Some(AppException {
            app: self.app.clone(),
            exception: rakitra_engine::Exception {
                id: self.id,
                path: self.path.clone(),
                methods: self.methods.clone(),
                rules: self.rules.clone(),
                location,
                expires: UNIX_EPOCH + expires,
            },
        })
    }
}

#[derive(Debug, Clone)]
pub(crate) struct StoredVersion {
    pub id: i64,
    pub time: i64,
    pub actor: String,
    pub note: String,
    pub yaml: String,
    /// Ids and when they expired.
    pub exceptions: Vec<(i64, i64)>,
}

/// How often additions were needed, by id.
#[derive(Debug, Default)]
pub(crate) struct Used {
    pub exceptions: HashMap<i64, u64>,
    pub access: HashMap<i64, u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Traffic {
    pub requests: u64,
    pub blocked: u64,
    pub flagged: u64,
}

/// Contents of the database, for display.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Usage {
    pub bytes: u64,
    pub events: u64,
    pub requests: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Older {
    pub events: u64,
    pub recordings: u64,
    pub audit: u64,
}

pub(crate) fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |time| {
        i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
    })
}

/// Shortens a path to what similar requests have in common: `/products/123/ulasan` becomes
/// `/products/*`, which is also how an exception would be written.
pub(crate) fn place(path: &str) -> String {
    let mut start = 0;
    for segment in path.split('/') {
        let varies = segment.contains(rakitra_engine::MASKED)
            || (!segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()))
            || segment.len() > 80;
        if varies {
            return format!("{}*", &path[..start]);
        }
        start += segment.len() + 1;
    }
    path.to_owned()
}

impl Store {
    /// The database of the configuration: PostgreSQL when `storage.postgres_file` names one.
    pub async fn connect(config: &StorageConfig) -> Result<Self> {
        match &config.postgres_file {
            Some(file) => Self::open_postgres(file).await,
            None => Self::open(&config.path).await,
        }
    }

    /// The file contains the address with its password, so that it is not in the configuration.
    async fn open_postgres(file: &Path) -> Result<Self> {
        let failed = |reason: String| StoreError::Open {
            path: "PostgreSQL".into(),
            reason,
        };
        let url = crate::secrets::read(file).await.map_err(failed)?;
        if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
            return Err(failed("the address must start with postgres://".into()));
        }
        sqlx::any::install_default_drivers();
        let pool = AnyPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&url)
            .await
            // The error may quote the address.
            .map_err(|_| failed("cannot connect; check the address and the server".into()))?;
        let store = Self {
            pool,
            postgres: true,
        };
        store.migrate_postgres().await?;
        Ok(store)
    }

    async fn migrate_postgres(&self) -> Result<()> {
        let mut change = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATING)
            .execute(&mut *change)
            .await?;
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS schema_version (version BIGINT NOT NULL)")
            .execute(&mut *change)
            .await?;
        let version: Option<i64> = sqlx::query_scalar("SELECT MAX(version) FROM schema_version")
            .fetch_one(&mut *change)
            .await?;
        if let Some(version) = version
            && version > SCHEMA_VERSION
        {
            return Err(StoreError::Newer(version));
        }
        let done = version.map_or(0, |version| version - POSTGRES_START + 1);
        let done = usize::try_from(done).unwrap_or(0);
        for script in POSTGRES.iter().skip(done) {
            sqlx::raw_sql(*script).execute(&mut *change).await?;
        }
        if version != Some(SCHEMA_VERSION) {
            sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
                .bind(SCHEMA_VERSION)
                .execute(&mut *change)
                .await?;
        }
        change.commit().await?;
        Ok(())
    }

    /// Opens the SQLite database, and creates it when there is none. Only its owner can read it.
    pub async fn open(path: &Path) -> Result<Self> {
        let failed = |reason: &dyn std::fmt::Display| StoreError::Open {
            path: path.display().to_string(),
            reason: reason.to_string(),
        };
        if let Some(directory) = path.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(directory)
                .map_err(|error| failed(&error))?;
        }
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
        if let Err(error) = created
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(failed(&error));
        }
        // What stays in the file is set once, before the pool that does not know SQLite opens it.
        let options = SqliteConnectOptions::new()
            .filename(path)
            .auto_vacuum(SqliteAutoVacuum::Incremental)
            .journal_mode(SqliteJournalMode::Wal);
        let first = sqlx::SqliteConnection::connect_with(&options)
            .await
            .map_err(|error| failed(&error))?;
        first.close().await.map_err(|error| failed(&error))?;
        sqlx::any::install_default_drivers();
        let url = sqlite_url(path).ok_or_else(|| failed(&"the file name is not text"))?;
        let pool = AnyPoolOptions::new()
            .max_connections(4)
            .after_connect(|connection, _| {
                Box::pin(async move {
                    sqlx::raw_sql(
                        "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;
                         PRAGMA busy_timeout = 5000",
                    )
                    .execute(&mut *connection)
                    .await?;
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .map_err(|error| failed(&error))?;
        let store = Self {
            pool,
            postgres: false,
        };
        store.keep_before_upgrade(path).await?;
        store.migrate().await?;
        Ok(store)
    }

    pub(crate) fn is_postgres(&self) -> bool {
        self.postgres
    }

    /// Keeps a copy of a database of an older version before it is changed, for when someone goes
    /// back to the program that made it.
    async fn keep_before_upgrade(&self, path: &Path) -> Result<()> {
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&self.pool)
            .await?;
        if version <= 0 || version >= SCHEMA_VERSION {
            return Ok(());
        }
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".before-schema-{SCHEMA_VERSION}"));
        let copy = PathBuf::from(name);
        if !copy.exists() {
            self.snapshot(&copy).await?;
        }
        Ok(())
    }

    async fn migrate(&self) -> Result<()> {
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&self.pool)
            .await?;
        let mut done = usize::try_from(version).unwrap_or(0);
        // For a while, databases of version 10 were marked as version 8.
        if version == 8 && self.has_column("advice", "about").await? {
            done = 10;
        }
        if done > SCHEMA.len() {
            return Err(StoreError::Newer(version));
        }
        if done < SCHEMA.len() {
            let mut change = self.pool.begin().await?;
            for script in &SCHEMA[done..] {
                sqlx::raw_sql(*script).execute(&mut *change).await?;
            }
            // A PRAGMA has no parameters.
            let mark = format!("PRAGMA user_version = {SCHEMA_VERSION}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(mark))
                .execute(&mut *change)
                .await?;
            change.commit().await?;
        }
        Ok(())
    }

    async fn has_column(&self, table: &str, column: &str) -> Result<bool> {
        let found: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info($1) WHERE name = $2")
                .bind(table)
                .bind(column)
                .fetch_one(&self.pool)
                .await?;
        Ok(found > 0)
    }

    pub async fn close(self) {
        self.pool.close().await;
    }

    // Traffic

    pub(crate) async fn add(
        &self,
        entries: Vec<NewEntry>,
        traffic: HashMap<String, Traffic>,
        finished: HashMap<String, Tally>,
        audience: HashMap<String, Breakdown>,
        used: Used,
    ) -> Result<()> {
        let mut change = self.pool.begin().await?;
        // Totals are read and written back: with several nodes, one at a time.
        if self.is_postgres() && !(finished.is_empty() && audience.is_empty()) {
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(COUNTING)
                .execute(&mut *change)
                .await?;
        }
        for entry in entries {
            add_entry(&mut change, entry).await?;
        }
        let time = now();
        for (app, count) in traffic {
            sqlx::query(
                "INSERT INTO traffic (app, day, requests, blocked, flagged) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (app, day) DO UPDATE SET
                 requests = traffic.requests + excluded.requests,
                 blocked = traffic.blocked + excluded.blocked,
                 flagged = traffic.flagged + excluded.flagged",
            )
            .bind(app)
            .bind(time / DAY)
            .bind(signed(count.requests))
            .bind(signed(count.blocked))
            .bind(signed(count.flagged))
            .execute(&mut *change)
            .await?;
        }
        for (app, tally) in finished {
            statistics::add(&mut change, time, &app, &tally).await?;
        }
        for (app, breakdown) in audience {
            audience::add(&mut change, time, &app, &breakdown).await?;
        }
        let statements = [
            (
                "UPDATE exceptions SET used = used + $1, last_used = $2 WHERE id = $3",
                used.exceptions,
            ),
            (
                "UPDATE access_entries SET used = used + $1, last_used = $2 WHERE id = $3",
                used.access,
            ),
        ];
        for (statement, counts) in statements {
            for (id, count) in counts {
                sqlx::query(statement)
                    .bind(signed(count))
                    .bind(time)
                    .bind(id)
                    .execute(&mut *change)
                    .await?;
            }
        }
        change.commit().await?;
        Ok(())
    }

    /// Deletes what is too old, and the oldest entries while the database is too large.
    pub(crate) async fn clean(&self, config: &StorageConfig) -> Result<()> {
        let time = now();
        let before = |days: u32| time - i64::from(days) * DAY;
        sqlx::query("DELETE FROM requests WHERE time < $1")
            .bind(before(config.recording.days))
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM events WHERE time < $1")
            .bind(before(config.event_days))
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM traffic WHERE day < $1")
            .bind(time / DAY - 90)
            .execute(&self.pool)
            .await?;
        self.clean_advice(before(config.event_days)).await?;
        self.clean_incidents(before(config.event_days)).await?;
        self.clean_chats(before(config.event_days)).await?;
        self.clean_statistics(time).await?;
        self.clean_audience(time).await?;
        self.clean_accounts(config.audit_days).await?;
        self.clean_access().await?;
        // PostgreSQL does not shrink when rows are deleted, so only age counts there.
        if self.postgres {
            return Ok(());
        }
        for _ in 0..30 {
            if self.bytes().await? <= u64::from(config.max_mb) * 1024 * 1024 {
                break;
            }
            let deleted = sqlx::query(
                "DELETE FROM requests WHERE id IN (SELECT id FROM requests ORDER BY id
                 LIMIT (SELECT COUNT(*) / 10 + 1 FROM requests))",
            )
            .execute(&self.pool)
            .await?
            .rows_affected();
            if deleted == 0 && self.shrink_chats().await? == 0 {
                sqlx::query(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id
                     LIMIT (SELECT COUNT(*) / 10 + 1 FROM events))",
                )
                .execute(&self.pool)
                .await?;
            }
        }
        sqlx::raw_sql("PRAGMA incremental_vacuum")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// What these limits of age would delete.
    pub(crate) async fn older(&self, config: &StorageConfig) -> Result<Older> {
        let time = now();
        let before = |days: u32| time - i64::from(days) * DAY;
        let row = sqlx::query(
            "SELECT (SELECT COUNT(*) FROM events WHERE time < $1),
                    (SELECT COUNT(*) FROM requests WHERE time < $2),
                    (SELECT COUNT(*) FROM audit WHERE time < $3)",
        )
        .bind(before(config.event_days))
        .bind(before(config.recording.days))
        .bind(before(config.audit_days))
        .fetch_one(&self.pool)
        .await?;
        Ok(Older {
            events: unsigned(row.try_get(0)?),
            recordings: unsigned(row.try_get(1)?),
            audit: unsigned(row.try_get(2)?),
        })
    }

    /// Writes a copy of the database as it is at one moment to a new file.
    pub(crate) async fn snapshot(&self, to: &Path) -> Result<()> {
        if self.postgres {
            let error = sqlx::Error::Protocol("PostgreSQL is backed up with pg_dump".into());
            return Err(error.into());
        }
        let Some(path) = to.to_str() else {
            let error = sqlx::Error::Protocol("the file name is not text".into());
            return Err(error.into());
        };
        sqlx::query("VACUUM INTO $1")
            .bind(path)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn audit_count(&self) -> Result<u64> {
        let count = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&self.pool)
            .await?;
        Ok(unsigned(count))
    }

    /// Size without the pages that can be used again.
    async fn bytes(&self) -> Result<u64> {
        let bytes: i64 = sqlx::query_scalar(if self.postgres {
            "SELECT pg_database_size(current_database())"
        } else {
            "SELECT (page_count - freelist_count) * page_size
             FROM pragma_page_count, pragma_freelist_count, pragma_page_size"
        })
        .fetch_one(&self.pool)
        .await?;
        Ok(unsigned(bytes))
    }

    pub(crate) async fn usage(&self) -> Result<Usage> {
        let row =
            sqlx::query("SELECT (SELECT COUNT(*) FROM events), (SELECT COUNT(*) FROM requests)")
                .fetch_one(&self.pool)
                .await?;
        Ok(Usage {
            bytes: self.bytes().await?,
            events: unsigned(row.try_get(0)?),
            requests: unsigned(row.try_get(1)?),
        })
    }

    /// Requests of one application since a day, and the number of days that had any.
    pub(crate) async fn traffic(&self, app: &str, since: i64) -> Result<(Traffic, u64)> {
        let row = sqlx::query(
            "SELECT CAST(COALESCE(SUM(requests), 0) AS BIGINT), CAST(COALESCE(SUM(blocked), 0) AS BIGINT),
                    CAST(COALESCE(SUM(flagged), 0) AS BIGINT), COUNT(*)
             FROM traffic WHERE app = $1 AND day >= $2",
        )
        .bind(app)
        .bind(since / DAY)
        .fetch_one(&self.pool)
        .await?;
        let traffic = Traffic {
            requests: unsigned(row.try_get(0)?),
            blocked: unsigned(row.try_get(1)?),
            flagged: unsigned(row.try_get(2)?),
        };
        Ok((traffic, unsigned(row.try_get(3)?)))
    }

    // Events

    pub(crate) async fn events(&self, filter: &EventFilter) -> Result<Vec<Event>> {
        // Two orders, so that the index is used in both.
        macro_rules! select {
            ($order:literal) => {
                concat!(
                    "SELECT * FROM events WHERE time >= $1
                       AND ($2 IS NULL OR app IN (SELECT value FROM json_each($2)))
                       AND ($3 IS NULL OR client = $3)
                       AND ($4 IS NULL OR blocked = $4)
                       AND ($5 IS NULL
                            OR EXISTS (SELECT 1 FROM hits WHERE event = id AND rule = $5))
                       AND ($6 IS NULL OR id > $6)
                       AND ($8 IS NULL OR EXISTS (SELECT 1 FROM hits WHERE event = id
                            AND (CASE WHEN rule IN (SELECT value FROM json_each($8)) THEN 1 ELSE 0 END)
                                <> $9))
                       AND ($10 IS NULL OR country = $10)
                       AND ($11 IS NULL OR incident = $11)
                     ORDER BY id ",
                    $order,
                    " LIMIT $7"
                )
            };
        }
        let rows = sqlx::query(if filter.after.is_some() {
            select!("ASC")
        } else {
            select!("DESC")
        })
        .bind(filter.since)
        .bind(some_of(&filter.apps))
        .bind(&filter.client)
        .bind(filter.blocked.map(i64::from))
        .bind(&filter.rule)
        .bind(filter.after)
        .bind(i64::from(filter.limit))
        .bind(filter.category.as_ref().map(|category| &category.rules))
        .bind(i64::from(
            filter
                .category
                .as_ref()
                .is_some_and(|category| category.others),
        ))
        .bind(&filter.country)
        .bind(&filter.incident)
        .fetch_all(&self.pool)
        .await?;
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            events.push(self.event_from(&row).await?);
        }
        Ok(events)
    }

    pub(crate) async fn event(&self, code: &str) -> Result<Option<Event>> {
        let row = sqlx::query("SELECT * FROM events WHERE code = $1 ORDER BY id DESC LIMIT 1")
            .bind(code)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(Some(self.event_from(&row).await?)),
            None => Ok(None),
        }
    }

    pub(crate) async fn event_by_id(&self, id: i64) -> Result<Option<Event>> {
        let row = sqlx::query("SELECT * FROM events WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => Ok(Some(self.event_from(&row).await?)),
            None => Ok(None),
        }
    }

    async fn event_from(&self, row: &AnyRow) -> Result<Event> {
        let id = row.try_get("id")?;
        let hits =
            sqlx::query_as("SELECT rule, location FROM hits WHERE event = $1 ORDER BY rowid")
                .bind(id)
                .fetch_all(&self.pool)
                .await?;
        Ok(Event {
            id,
            code: row.try_get("code")?,
            time: row.try_get("time")?,
            app: row.try_get("app")?,
            blocked: row.try_get::<i64, _>("blocked")? != 0,
            status: small(row.try_get("status")?),
            client: row.try_get("client")?,
            country: row.try_get("country")?,
            asn: small(row.try_get("asn")?),
            method: row.try_get("method")?,
            path: row.try_get("path")?,
            place: row.try_get("place")?,
            score: small(Some(row.try_get("score")?)).unwrap_or(0),
            threshold: small(Some(row.try_get("threshold")?)).unwrap_or(0),
            error: row.try_get("error")?,
            hits,
            incident: row.try_get("incident")?,
        })
    }

    pub(crate) async fn recording_of(&self, event: i64) -> Result<Option<Recording>> {
        let row = sqlx::query(
            "SELECT requests.*, code FROM requests JOIN events ON events.id = event
             WHERE event = $1",
        )
        .bind(event)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(recording).transpose()?)
    }

    /// The newest recordings before `before`, newest first.
    pub(crate) async fn recordings(
        &self,
        apps: &[String],
        since: i64,
        before: i64,
        limit: u32,
    ) -> Result<Vec<Recording>> {
        let rows = sqlx::query(
            "SELECT requests.*, code FROM requests LEFT JOIN events ON events.id = event
             WHERE requests.time >= $1 AND requests.id < $2
               AND ($3 IS NULL OR requests.app IN (SELECT value FROM json_each($3)))
             ORDER BY requests.id DESC LIMIT $4",
        )
        .bind(since)
        .bind(before)
        .bind(some_of(apps))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(recording)
            .collect::<std::result::Result<_, _>>()?)
    }

    pub(crate) async fn count_recordings(&self, apps: &[String], since: i64) -> Result<u64> {
        let count = sqlx::query_scalar(
            "SELECT COUNT(*) FROM requests WHERE time >= $1
               AND ($2 IS NULL OR app IN (SELECT value FROM json_each($2)))",
        )
        .bind(since)
        .bind(some_of(apps))
        .fetch_one(&self.pool)
        .await?;
        Ok(unsigned(count))
    }

    /// Similar events together, the most frequent ones first.
    pub(crate) async fn groups(&self, since: i64) -> Result<Vec<Group>> {
        let rows = sqlx::query(
            "WITH kinds AS (
                SELECT app, client, COUNT(DISTINCT rule) AS kinds
                FROM events JOIN hits ON hits.event = events.id
                WHERE time >= $1 GROUP BY app, client
             )
             SELECT events.app, events.method, events.place, hits.rule, hits.location,
                    COUNT(DISTINCT events.id) AS count,
                    COUNT(DISTINCT events.client) AS clients,
                    COUNT(DISTINCT CASE WHEN kinds = 1 THEN events.client END) AS harmless,
                    MIN(events.time) AS first, MAX(events.time) AS last,
                    MAX(events.id) AS newest,
                    (SELECT verdict FROM judgements AS j
                     WHERE j.app = events.app AND j.method = events.method
                       AND j.place = events.place AND j.rule = hits.rule
                       AND j.location = hits.location) AS verdict
             FROM events JOIN hits ON hits.event = events.id
             JOIN kinds ON kinds.app = events.app AND kinds.client = events.client
             WHERE events.time >= $1
             GROUP BY events.app, events.method, events.place, hits.rule, hits.location
             ORDER BY count DESC LIMIT 1000",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        let mut groups = Vec::with_capacity(rows.len());
        for row in rows {
            let newest: i64 = row.try_get("newest")?;
            groups.push(Group {
                key: GroupKey {
                    app: row.try_get("app")?,
                    method: row.try_get("method")?,
                    place: row.try_get("place")?,
                    rule: row.try_get("rule")?,
                    location: row.try_get("location")?,
                },
                count: unsigned(row.try_get("count")?),
                clients: unsigned(row.try_get("clients")?),
                harmless_clients: unsigned(row.try_get("harmless")?),
                first: row.try_get("first")?,
                last: row.try_get("last")?,
                example: sqlx::query_scalar("SELECT code FROM events WHERE id = $1")
                    .bind(newest)
                    .fetch_one(&self.pool)
                    .await?,
                verdict: row.try_get("verdict")?,
            });
        }
        Ok(groups)
    }

    pub(crate) async fn judge(&self, event: &Event, verdict: &str, actor: &str) -> Result<()> {
        let mut change = self.pool.begin().await?;
        for (rule, location) in &event.hits {
            sqlx::query(
                "INSERT INTO judgements (app, method, place, rule, location, verdict, actor, time)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (app, method, place, rule, location) DO UPDATE SET
                 verdict = excluded.verdict, actor = excluded.actor, time = excluded.time",
            )
            .bind(&event.app)
            .bind(&event.method)
            .bind(&event.place)
            .bind(rule)
            .bind(location)
            .bind(verdict)
            .bind(actor)
            .bind(now())
            .execute(&mut *change)
            .await?;
        }
        change.commit().await?;
        Ok(())
    }

    pub(crate) async fn attacks(&self) -> Result<Vec<GroupKey>> {
        let rows = sqlx::query(
            "SELECT app, method, place, rule, location FROM judgements WHERE verdict = 'attack'",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(GroupKey {
                    app: row.try_get(0)?,
                    method: row.try_get(1)?,
                    place: row.try_get(2)?,
                    rule: row.try_get(3)?,
                    location: row.try_get(4)?,
                })
            })
            .collect()
    }

    /// Events of one rule in one application.
    pub(crate) async fn hits_of(&self, app: &str, rule: &str, since: i64) -> Result<u64> {
        let count = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT events.id) FROM events JOIN hits ON hits.event = events.id
             WHERE app = $1 AND rule = $2 AND time >= $3",
        )
        .bind(app)
        .bind(rule)
        .bind(since)
        .fetch_one(&self.pool)
        .await?;
        Ok(unsigned(count))
    }

    /// Events of every rule in some applications, or in all of them when the list is empty.
    pub(crate) async fn hits_by_rule(
        &self,
        apps: &[String],
        since: i64,
    ) -> Result<HashMap<String, u64>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT rule, COUNT(DISTINCT event) FROM events JOIN hits ON hits.event = events.id
             WHERE time >= $1
               AND ($2 = '[]' OR app IN (SELECT value FROM json_each($2)))
             GROUP BY rule",
        )
        .bind(since)
        .bind(list(&apps))
        .fetch_all(&self.pool)
        .await?;
        let counts = rows
            .into_iter()
            .map(|(rule, count)| (rule, unsigned(count)));
        Ok(counts.collect())
    }

    // Exceptions

    pub(crate) async fn exceptions(&self) -> Result<Vec<StoredException>> {
        let rows = sqlx::query("SELECT * FROM exceptions ORDER BY id DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(exception).collect()
    }

    /// What applies now, ready for [`rakitra_rules::Snapshot::compile_with`].
    pub async fn additions(&self) -> Result<Additions> {
        Ok(additions(&self.exceptions().await?, &self.access().await?))
    }

    /// Adds an exception that is revoked, so that it has no effect until it is activated.
    pub(crate) async fn add_exception(&self, new: &StoredException) -> Result<i64> {
        let added = sqlx::query_scalar(
            "INSERT INTO exceptions
                (app, path, methods, rules, location, owner, reason, event, created, expires,
                 revoked)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
        )
        .bind(&new.app)
        .bind(&new.path)
        .bind(list(&new.methods))
        .bind(list(&new.rules))
        .bind(&new.location)
        .bind(&new.owner)
        .bind(&new.reason)
        .bind(&new.event)
        .bind(new.created)
        .bind(new.expires)
        .bind(new.created)
        .fetch_one(&self.pool)
        .await?;
        Ok(added)
    }

    /// Makes exactly these exceptions active, each until the given time, and adds the version of
    /// the configuration this belongs to.
    pub(crate) async fn commit(
        &self,
        active: &[(i64, i64)],
        actor: &str,
        note: &str,
        yaml: &str,
    ) -> Result<i64> {
        let time = now();
        let mut change = self.pool.begin().await?;
        let ids: Vec<i64> = active.iter().map(|(id, _)| *id).collect();
        sqlx::query(
            "UPDATE exceptions SET revoked = $1 WHERE revoked IS NULL AND expires > $1
             AND CAST(id AS TEXT) NOT IN (SELECT CAST(value AS TEXT) FROM json_each($2))",
        )
        .bind(time)
        .bind(list(&ids))
        .execute(&mut *change)
        .await?;
        for (id, expires) in active {
            sqlx::query("UPDATE exceptions SET revoked = NULL, expires = $1 WHERE id = $2")
                .bind(expires)
                .bind(id)
                .execute(&mut *change)
                .await?;
        }
        let added = sqlx::query_scalar(
            "INSERT INTO versions (time, actor, note, yaml, exceptions) VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(time)
        .bind(actor)
        .bind(note)
        .bind(yaml)
        .bind(list(active))
        .fetch_one(&mut *change)
        .await?;
        change.commit().await?;
        Ok(added)
    }

    // Versions

    /// The newest versions first.
    pub(crate) async fn versions(&self, limit: u32) -> Result<Vec<StoredVersion>> {
        let rows = sqlx::query("SELECT * FROM versions ORDER BY id DESC LIMIT $1")
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(version).collect()
    }

    pub(crate) async fn version(&self, id: i64) -> Result<Option<StoredVersion>> {
        let row = sqlx::query("SELECT * FROM versions WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(version).transpose()
    }
}

/// What is active of these lists.
pub(crate) fn additions(exceptions: &[StoredException], access: &[StoredAccess]) -> Additions {
    let exceptions = exceptions.iter().filter(|item| item.is_active());
    Additions {
        exceptions: exceptions.filter_map(StoredException::compile).collect(),
        access: access.iter().filter_map(StoredAccess::compile).collect(),
        ..Additions::default()
    }
}

async fn add_entry(change: &mut Transaction<'_, Any>, entry: NewEntry) -> Result<()> {
    let mut id = None;
    if let Some(event) = entry.event {
        let added: i64 = sqlx::query_scalar(
            "INSERT INTO events (code, time, app, blocked, status, client, country, asn, method,
                                 path, place, score, threshold, error)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING id",
        )
        .bind(event.code)
        .bind(entry.time)
        .bind(&entry.app)
        .bind(i64::from(event.blocked))
        .bind(event.status.map(i64::from))
        .bind(&entry.client)
        .bind(&entry.country)
        .bind(entry.asn.map(i64::from))
        .bind(&entry.method)
        .bind(&entry.path)
        .bind(place(&entry.path))
        .bind(i64::from(event.score))
        .bind(i64::from(event.threshold))
        .bind(event.error)
        .fetch_one(&mut **change)
        .await?;
        for (rule, location) in event.hits {
            sqlx::query("INSERT INTO hits (event, rule, location) VALUES ($1, $2, $3)")
                .bind(added)
                .bind(rule)
                .bind(location)
                .execute(&mut **change)
                .await?;
        }
        id = Some(added);
    }
    if let Some(request) = entry.request {
        let mut headers = Vec::new();
        for (name, value) in &request.headers {
            headers.extend_from_slice(name.as_bytes());
            headers.push(b':');
            headers.extend_from_slice(value);
            headers.push(b'\n');
        }
        sqlx::query(
            "INSERT INTO requests (time, event, app, client, country, asn, method, target,
                                   headers, body)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(entry.time)
        .bind(id)
        .bind(entry.app)
        .bind(entry.client)
        .bind(entry.country)
        .bind(entry.asn.map(i64::from))
        .bind(entry.method)
        .bind(request.target)
        .bind(headers)
        .bind(request.body)
        .execute(&mut **change)
        .await?;
    }
    Ok(())
}

fn recording(row: &AnyRow) -> std::result::Result<Recording, sqlx::Error> {
    let headers: Vec<u8> = row.try_get("headers")?;
    // Header values cannot contain line breaks, and names cannot contain colons.
    let headers = headers
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let colon = line.iter().position(|byte| *byte == b':')?;
            let name = String::from_utf8_lossy(&line[..colon]).into_owned();
            Some((name, line[colon + 1..].to_vec()))
        })
        .collect();
    Ok(Recording {
        id: row.try_get("id")?,
        time: row.try_get("time")?,
        code: row.try_get("code")?,
        app: row.try_get("app")?,
        client: row.try_get("client")?,
        country: row.try_get("country")?,
        asn: small(row.try_get("asn")?),
        method: row.try_get("method")?,
        request: Recorded {
            target: row.try_get("target")?,
            headers,
            body: row.try_get("body")?,
        },
    })
}

fn exception(row: &AnyRow) -> Result<StoredException> {
    Ok(StoredException {
        id: row.try_get("id")?,
        app: row.try_get("app")?,
        path: row.try_get("path")?,
        methods: parse(row, "methods")?,
        rules: parse(row, "rules")?,
        location: row.try_get("location")?,
        owner: row.try_get("owner")?,
        reason: row.try_get("reason")?,
        event: row.try_get("event")?,
        created: row.try_get("created")?,
        expires: row.try_get("expires")?,
        revoked: row.try_get("revoked")?,
        used: unsigned(row.try_get("used")?),
        last_used: row.try_get("last_used")?,
    })
}

fn version(row: &AnyRow) -> Result<StoredVersion> {
    Ok(StoredVersion {
        id: row.try_get("id")?,
        time: row.try_get("time")?,
        actor: row.try_get("actor")?,
        note: row.try_get("note")?,
        yaml: row.try_get("yaml")?,
        exceptions: parse(row, "exceptions")?,
    })
}

fn parse<T: serde::de::DeserializeOwned>(row: &AnyRow, column: &str) -> Result<Vec<T>> {
    let text: String = row.try_get(column)?;
    serde_json::from_str(&text).map_err(|error| sqlx::Error::Decode(error.into()).into())
}

/// A list for a query that is about everything when it is empty.
fn some_of(items: &[String]) -> Option<String> {
    (!items.is_empty()).then(|| list(items))
}

fn list(items: &(impl serde::Serialize + ?Sized)) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn unsigned(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Databases only know 64-bit numbers here. `None` for what does not fit.
fn small<T: TryFrom<i64>>(value: Option<i64>) -> Option<T> {
    value.and_then(|value| T::try_from(value).ok())
}

fn sqlite_url(path: &Path) -> Option<String> {
    let mut url = String::from("sqlite:");
    for byte in path.to_str()?.bytes() {
        if byte.is_ascii_alphanumeric() || b"/._-".contains(&byte) {
            url.push(char::from(byte));
        } else {
            url.push_str(&format!("%{byte:02X}"));
        }
    }
    Some(url)
}
