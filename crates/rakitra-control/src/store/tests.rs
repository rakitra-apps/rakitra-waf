// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use rakitra_engine::{Client, Limits, Request, Verdict};
use rakitra_proxy::{Observation, Observer};
use rakitra_rules::{Config, RecordingConfig};

use super::*;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("rwaf-store-{}-{number}", std::process::id());
        Self(std::env::temp_dir().join(name))
    }

    /// SQLite, or with `RAKITRA_WAF_TEST_POSTGRES=postgres://user:password@host:port` a
    /// database of its own on that server, so that the same tests check both.
    async fn open(&self) -> Store {
        let Ok(server) = std::env::var("RAKITRA_WAF_TEST_POSTGRES") else {
            return Store::open(&self.0.join("waf.db")).await.unwrap();
        };
        let name = self
            .0
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('-', "_");
        let file = self.0.join("postgres");
        if !file.exists() {
            sqlx::any::install_default_drivers();
            let admin = format!("{server}/postgres");
            let pool = sqlx::any::AnyPoolOptions::new()
                .connect(&admin)
                .await
                .unwrap();
            for statement in [
                format!("DROP DATABASE IF EXISTS {name}"),
                format!("CREATE DATABASE {name}"),
            ] {
                sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
                    .execute(&pool)
                    .await
                    .unwrap();
            }
            std::fs::create_dir_all(&self.0).unwrap();
            std::fs::write(&file, format!("{server}/{name}")).unwrap();
        }
        let storage = StorageConfig {
            postgres_file: Some(file),
            ..StorageConfig::default()
        };
        Store::connect(&storage).await.unwrap()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn entry(time: i64, client: &str, rule: &str) -> NewEntry {
    NewEntry {
        time,
        app: "shop".into(),
        client: Some(client.into()),
        country: None,
        asn: None,
        method: "POST".into(),
        path: "/products/12/ulasan".into(),
        event: Some(NewEvent {
            code: format!("RKT-{client}"),
            blocked: true,
            status: Some(403),
            score: 5,
            threshold: 5,
            hits: vec![(rule.into(), "body:content".into())],
            error: None,
        }),
        request: Some(Recorded {
            target: b"/products/12/ulasan".to_vec(),
            headers: vec![("host".into(), b"shop.test".to_vec())],
            body: Some(vec![b'a'; 4096]),
        }),
    }
}

async fn add(store: &Store, entries: Vec<NewEntry>) {
    let nothing = super::Used::default();
    store
        .add(
            entries,
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            nothing,
        )
        .await
        .unwrap();
}

fn storage(max_mb: u32) -> StorageConfig {
    StorageConfig {
        max_mb,
        event_days: 30,
        recording: RecordingConfig {
            days: 7,
            ..RecordingConfig::default()
        },
        ..StorageConfig::default()
    }
}

#[tokio::test]
async fn deletes_what_is_too_old() {
    let directory = Directory::new();
    let store = directory.open().await;
    let old = |days: i64| entry(now() - days * DAY, "1.1.1.1", "sqli-001");
    add(&store, vec![old(31), old(8), old(1)]).await;
    // What is counted before a change is what gets deleted after it.
    let older = store.older(&storage(1024)).await.unwrap();
    assert_eq!((older.events, older.recordings), (1, 2));
    store.clean(&storage(1024)).await.unwrap();
    let usage = store.usage().await.unwrap();
    assert_eq!((usage.events, usage.requests), (2, 1));
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hits")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(left, 2);
}

#[tokio::test]
async fn stays_below_the_size_limit() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    let directory = Directory::new();
    let store = directory.open().await;
    let entries = (0..1000).map(|_| entry(now(), "1.1.1.1", "sqli-001"));
    add(&store, entries.collect()).await;
    assert!(store.bytes().await.unwrap() > 2 * 1024 * 1024);
    store.clean(&storage(1)).await.unwrap();
    assert!(store.bytes().await.unwrap() <= 1024 * 1024);
    let usage = store.usage().await.unwrap();
    // Recordings go first, and the newest stay.
    assert_eq!(usage.events, 1000);
    assert!(usage.requests > 0);
    let newest = store.recordings(&[], 0, i64::MAX, 1).await.unwrap();
    assert_eq!(newest[0].id, 1000);
}

#[tokio::test]
async fn groups_by_what_an_exception_would_cover() {
    let directory = Directory::new();
    let store = directory.open().await;
    let mut entries: Vec<_> = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
        .map(|client| entry(now(), client, "xss-001"))
        .into();
    // This client also triggers something else.
    entries.push(entry(now(), "3.3.3.3", "sqli-001"));
    add(&store, entries).await;
    let groups = store.groups(0).await.unwrap();
    let group = groups.iter().find(|group| group.key.rule == "xss-001");
    let group = group.unwrap();
    assert_eq!(group.key.place, "/products/*");
    assert_eq!(
        (group.count, group.clients, group.harmless_clients),
        (3, 3, 2)
    );

    let event = store.event("RKT-1.1.1.1").await.unwrap().unwrap();
    store.judge(&event, "attack", "ani").await.unwrap();
    assert_eq!(
        store.attacks().await.unwrap(),
        std::slice::from_ref(&group.key)
    );
}

#[tokio::test]
async fn versions_bring_exceptions_back() {
    let directory = Directory::new();
    let store = directory.open().await;
    let expires = now() + DAY;
    let id = store
        .add_exception(&StoredException {
            id: 0,
            app: "shop".into(),
            path: "/search".into(),
            methods: Vec::new(),
            rules: vec!["xss-001".into()],
            location: Some("query:q".into()),
            owner: "ani".into(),
            reason: "test".into(),
            event: None,
            created: now(),
            expires,
            revoked: None,
            used: 0,
            last_used: None,
        })
        .await
        .unwrap();
    // It has no effect before it is part of a version.
    assert!(store.additions().await.unwrap().exceptions.is_empty());
    let first = store
        .commit(&[(id, expires)], "ani", "", "a")
        .await
        .unwrap();
    assert_eq!(store.additions().await.unwrap().exceptions.len(), 1);
    store.commit(&[], "ani", "", "a").await.unwrap();
    assert!(store.additions().await.unwrap().exceptions.is_empty());
    let version = store.version(first).await.unwrap().unwrap();
    assert_eq!(version.exceptions, [(id, expires)]);
}

#[tokio::test]
async fn refuses_a_newer_schema() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    let directory = Directory::new();
    let store = directory.open().await;
    sqlx::raw_sql("PRAGMA user_version = 99")
        .execute(&store.pool)
        .await
        .unwrap();
    store.close().await;
    let result = Store::open(&directory.0.join("waf.db")).await;
    assert!(matches!(result, Err(StoreError::Newer(99))));
}

#[tokio::test]
async fn the_database_is_private() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let directory = Directory::new();
    let store = directory.open().await;
    add(&store, vec![entry(now(), "1.1.1.1", "x")]).await;
    for file in std::fs::read_dir(&directory.0).unwrap() {
        let mode = file.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Without anybody reading the queue, requests still do not wait.
#[test]
fn a_full_queue_drops_entries() {
    let config = Config::parse(
        "version: 1\nproxy: {listen: ['127.0.0.1:80']}\n\
         apps: [{name: shop, domains: [a.test], upstreams: ['127.0.0.1:81']}]",
    )
    .unwrap();
    let recorder = Recorder::new(&config);
    let verdict = Verdict {
        action: rakitra_engine::Action::Block,
        score: 5,
        hits: Vec::new(),
        excepted: Vec::new(),
        entry: None,
    };
    let body = vec![b'a'; 32 * 1024];
    let request = Request {
        method: "POST",
        path: b"/",
        body: &body,
        client: Client::default(),
        ..Request::default()
    };
    let (limits, result) = (Limits::default(), Ok(verdict));
    for _ in 0..5000 {
        recorder.observe(&Observation {
            app: "shop",
            request: &request,
            limits: &limits,
            result: &result,
            id: Some("RKT-0000-0000"),
            refused: Some(403),
            threshold: 5,
            is_response: false,
        });
    }
    // 32 MB hold 1024 of them.
    assert!(
        (3976..=3980).contains(&recorder.dropped()),
        "{}",
        recorder.dropped()
    );
}

#[tokio::test]
async fn audit_entries_are_final() {
    let directory = Directory::new();
    let store = directory.open().await;
    let time = now();
    for time in [time - 400 * DAY, time - 100 * DAY, time] {
        let entry = Audit {
            time,
            action: "login".into(),
            ..Audit::default()
        };
        store.add_audit(&entry).await.unwrap();
    }
    for query in ["UPDATE audit SET actor = 'x'", "DELETE FROM audit"] {
        assert!(sqlx::raw_sql(query).execute(&store.pool).await.is_err());
    }
    let count = async || {
        let filter = AuditFilter {
            limit: 10,
            ..AuditFilter::default()
        };
        store.audit(&filter).await.unwrap().len()
    };
    assert_eq!(count().await, 3);
    store.clean_accounts(365).await.unwrap();
    assert_eq!(count().await, 2);
}

/// A database of M3 only has the first script.
#[tokio::test]
async fn upgrades_an_older_database() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    let directory = Directory::new();
    let store = directory.open().await;
    add(&store, vec![entry(now(), "1.1.1.1", "xss-001")]).await;
    sqlx::raw_sql(
        "DROP TABLE users; DROP TABLE recovery_codes; DROP TABLE invitations;
         DROP TABLE sessions; DROP TABLE tokens; DROP TABLE audit; DROP TABLE pauses;
         DROP TABLE access_entries; DROP TABLE statistics;
         DROP TABLE breakdowns; DROP TABLE sketches; DROP TABLE advice; DROP TABLE advice_days;
         DROP TABLE shares; DROP TABLE chat_messages; DROP TABLE chats; DROP TABLE chat_days;
         DROP TABLE incident_stages; DROP TABLE incidents; DROP INDEX events_incident;
         DROP INDEX events_new; ALTER TABLE events DROP COLUMN incident;
         ALTER TABLE events DROP COLUMN stage;
         PRAGMA user_version = 1",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    store.close().await;
    let store = directory.open().await;
    assert!(!store.has_users().await.unwrap());
    assert_eq!(store.usage().await.unwrap().events, 1);
}

/// People from before keep every application.
#[tokio::test]
async fn people_of_an_older_database_keep_all_applications() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    let directory = Directory::new();
    let store = directory.open().await;
    sqlx::raw_sql(
        "ALTER TABLE users DROP COLUMN apps; ALTER TABLE invitations DROP COLUMN apps;
         DROP TABLE advice; DROP TABLE advice_days;
         DROP TABLE shares; DROP TABLE chat_messages; DROP TABLE chats; DROP TABLE chat_days;
         DROP TABLE incident_stages; DROP TABLE incidents; DROP INDEX events_incident;
         DROP INDEX events_new; ALTER TABLE events DROP COLUMN incident;
         ALTER TABLE events DROP COLUMN stage;
         INSERT INTO invitations (hash, email, role, expires)
         VALUES (x'01', 'old@shop.test', 'viewer', 9000000000000);
         PRAGMA user_version = 6",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    store.close().await;
    let store = directory.open().await;
    let apps: String = sqlx::query_scalar("SELECT apps FROM invitations")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(apps, "[]");
}

#[tokio::test]
async fn statistics_add_up_and_forget_what_is_old() {
    let directory = Directory::new();
    let store = directory.open().await;
    let finished = |refused| rakitra_proxy::Finished {
        app: "shop",
        status: Some(if refused { 403 } else { 200 }),
        refused,
        found: refused,
        method: "GET",
        event: None,
        rules: &[],
        score: 0,
        threshold: 5,
        inspection: Duration::from_micros(100),
        total: Some(Duration::from_millis(10)),
        visitor: rakitra_proxy::Visitor::default(),
    };
    let mut tally = Tally::default();
    tally.add(&finished(false));
    tally.add(&finished(true));
    let time = now();
    let old = time - 4 * DAY;
    let mut change = store.pool.begin().await.unwrap();
    for (time, app) in [
        (time, "shop"),
        (time, "shop"),
        (time, "blog"),
        (old, "shop"),
    ] {
        statistics::add(&mut change, time, app, &tally)
            .await
            .unwrap();
    }
    change.commit().await.unwrap();

    let slice = |apps: Option<&str>| Slice {
        apps: apps.map(str::to_owned),
        since: 0,
        until: i64::MAX,
    };
    let requests = async |step, apps| {
        let found = store.tallies(step, &slice(apps)).await.unwrap();
        let counts = found.iter().map(|(.., tally)| tally.requests);
        counts.collect::<Vec<_>>()
    };
    assert_eq!(requests(MINUTE, None).await, [2, 2, 4]);
    store.clean(&storage(1024)).await.unwrap();
    assert_eq!(requests(MINUTE, Some(r#"["shop"]"#)).await, [4]);
    assert_eq!(requests(HOUR, Some(r#"["shop"]"#)).await, [2, 4]);
    let hour = store.counted_since(HOUR).await.unwrap().unwrap();
    assert_eq!(hour, old - old % HOUR);
    let blocked = store.blocked_since(time - DAY).await.unwrap();
    assert_eq!((blocked["shop"], blocked["blog"]), (2, 1));
}

#[tokio::test]
async fn ranks_events_once_per_category() {
    let directory = Directory::new();
    let store = directory.open().await;
    let time = now();
    let mut both = entry(time, "1.1.1.1", "sqli-001");
    both.country = Some("ID".into());
    if let Some(event) = &mut both.event {
        event.hits.push(("sqli-002".into(), "query:id".into()));
        event.hits.push(("sqli-002".into(), "query:x".into()));
        event.hits.push(("gone".into(), "path".into()));
    }
    let mut flagged = entry(time, "2.2.2.2", "sqli-001");
    if let Some(event) = &mut flagged.event {
        event.blocked = false;
    }
    let old = entry(time - DAY, "3.3.3.3", "xss-001");
    add(&store, vec![both, flagged, old]).await;
    let event = store.event("RKT-2.2.2.2").await.unwrap().unwrap();
    store.judge(&event, "mistake", "ani").await.unwrap();

    let slice = Slice {
        apps: Some(r#"["shop"]"#.into()),
        since: time - HOUR,
        until: time + 1,
    };
    let categories = r#"{"sqli-001": "sql_injection", "sqli-002": "sql_injection"}"#;
    let tops = store.tops(&slice, categories).await.unwrap();
    let names = |list: &[rakitra_client::Ranked]| {
        let list = list.iter();
        list.map(|item| (item.name.clone(), item.events, item.blocked))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&tops.categories),
        [("sql_injection".into(), 2, 1), ("removed".into(), 1, 1)]
    );
    assert_eq!(names(&tops.countries), [("ID".into(), 1, 1)]);
    assert_eq!(tops.clients.len(), 2);
    assert_eq!((tops.paths[0].events, tops.paths[0].blocked), (2, 1));
    let rule = &tops.rules[0];
    assert_eq!(
        (&rule.id[..], rule.events, rule.mistakes),
        ("sqli-001", 2, 1)
    );
    let other = Slice {
        apps: Some(r#"["blog"]"#.into()),
        ..slice
    };
    assert!(store.tops(&other, "{}").await.unwrap().rules.is_empty());

    let find = async |others| {
        let filter = EventFilter {
            category: Some(Category {
                rules: r#"["sqli-001", "sqli-002"]"#.into(),
                others,
            }),
            limit: 10,
            ..EventFilter::default()
        };
        store.events(&filter).await.unwrap().len()
    };
    assert_eq!((find(false).await, find(true).await), (2, 2));

    for (country, count) in [("ID", 1), ("SG", 0)] {
        let filter = EventFilter {
            country: Some(country.into()),
            limit: 10,
            ..EventFilter::default()
        };
        assert_eq!(store.events(&filter).await.unwrap().len(), count);
    }
}

#[tokio::test]
async fn counts_who_visits_by_hour() {
    let directory = Directory::new();
    let store = directory.open().await;
    let seen = |client: &str, country, refused| {
        audience::Seen::new(&rakitra_proxy::Finished {
            app: "shop",
            status: Some(if refused { 403 } else { 200 }),
            refused,
            found: refused,
            method: "GET",
            event: None,
            rules: &[],
            score: 0,
            threshold: 5,
            inspection: Duration::ZERO,
            total: None,
            visitor: rakitra_proxy::Visitor {
                client: client.parse().ok(),
                country,
                host: "shop.test",
                path: b"/products",
                user_agent: b"curl/8.9",
                referrer: b"https://news.test/a",
            },
        })
    };
    let mut breakdown = Breakdown::default();
    breakdown.add(seen("192.0.2.1", Some("ID"), false));
    breakdown.add(seen("192.0.2.1", Some("ID"), true));
    breakdown.add(seen("192.0.2.2", None, false));
    let time = now();
    let mut change = store.pool.begin().await.unwrap();
    for time in [time, time, time - 40 * DAY] {
        audience::add(&mut change, time, "shop", &breakdown)
            .await
            .unwrap();
    }
    change.commit().await.unwrap();
    store.clean(&storage(1024)).await.unwrap();

    let slice = |apps: Option<&str>| Slice {
        apps: apps.map(str::to_owned),
        since: 0,
        until: i64::MAX,
    };
    let found = store.audience(&slice(None)).await.unwrap();
    assert_eq!((found.addresses, found.visitors), (2, 2));
    let names = |list: &[rakitra_client::Counted]| {
        let list = list.iter();
        list.map(|item| (item.name.clone(), item.requests, item.blocked))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&found.countries),
        [("ID".into(), 4, 2), (String::new(), 2, 0)]
    );
    assert_eq!(
        names(&found.statuses),
        [("200".into(), 4, 0), ("403".into(), 2, 2)]
    );
    assert_eq!(names(&found.referrers), [("news.test".into(), 4, 0)]);
    assert_eq!(
        (&found.pages[0].path[..], found.pages[0].requests),
        ("/products", 4)
    );
    let other = store.audience(&slice(Some(r#"["blog"]"#))).await.unwrap();
    assert!(other.countries.is_empty() && other.addresses == 0);
}

#[tokio::test]
async fn compares_an_event_with_similar_ones() {
    let directory = Directory::new();
    let store = directory.open().await;
    let time = 100 * DAY;
    let ordinary = |time, client: &str, app: &str| NewEntry {
        event: None,
        app: app.into(),
        ..entry(time, client, "")
    };
    add(
        &store,
        vec![
            entry(time, "a", "sqli-001"),
            entry(time + 1, "a", "sqli-001"),
            entry(time + DAY, "b", "sqli-001"),
            // Another rule of a visitor in the group, and of one that is not in it.
            entry(time, "b", "xss-001"),
            entry(time, "c", "xss-001"),
            // Too old.
            entry(time - 9 * DAY, "d", "sqli-001"),
            ordinary(time, "a", "shop"),
            ordinary(time, "a", "blog"),
            ordinary(time, "c", "shop"),
        ],
    )
    .await;
    let key = GroupKey {
        app: "shop".into(),
        method: "POST".into(),
        place: place("/products/12/ulasan"),
        rule: "sqli-001".into(),
        location: "body:content".into(),
    };
    let since = time - DAY;
    let mut wanted = Similar {
        events: 3,
        visitors: 2,
        days: 2,
        first: Some(time),
        last: Some(time + DAY),
        others: 1,
        ordinary: 1,
        verdict: None,
    };
    assert_eq!(store.similar(&key, since).await.unwrap(), wanted);
    let event = store.event("RKT-a").await.unwrap().unwrap();
    store.judge(&event, "mistake", "ana").await.unwrap();
    wanted.verdict = Some("mistake".into());
    assert_eq!(store.similar(&key, since).await.unwrap(), wanted);
    let nothing = GroupKey {
        rule: "other".into(),
        ..key
    };
    assert_eq!(
        store.similar(&nothing, since).await.unwrap(),
        Similar::default()
    );

    let visits = store.visitor("b", &[], since).await.unwrap();
    let rules = vec![("sqli-001".into(), 1), ("xss-001".into(), 1)];
    assert_eq!((visits.events, visits.blocked), (2, 2));
    assert_eq!(visits.rules, rules);
    let ordinary = async |apps: &[String]| {
        let visits = store.visitor("a", apps, since).await.unwrap();
        (visits.events, visits.ordinary)
    };
    assert_eq!(ordinary(&[]).await, (2, 2));
    assert_eq!(ordinary(&["shop".into()]).await, (2, 1));
    assert_eq!(ordinary(&["blog".into()]).await, (0, 1));
}

/// Databases of version 10 were marked as version 8, so two upgrades ran again on every start and
/// removed what they had just added.
#[tokio::test]
async fn opening_again_changes_nothing() {
    // About the SQLite file.
    if std::env::var_os("RAKITRA_WAF_TEST_POSTGRES").is_some() {
        return;
    }
    let directory = Directory::new();
    let store = directory.open().await;
    add(&store, vec![entry(now(), "1.1.1.1", "xss-001")]).await;
    group(&store).await;
    let version = "PRAGMA user_version";
    let marked: i64 = sqlx::query_scalar(version)
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(marked, SCHEMA_VERSION);
    // As the older program left it: version 10, but marked as 8.
    let shape = "SELECT group_concat(name) FROM pragma_table_info('advice')";
    let columns: String = sqlx::query_scalar(shape)
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert!(columns.contains("about"), "{columns}");
    sqlx::raw_sql(
        "DROP TABLE shares; DROP TABLE chat_messages; DROP TABLE chats; DROP TABLE chat_days;
         DROP TABLE incident_stages; DROP TABLE incidents; DROP INDEX events_incident;
         DROP INDEX events_new; ALTER TABLE events DROP COLUMN incident;
         ALTER TABLE events DROP COLUMN stage;
         INSERT INTO advice (id, time, person, provider, model, question, scopes, apps, content,
                             about)
         VALUES ('a', 1, 'x', 'x', 'x', 'x', '[]', '[]', '{}', 'rule');
         PRAGMA user_version = 8",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    store.close().await;
    for _ in 0..2 {
        let store = directory.open().await;
        let about: String = sqlx::query_scalar("SELECT about FROM advice")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(about, "rule");
        // Events from before the upgrade are put into incidents as well.
        group(&store).await;
        assert_eq!(all_incidents(&store, &[]).await.len(), 1);
        store.close().await;
    }
}

fn conversation(id: &str, person: &str, last: i64) -> StoredChat {
    StoredChat {
        id: id.into(),
        person: person.into(),
        started: last,
        last,
        title: "What happened?".into(),
        scopes: vec!["events:read".into()],
        apps: vec!["shop".into()],
        names: "[]".into(),
    }
}

fn said(number: i64) -> StoredMessage {
    StoredMessage {
        number,
        time: now(),
        state: "thinking".into(),
        content: "{}".into(),
    }
}

#[tokio::test]
async fn a_conversation_belongs_to_one_person() {
    let directory = Directory::new();
    let store = directory.open().await;
    let mut chat = conversation("c1", "ana", now());
    store.add_chat_message(&chat, &said(1)).await.unwrap();
    // Two servers cannot both add the same message.
    assert!(store.add_chat_message(&chat, &said(1)).await.is_err());
    assert_eq!(store.chat("ana", "c1").await.unwrap(), Some(chat.clone()));
    assert_eq!(store.chat("budi", "c1").await.unwrap(), None);
    assert!(store.chats("budi").await.unwrap().is_empty());
    assert!(!store.delete_chat("budi", "c1").await.unwrap());

    chat.scopes.push("audit:read".into());
    let mut end = said(1);
    end.state = "done".into();
    assert!(store.end_chat_message(&chat, &end).await.unwrap());
    // It ends once.
    end.state = "stopped".into();
    assert!(!store.end_chat_message(&chat, &end).await.unwrap());
    let messages = store.chat_messages("c1").await.unwrap();
    assert_eq!(messages[0].state, "done");
    assert_eq!(store.chats("ana").await.unwrap(), [(chat.clone(), 1)]);

    assert!(store.delete_chat("ana", "c1").await.unwrap());
    assert!(store.chat_messages("c1").await.unwrap().is_empty());
    // An answer that comes later does not bring it back.
    assert!(!store.end_chat_message(&chat, &end).await.unwrap());
    assert_eq!(store.chat("ana", "c1").await.unwrap(), None);
}

#[tokio::test]
async fn messages_are_counted_for_a_person_and_for_everyone() {
    let directory = Directory::new();
    let store = directory.open().await;
    let count = async |person: &str| store.count_chat(person, 2, 3).await.unwrap();
    assert_eq!(count("ana").await, Counted::Yes);
    assert_eq!(count("ana").await, Counted::Yes);
    assert_eq!(count("ana").await, Counted::PersonFull);
    assert_eq!(count("budi").await, Counted::Yes);
    // What was refused is not counted for the person either.
    assert_eq!(count("budi").await, Counted::ServerFull);
    assert_eq!(store.chat_messages_today("ana").await.unwrap(), (2, 3));
    assert_eq!(store.chat_messages_today("budi").await.unwrap(), (1, 3));
}

#[tokio::test]
async fn old_conversations_are_deleted() {
    let directory = Directory::new();
    let store = directory.open().await;
    for (id, last) in [("old", now() - 31 * DAY), ("new", now())] {
        let chat = conversation(id, "ana", last);
        store.add_chat_message(&chat, &said(1)).await.unwrap();
    }
    store.clean_chats(now() - 30 * DAY).await.unwrap();
    let left = store.chats("ana").await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].0.id, "new");
    let messages: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chat_messages")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(messages, 1);
}

/// The rules in these tests are named after their stage.
async fn group(store: &Store) {
    let stage_of = |rules: &[String]| {
        let stages = rules.iter().map(|rule| match &**rule {
            "scan" => 1,
            "login" => 2,
            "shell" => 4,
            "own" => 0,
            _ => 3,
        });
        stages.max().unwrap_or(0)
    };
    while store.group_events(stage_of).await.unwrap() {}
    assert!(!store.has_fresh_events().await.unwrap());
}

async fn all_incidents(store: &Store, apps: &[&str]) -> Vec<StoredIncident> {
    let filter = IncidentFilter {
        apps: apps.iter().map(|app| (*app).into()).collect(),
        limit: 100,
        ..IncidentFilter::default()
    };
    store.incidents(&filter).await.unwrap()
}

fn seen(time: i64, client: &str, app: &str, rule: &str, blocked: bool) -> NewEntry {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut entry = entry(time, client, rule);
    entry.app = app.into();
    let event = entry.event.as_mut().unwrap();
    event.blocked = blocked;
    event.code = format!("RKT-{:04}", NEXT.fetch_add(1, Ordering::Relaxed));
    entry
}

#[tokio::test]
async fn events_of_a_visitor_become_one_incident() {
    let directory = Directory::new();
    let store = directory.open().await;
    let start = now() - 5 * HOUR;
    let at = |minutes: i64| start + minutes * MINUTE;
    let chain = vec![
        seen(at(0), "1.1.1.1", "shop", "scan", true),
        seen(at(1), "2.2.2.2", "shop", "scan", true),
        seen(at(30), "1.1.1.1", "shop", "scan", true),
        seen(at(31), "1.1.1.1", "blog", "sqli-001", false),
    ];
    add(&store, chain).await;
    group(&store).await;
    // It goes on in a later round.
    add(&store, vec![seen(at(61), "1.1.1.1", "shop", "shell", true)]).await;
    group(&store).await;

    let found = all_incidents(&store, &[]).await;
    let short = |found: &[StoredIncident]| -> Vec<(String, i64, usize)> {
        let short = found.iter();
        short
            .map(|incident| {
                (
                    incident.client.clone(),
                    incident.level,
                    incident.stages.len(),
                )
            })
            .collect()
    };
    assert_eq!(
        short(&found),
        [("1.1.1.1".into(), 2, 3), ("2.2.2.2".into(), 0, 1)]
    );
    let scans = &found[0].stages[0];
    assert_eq!((scans.events, scans.passed), (2, 0));
    assert_eq!((scans.first, scans.last), (at(0), at(30)));

    // Someone who may only see the shop does not learn that there is more.
    let shop = all_incidents(&store, &["shop"]).await;
    assert_eq!(
        short(&shop),
        [("1.1.1.1".into(), 1, 2), ("2.2.2.2".into(), 0, 1)]
    );
    assert_eq!(short(&all_incidents(&store, &["blog"]).await).len(), 1);
    assert!(all_incidents(&store, &["other"]).await.is_empty());
    let id = &found[0].id;
    let moments = store.moments(id, &["blog".into()], 10).await.unwrap();
    assert_eq!(moments.len(), 1);
    assert_eq!(moments[0].rules, ["sqli-001"]);
    assert_eq!(store.moments(id, &[], 10).await.unwrap().len(), 4);

    let serious = IncidentFilter {
        level: 2,
        limit: 10,
        ..IncidentFilter::default()
    };
    assert_eq!(store.incidents(&serious).await.unwrap().len(), 1);
}

#[tokio::test]
async fn an_incident_ends_after_silence_or_a_day() {
    let directory = Directory::new();
    let store = directory.open().await;
    let start = now() - 3 * DAY;
    let mut entries = vec![
        seen(start, "1.1.1.1", "shop", "scan", true),
        seen(start + 31 * MINUTE, "1.1.1.1", "shop", "scan", true),
    ];
    // Every 20 minutes for 25 hours.
    entries.extend((0..75).map(|number| {
        seen(
            start + number * 20 * MINUTE,
            "3.3.3.3",
            "shop",
            "scan",
            true,
        )
    }));
    add(&store, entries).await;
    group(&store).await;
    let found = all_incidents(&store, &[]).await;
    let of = |client: &str| -> Vec<u64> {
        let found = found.iter().filter(|incident| incident.client == client);
        found.map(|incident| incident.stages[0].events).collect()
    };
    assert_eq!(of("1.1.1.1"), [1, 1]);
    let long = of("3.3.3.3");
    assert_eq!((long.len(), long.iter().sum::<u64>()), (2, 75));
}

#[tokio::test]
async fn an_ipv6_network_is_one_visitor() {
    let directory = Directory::new();
    let store = directory.open().await;
    let time = now() - HOUR;
    let entries = ["2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1"];
    let entries = entries.map(|client| seen(time, client, "shop", "scan", true));
    add(&store, entries.into()).await;
    group(&store).await;
    assert_eq!(all_incidents(&store, &[]).await.len(), 2);
    let filter = IncidentFilter {
        client: Some("2001:db8:1:2::77".into()),
        limit: 10,
        ..IncidentFilter::default()
    };
    let found = store.incidents(&filter).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].stages[0].events, 2);
}

#[tokio::test]
async fn incidents_go_with_their_events() {
    let directory = Directory::new();
    let store = directory.open().await;
    let old = now() - 31 * DAY;
    let entries = vec![
        seen(old, "1.1.1.1", "shop", "scan", true),
        seen(now(), "2.2.2.2", "shop", "scan", true),
    ];
    add(&store, entries).await;
    group(&store).await;
    assert_eq!(all_incidents(&store, &[]).await.len(), 2);
    store.clean(&storage(1024)).await.unwrap();
    let left = all_incidents(&store, &[]).await;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].client, "2.2.2.2");
    let stages: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incident_stages")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(stages, 1);
}
