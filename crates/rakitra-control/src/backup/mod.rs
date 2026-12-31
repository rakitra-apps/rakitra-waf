// SPDX-License-Identifier: AGPL-3.0-only
//! What goes into a backup, and how it comes back (OP-23).
//!
//! A restore is first staged next to the database, and applied when nothing uses the files: at
//! the next start of the service, or right away by `rakitra-waf restore`.

mod archive;

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, chown};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};

use rakitra_client::{PendingRestore, civil_date};
use rakitra_rules::Config;
use serde::{Deserialize, Serialize};

use archive::{Reader, Writer};

/// Folders next to the database that the service fills.
const FOLDERS: [&str; 8] = [
    "tls", "secrets", "geoip", "block", "remote", "acme", "feeds", "schemas",
];
const ENDING: &str = ".rkbak";
const START: &str = "rakitra-waf-";
/// Where a restore waits, next to the database.
const WAITING: &str = "restore/pending";
/// Says that a restore was applied, for the audit log of what was restored.
pub(crate) const APPLIED: &str = "restored.txt";

/// Shorter ones can be guessed by someone who gets hold of a file.
const SHORTEST: usize = 12;

/// The passphrase in a text, without the line break that editors add. Spaces between words are
/// part of it.
pub fn passphrase(text: &str) -> Result<String, String> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.chars().count() < SHORTEST
        || line.len() > 1024
        || line.trim() != line
        || line.chars().any(char::is_control)
    {
        return Err(format!(
            "the passphrase needs at least {SHORTEST} characters on one line, with no spaces at the start or end"
        ));
    }
    Ok(line.to_owned())
}

pub(crate) fn read_passphrase(file: &Path) -> Result<String, String> {
    let text = fs::read_to_string(file).map_err(|error| reason(file, error))?;
    passphrase(&text).map_err(|problem| reason(file, problem))
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    /// Of the program that made it.
    version: String,
    /// Of the database.
    schema: i64,
    time: i64,
    apps: usize,
    /// Files outside the data folder that the configuration uses, in the order of the entries
    /// `external/<number>`.
    external: Vec<PathBuf>,
}

/// What a staged restore says about itself.
#[derive(Debug, Serialize, Deserialize)]
struct Staged {
    name: String,
    actor: String,
    /// Also names the folder where the present files go.
    staged: i64,
}

fn reason(path: &Path, error: impl std::fmt::Display) -> String {
    format!("{}: {error}", path.display())
}

pub(crate) fn data_folder(config: &Config) -> Result<PathBuf, String> {
    let storage = &config.storage.path;
    let folder = storage.parent().filter(|path| !path.as_os_str().is_empty());
    std::path::absolute(folder.unwrap_or(Path::new("."))).map_err(|error| reason(storage, error))
}

pub(crate) fn directory(config: &Config) -> Result<PathBuf, String> {
    match &config.backup.directory {
        Some(directory) => Ok(directory.clone()),
        None => Ok(data_folder(config)?.join("backups")),
    }
}

/// `rakitra-waf-20261227-021409.rkbak`, with `-auto` when it was made by the schedule.
pub(crate) fn file_name(time: i64, automatic: bool, number: u32) -> String {
    let (year, month, day) = civil_date(time);
    let seconds = time.div_euclid(1000).rem_euclid(24 * 60 * 60);
    let number = if number > 1 {
        format!("-{number}")
    } else {
        String::new()
    };
    let automatic = if automatic { "-auto" } else { "" };
    format!(
        "{START}{year:04}{month:02}{day:02}-{:02}{:02}{:02}{number}{automatic}{ENDING}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Only names that [`file_name`] can give, so that nobody can reach another file.
pub(crate) fn is_name(name: &str) -> bool {
    name.strip_prefix(START)
        .and_then(|rest| rest.strip_suffix(ENDING))
        .is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn private_folder(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| reason(path, error))
}

fn new_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Copies to a file that only the service can read, replacing what is there.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(folder) = to.parent() {
        private_folder(folder)?;
    }
    let part = to.with_extension("restoring");
    let _ = fs::remove_file(&part);
    let copied = File::open(from).and_then(|mut input| {
        let mut output = new_file(&part)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        fs::rename(&part, to)
    });
    copied.map_err(|error| reason(to, error))
}

/// All files below a folder, without following links.
pub(crate) fn files_below(folder: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(reason(folder, error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| reason(folder, error))?;
        let kind = entry.file_type().map_err(|error| reason(folder, error))?;
        if kind.is_dir() {
            files_below(&entry.path(), found)?;
        } else if kind.is_file() {
            found.push(entry.path());
        }
    }
    Ok(())
}

/// Files that the configuration names.
fn named(config: &Config) -> Vec<PathBuf> {
    let parts = config.integrations();
    let remote = config.admin.remote.as_ref();
    let notifications = &parts.notifications;
    let mut files = vec![
        config.geoip.country.clone(),
        config.geoip.asn.clone(),
        remote.and_then(|remote| remote.certificate.clone()),
        remote.and_then(|remote| remote.key.clone()),
        config.acme.as_ref().and_then(|acme| acme.ca.clone()),
        parts.metrics.and_then(|metrics| metrics.token_file),
        notifications
            .telegram
            .as_ref()
            .map(|to| to.token_file.clone()),
        notifications.discord.as_ref().map(|to| to.url_file.clone()),
        notifications.webhook.as_ref().map(|to| to.url_file.clone()),
        parts.syslog.and_then(|syslog| syslog.ca),
        config.backup.passphrase_file.clone(),
        config.advisor.api_key_file.clone(),
    ];
    let providers = config.dns.providers.iter();
    files.extend(providers.map(|provider| Some(provider.token_file.clone())));
    for app in &config.apps {
        let tls = app.tls.as_ref();
        files.push(tls.and_then(|tls| tls.certificate.clone()));
        files.push(tls.and_then(|tls| tls.key.clone()));
        files.push(app.upstream_tls.ca.clone());
        files.push(app.block_page.logo.clone());
    }
    let mut files: Vec<_> = files.into_iter().flatten().collect();
    files.sort();
    files.dedup();
    files
}

/// Writes a backup to a new file. `database` is a copy that nothing writes to.
pub(crate) fn write(
    out: &Path,
    passphrase: &str,
    yaml: &str,
    database: &Path,
    schema: i64,
    version: &str,
    time: i64,
) -> Result<(), String> {
    let config = Config::parse(yaml).map_err(|error| error.to_string())?;
    let data = data_folder(&config)?;
    let mut inside = Vec::new();
    for folder in FOLDERS {
        files_below(&data.join(folder), &mut inside)?;
    }
    let mut external = named(&config);
    if let Some(acme) = &config.acme
        && !acme.storage.starts_with(&data)
    {
        files_below(&acme.storage, &mut external)?;
    }
    external.retain(|path| !inside.contains(path) && path.is_file());
    let manifest = Manifest {
        version: version.into(),
        schema,
        time,
        apps: config.apps.len(),
        external,
    };

    let part = out.with_extension("part");
    let written = (|| {
        let output = new_file(&part).map_err(|error| reason(&part, error))?;
        let mut writer = Writer::new(output, passphrase).map_err(|error| reason(&part, error))?;
        let text = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
        for (name, content) in [("manifest", &text[..]), ("config", yaml.as_bytes())] {
            writer
                .add(name, content.len() as u64, content)
                .map_err(|error| reason(&part, error))?;
        }
        let mut add = |name: &str, path: &Path| {
            let added = File::open(path).and_then(|file| {
                let length = file.metadata()?.len();
                writer.add(name, length, file)
            });
            added.map_err(|error| reason(path, error))
        };
        add("database", database)?;
        for path in &inside {
            let relative = path.strip_prefix(&data).map_err(|e| reason(path, e))?;
            let relative = relative
                .to_str()
                .ok_or_else(|| reason(path, "the file name is not text that can be stored"))?;
            add(&format!("data/{relative}"), path)?;
        }
        for (number, path) in manifest.external.iter().enumerate() {
            add(&format!("external/{number}"), path)?;
        }
        let output = writer.finish().map_err(|error| reason(&part, error))?;
        output.sync_all().map_err(|error| reason(&part, error))?;
        fs::rename(&part, out).map_err(|error| reason(out, error))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&part);
    }
    written
}

fn open(file: &Path, passphrase: &str) -> Result<Reader<File>, String> {
    let input = File::open(file).map_err(|error| reason(file, error))?;
    Reader::new(input, passphrase).map_err(|error| reason(file, error))
}

/// The manifest and configuration, which come first.
fn start_of(reader: &mut Reader<File>) -> Result<(Manifest, Config, String), String> {
    let mut entry = |wanted: &str| {
        let taken = reader.next(|name, content| {
            let mut bytes = Vec::new();
            content.take(16 * 1024 * 1024).read_to_end(&mut bytes)?;
            Ok((name == wanted, bytes))
        });
        match taken {
            Ok(Some((true, bytes))) => Ok(bytes),
            Ok(_) => Err("unrecognized contents in the backup file".to_owned()),
            Err(error) => Err(error.to_string()),
        }
    };
    let manifest: Manifest = serde_json::from_slice(&entry("manifest")?)
        .map_err(|error| format!("unrecognized contents in the backup file: {error}"))?;
    let yaml = String::from_utf8(entry("config")?).map_err(|error| error.to_string())?;
    let config = Config::parse(&yaml)
        .map_err(|error| format!("the configuration in the backup is not valid: {error}"))?;
    Ok((manifest, config, yaml))
}

/// Where an entry may be written below the staging folder.
fn place(name: &str, external: usize) -> Option<PathBuf> {
    let path = Path::new(name);
    let mut parts = path.components().map(|part| match part {
        Component::Normal(part) => part.to_str(),
        _ => None,
    });
    let allowed = match (parts.next()??, parts.next()) {
        ("database", None) => true,
        ("data", Some(folder)) => FOLDERS.contains(&folder?) && parts.next().is_some(),
        ("external", Some(number)) => number?.parse::<usize>().is_ok_and(|n| n < external),
        _ => false,
    };
    let plain = path
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    (allowed && plain).then(|| path.to_owned())
}

/// Checks a backup completely, and puts what is in it into `folder`, which must not exist.
fn extract(file: &Path, passphrase: &str, folder: &Path) -> Result<(Manifest, Config), String> {
    let mut reader = open(file, passphrase)?;
    let (manifest, config, yaml) = start_of(&mut reader)?;
    if let Some(parent) = folder.parent() {
        private_folder(parent)?;
    }
    // It has to be new, so that nobody else can have prepared it.
    DirBuilder::new()
        .mode(0o700)
        .create(folder)
        .map_err(|error| reason(folder, error))?;
    let write = |path: PathBuf, content: &[u8]| {
        new_file(&path)
            .and_then(|mut file| file.write_all(content))
            .map_err(|error| reason(&path, error))
    };
    write(folder.join("config"), yaml.as_bytes())?;
    let list = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    write(folder.join("manifest"), &list)?;
    loop {
        let taken = reader.next(|name, content| {
            let place = place(name, manifest.external.len())
                .ok_or_else(|| io::Error::other(format!("unrecognized entry \"{name}\"")))?;
            let path = folder.join(place);
            if let Some(parent) = path.parent() {
                private_folder(parent).map_err(io::Error::other)?;
            }
            let mut output = new_file(&path)?;
            io::copy(content, &mut output)?;
            output.sync_all()
        });
        match taken {
            Ok(Some(())) => {}
            Ok(None) => break,
            Err(error) => return Err(reason(file, error)),
        }
    }
    if !folder.join("database").is_file() {
        return Err("the backup has no database".into());
    }
    Ok((manifest, config))
}

/// Checks that a database can be used by this program.
async fn check_database(path: &Path) -> Result<(), String> {
    let store = crate::store::Store::open(path)
        .await
        .map_err(|error| format!("the database in the backup cannot be used: {error}"))?;
    store.close().await;
    Ok(())
}

fn missing(manifest: &Manifest) -> Vec<String> {
    let missing = manifest.external.iter().filter(|path| !path.exists());
    missing.map(|path| path.display().to_string()).collect()
}

fn describe(name: &str, manifest: &Manifest) -> PendingRestore {
    PendingRestore {
        name: name.into(),
        time: manifest.time,
        version: manifest.version.clone(),
        apps: manifest.apps,
        missing: missing(manifest),
    }
}

/// Checks a backup, and puts it where the next start applies it. `data` is the folder of the
/// database that is in use.
pub(crate) async fn stage(
    file: PathBuf,
    passphrase: String,
    data: &Path,
    actor: &str,
    time: i64,
) -> Result<PendingRestore, String> {
    let waiting = data.join(WAITING);
    let trying = data.join("restore/trying");
    let name = file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let _ = fs::remove_dir_all(&trying);
    let folder = trying.clone();
    let extracted = tokio::task::spawn_blocking(move || extract(&file, &passphrase, &folder))
        .await
        .map_err(|error| error.to_string())?;
    let outcome = async {
        let (manifest, _) = extracted?;
        check_database(&trying.join("database")).await?;
        let staged = Staged {
            name: name.clone(),
            actor: actor.into(),
            staged: time,
        };
        let text = serde_json::to_vec(&staged).map_err(|error| error.to_string())?;
        fs::write(trying.join("staged"), text).map_err(|error| reason(&trying, error))?;
        if waiting.exists() {
            fs::remove_dir_all(&waiting).map_err(|error| reason(&waiting, error))?;
        }
        fs::rename(&trying, &waiting).map_err(|error| reason(&waiting, error))?;
        Ok(describe(&name, &manifest))
    }
    .await;
    if outcome.is_err() {
        let _ = fs::remove_dir_all(&trying);
    }
    outcome
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|error| reason(path, error))?;
    serde_json::from_slice(&bytes).map_err(|error| reason(path, error))
}

/// The restore that waits for a start.
pub(crate) fn pending(data: &Path) -> Option<PendingRestore> {
    let waiting = data.join(WAITING);
    let staged: Staged = read_json(&waiting.join("staged")).ok()?;
    let manifest: Manifest = read_json(&waiting.join("manifest")).ok()?;
    Some(describe(&staged.name, &manifest))
}

/// `false` when nothing was waiting.
pub(crate) fn cancel(data: &Path) -> Result<bool, String> {
    let waiting = data.join(WAITING);
    if !waiting.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&waiting).map_err(|error| reason(&waiting, error))?;
    Ok(true)
}

/// Replaces the present files with the staged ones. The present ones are moved to a folder next
/// to the database, not deleted. It can run again when it was interrupted.
fn apply(staged: &Path, config_path: &Path, external: bool) -> Result<PathBuf, String> {
    let manifest: Manifest = read_json(&staged.join("manifest"))?;
    let about: Staged = read_json(&staged.join("staged"))?;
    let yaml = staged.join("config");
    let config = Config::read(&yaml)
        .and_then(|text| Config::parse(&text))
        .map_err(|error| error.to_string())?;
    let data = data_folder(&config)?;
    let aside = data.join(format!("before-restore-{}", about.staged));
    private_folder(&aside)?;
    if config_path.is_file() && !aside.join("rakitra-waf.yaml").exists() {
        copy(config_path, &aside.join("rakitra-waf.yaml"))?;
    }
    let database = &config.storage.path;
    let beside = |ending: &str| {
        let mut name = database.clone().into_os_string();
        name.push(ending);
        PathBuf::from(name)
    };
    let name = database.file_name().unwrap_or("rakitra-waf.db".as_ref());
    let mut moved: Vec<(PathBuf, PathBuf)> = ["", "-wal", "-shm"]
        .map(|ending| {
            let mut to = name.to_owned();
            to.push(ending);
            (beside(ending), aside.join(to))
        })
        .into();
    moved.extend(FOLDERS.map(|folder| (data.join(folder), aside.join(folder))));
    for (from, to) in moved {
        if from.exists() && !to.exists() {
            fs::rename(&from, &to).map_err(|error| reason(&from, error))?;
        }
    }

    copy(&staged.join("database"), database)?;
    let mut files = Vec::new();
    files_below(&staged.join("data"), &mut files)?;
    for file in files {
        let relative = file
            .strip_prefix(staged.join("data"))
            .map_err(|error| reason(&file, error))?;
        copy(&file, &data.join(relative))?;
    }
    if external {
        let used = named(&config);
        let certificates = config.acme.as_ref().map(|acme| &acme.storage);
        for (number, path) in manifest.external.iter().enumerate() {
            // Only what the restored configuration uses, so that a made up backup cannot put
            // files elsewhere.
            let wanted =
                used.contains(path) || certificates.is_some_and(|folder| path.starts_with(folder));
            let plain = !path
                .components()
                .any(|part| matches!(part, Component::ParentDir));
            // Never over a file that is there, which may be newer and belong to others too.
            if wanted && plain && !path.exists() {
                copy(&staged.join(format!("external/{number}")), path)?;
            }
        }
    }
    let text = fs::read(&yaml).map_err(|error| reason(&yaml, error))?;
    let part = config_path.with_extension("restoring");
    let _ = fs::remove_file(&part);
    new_file(&part)
        .and_then(|mut file| file.write_all(&text).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&part, config_path))
        .map_err(|error| reason(config_path, error))?;
    let note = format!("{}\n{}\n", about.actor, about.name);
    fs::write(data.join(APPLIED), note).map_err(|error| reason(&data, error))?;
    fs::remove_dir_all(staged).map_err(|error| reason(staged, error))?;
    Ok(aside)
}

/// Applies a restore that was staged while the service ran. Called before anything is opened.
/// Returns where the files went that were there.
pub fn apply_pending(config_path: &Path) -> Result<Option<PathBuf>, String> {
    let config = Config::read(config_path).and_then(|text| Config::parse(&text));
    // Without a usable configuration the start fails anyway, with a better message.
    let Ok(config) = config else { return Ok(None) };
    let waiting = data_folder(&config)?.join(WAITING);
    if !waiting.exists() {
        return Ok(None);
    }
    apply(&waiting, config_path, false).map(Some)
}

/// Gives everything below `path` to the user and group of `owner`, as far as this process may.
/// Without this, a restore by `root` would leave files that the service cannot use.
fn hand_over(path: &Path, owner: (u32, u32)) {
    let Ok(about) = fs::symlink_metadata(path) else {
        return;
    };
    if about.file_type().is_symlink() {
        return;
    }
    if (about.uid(), about.gid()) != owner {
        let _ = chown(path, Some(owner.0), Some(owner.1));
    }
    if about.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            hand_over(&entry.path(), owner);
        }
    }
}

fn owner_of(path: &Path) -> Option<(u32, u32)> {
    fs::metadata(path)
        .ok()
        .map(|about| (about.uid(), about.gid()))
}

/// What `rakitra-waf restore` did, or would do.
#[derive(Debug)]
pub struct Restored {
    pub time: i64,
    pub version: String,
    pub apps: usize,
    /// Files outside the data folder that are not there.
    pub missing: Vec<String>,
    /// Where the files went that were there. `None` when only checked.
    pub aside: Option<PathBuf>,
}

/// Restores a backup file while the service does not run.
pub fn restore(
    file: &Path,
    passphrase: &str,
    config_path: &Path,
    external: bool,
    check_only: bool,
    time: i64,
) -> Result<Restored, String> {
    let mut reader = open(file, passphrase)?;
    let (_, config, _) = start_of(&mut reader)?;
    drop(reader);
    let present = Config::read(config_path)
        .and_then(|text| Config::parse(&text))
        .ok();
    let socket = |config: &Config| UnixStream::connect(&config.admin.socket).is_ok();
    if !check_only && (socket(&config) || present.as_ref().is_some_and(socket)) {
        return Err("the rakitra-waf service is running, stop it first".into());
    }
    let data = data_folder(&config)?;
    // Checking must not change anything, not even next to the database.
    let folder = if check_only {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(|error| error.to_string())?;
        let random = u64::from_ne_bytes(random);
        std::env::temp_dir().join(format!("rakitra-waf-check-{random:016x}"))
    } else {
        let folder = data.join("restore/offline");
        let _ = fs::remove_dir_all(&folder);
        folder
    };
    let outcome = (|| {
        let (manifest, _) = extract(file, passphrase, &folder)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        runtime.block_on(check_database(&folder.join("database")))?;
        let missing = missing(&manifest);
        let mut restored = Restored {
            time: manifest.time,
            version: manifest.version,
            apps: manifest.apps,
            missing,
            aside: None,
        };
        if !check_only {
            let staged = Staged {
                name: file.display().to_string(),
                actor: "local".into(),
                staged: time,
            };
            let text = serde_json::to_vec(&staged).map_err(|error| error.to_string())?;
            fs::write(folder.join("staged"), text).map_err(|error| reason(&folder, error))?;
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent).map_err(|error| reason(parent, error))?;
            }
            // Taken before anything is replaced.
            let owner = owner_of(&data);
            let config_owner = owner_of(config_path).or(owner);
            restored.aside = Some(apply(&folder, config_path, external)?);
            if let Some(owner) = owner {
                hand_over(&data, owner);
            }
            if let Some(owner) = config_owner {
                hand_over(config_path, owner);
            }
            if external {
                restored.missing.retain(|path| !Path::new(path).exists());
            }
        }
        Ok(restored)
    })();
    let _ = fs::remove_dir_all(&folder);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_names_it_gives() {
        let name = file_name(1_798_337_649_000, false, 1);
        assert_eq!(name, "rakitra-waf-20261227-021409.rkbak");
        assert!(is_name(&name));
        assert!(is_name(&file_name(0, true, 2)));
        for wrong in [
            "",
            "rakitra-waf-.rkbak",
            "rakitra-waf-/../x.rkbak",
            "rakitra-waf-1.rkbak.part",
            "../rakitra-waf-1.rkbak",
        ] {
            assert!(!is_name(wrong), "{wrong}");
        }
    }

    #[test]
    fn entries_cannot_leave_the_staging_folder() {
        for right in [
            "database",
            "data/tls/shop.pem",
            "data/acme/a/b",
            "external/1",
        ] {
            assert!(place(right, 2).is_some(), "{right}");
        }
        for wrong in [
            "/etc/passwd",
            "data/../x",
            "data/tls/../../x",
            "data/other/x",
            "data/tls",
            "external/2",
            "external/../x",
            "config",
        ] {
            assert!(place(wrong, 2).is_none(), "{wrong}");
        }
    }

    #[test]
    fn a_passphrase_may_have_spaces() {
        assert_eq!(passphrase("one two three\n").unwrap(), "one two three");
        assert!(passphrase("short").is_err());
        assert!(passphrase(" leading space here").is_err());
        assert!(passphrase("two lines of text\nmore").is_err());
    }
}
