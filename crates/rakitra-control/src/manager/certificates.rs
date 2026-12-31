// SPDX-License-Identifier: AGPL-3.0-only
//! Certificates that people upload (PX-03, W08). The private key is never sent back or logged.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rakitra_client::CertificateUpload;
use rakitra_proxy::{Trust, check_certificate, trust};
use rakitra_rules::{AppConfig, TlsConfig};

use super::{Manager, Outcome, Refusal};

/// An uploaded certificate that was checked. Nothing is written until [`Self::save`].
pub(super) struct Checked<'a> {
    upload: &'a CertificateUpload,
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub warnings: Vec<String>,
}

impl Manager {
    /// A folder next to the database, because the service may write there.
    pub(super) fn data_folder(&self, name: &str) -> Outcome<PathBuf> {
        let storage = &self.started.storage.path;
        let folder = storage.parent().unwrap_or(Path::new(".")).join(name);
        std::path::absolute(folder)
            .map_err(|error| Refusal::Unavailable(format!("unknown data folder: {error}")))
    }

    /// Makes an application use an uploaded certificate. Its files have a name of their own, so
    /// that a rollback of the configuration also finds the previous one.
    pub(super) fn use_certificate<'a>(
        &self,
        app: &mut AppConfig,
        upload: &'a CertificateUpload,
    ) -> Outcome<Checked<'a>> {
        let checked = self.check_upload(&app.name, &app.domains, upload)?;
        let tls = app.tls.get_or_insert_with(TlsConfig::default);
        tls.acme = false;
        tls.certificate = Some(checked.certificate.clone());
        tls.key = Some(checked.key.clone());
        Ok(checked)
    }

    /// `name` is only for the names of the files.
    pub(super) fn check_upload<'a>(
        &self,
        name: &str,
        domains: &[String],
        upload: &'a CertificateUpload,
    ) -> Outcome<Checked<'a>> {
        let (chain, key) = (upload.certificate.as_bytes(), upload.key.as_bytes());
        let info = check_certificate(chain, key, domains)
            .map_err(|error| Refusal::Invalid(format!("certificate: {error}")))?;
        if info.days_left < 0 {
            return Err(Refusal::Invalid("the certificate has expired".into()));
        }
        let mut warnings = Vec::new();
        if info.days_left < 14 {
            warnings.push(format!(
                "the certificate expires in {} days",
                info.days_left
            ));
        }
        if !info.uncovered.is_empty() {
            warnings.push(format!(
                "the certificate is not valid for {}, so browsers will reject it",
                info.uncovered.join(", ")
            ));
        }
        warnings.extend(distrust(chain));
        let folder = self.data_folder("tls")?;
        let part: String = info.fingerprint.chars().take(12).collect();
        let place = |end| folder.join(format!("{name}-{part}.{end}"));
        let (certificate, key) = (place("pem"), place("key"));
        Ok(Checked {
            upload,
            certificate,
            key,
            warnings,
        })
    }
}

/// What to know about a certificate that browsers may not accept.
pub(super) fn distrust(chain: &[u8]) -> Option<String> {
    let text = match trust(chain)? {
        Trust::Known => return None,
        Trust::Cloudflare => {
            "this certificate only works behind the proxy of Cloudflare. Browsers that connect \
             directly, for example through a VPN, will warn"
        }
        Trust::Unknown => {
            "this server does not know the authority of the certificate, so browsers may warn"
        }
    };
    Some(text.into())
}

/// Files that were written for a change. They are removed again unless it succeeds.
#[derive(Default)]
pub(super) struct Saved(Vec<PathBuf>);

impl Saved {
    /// Writes a file that only this service can read.
    pub fn add(&mut self, path: &Path, content: &[u8]) -> Outcome<()> {
        let failed = |error: std::io::Error| {
            Refusal::Unavailable(format!("cannot save {}: {error}", path.display()))
        };
        // It may be the file that is in use, uploaded once more.
        if fs::read(path).is_ok_and(|present| present == content) {
            return Ok(());
        }
        if let Some(folder) = path.parent() {
            let mut builder = DirBuilder::new();
            let created = builder.recursive(true).mode(0o700).create(folder);
            created.map_err(failed)?;
        }
        let mut options = OpenOptions::new();
        let file = options.write(true).create_new(true).mode(0o600).open(path);
        let mut file = file.map_err(failed)?;
        self.0.push(path.to_owned());
        file.write_all(content)
            .and_then(|()| file.sync_all())
            .map_err(failed)
    }

    pub fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        for path in &self.0 {
            if let Err(error) = fs::remove_file(path) {
                tracing::error!(%error, path = %path.display(), "unused file not removed");
            }
        }
    }
}

impl Checked<'_> {
    pub fn save(&self, saved: &mut Saved) -> Outcome<()> {
        let files = [
            (&self.key, &self.upload.key),
            (&self.certificate, &self.upload.certificate),
        ];
        for (path, text) in files {
            saved.add(path, text.as_bytes())?;
        }
        Ok(())
    }
}
