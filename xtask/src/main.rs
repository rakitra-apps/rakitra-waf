// SPDX-License-Identifier: AGPL-3.0-only
//! Repository tasks. `cargo xtask release-check` guards version 1.0.0: see `release_check`.

mod crs;
mod measure;
#[cfg(test)]
mod outside;
mod package;
#[cfg(test)]
mod parity;
mod release;
mod wire;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use semver::Version;

#[derive(Parser)]
enum Task {
    /// Compare xtask/features.toml with the BRD, and gate 1.0.0 on every item being done
    ReleaseCheck {
        /// Check as if this version were released, instead of the current one
        #[arg(long)]
        as_version: Option<Version>,
    },
    /// Measure detection and false positives with raw requests in *.black and *.white files
    Dataset {
        directory: PathBuf,
        /// Configuration whose first application is measured, instead of the example
        #[arg(long)]
        config: Option<PathBuf>,
        /// Send the requests to a running proxy at this host:port, instead of to the engine
        #[arg(long, conflicts_with = "config")]
        through: Option<String>,
        /// List the requests of the tuning half that were judged wrongly
        #[arg(long)]
        list: bool,
    },
    /// Make a key pair for signing releases
    ReleaseKey { directory: PathBuf },
    /// Make a signed update package from a built program
    Package {
        binary: PathBuf,
        #[arg(long)]
        version: String,
        /// For example linux-x86_64
        #[arg(long)]
        target: String,
        /// File with the release notes
        #[arg(long)]
        notes: Option<PathBuf>,
        /// Private release key
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Measure a model for the AI Advisor with made-up cases. Asks the provider, which costs money
    Advisor {
        /// openai, anthropic, google_vertex, or deepseek
        #[arg(long)]
        provider: String,
        #[arg(long)]
        model: String,
        /// File with the API key. Make one for this, with a spending limit
        #[arg(long)]
        key_file: PathBuf,
        /// Only for google_vertex
        #[arg(long)]
        region: Option<String>,
        /// Only the first cases, to try it
        #[arg(long)]
        cases: Option<usize>,
        /// event: was this a real visitor? next: what should I do first? ready: can this rule
        /// start to block? chat: questions in someone's own words
        #[arg(long, default_value = "event", value_parser = ["event", "next", "ready", "chat"])]
        question: String,
    },
    /// Measure the time one inspection takes. Run it with `cargo run --release -p xtask -- bench`
    Bench,
    /// Run the regression tests of an unpacked OWASP CRS release, and write a report
    CrsRegression {
        crs: PathBuf,
        #[arg(long, default_value = "target/crs-regression.md")]
        report: PathBuf,
    },
    /// Sign a virtual patch package for a patch feed
    SignPatches {
        /// JSON with `version` and `patches`
        package: PathBuf,
        /// Private EC key in PEM
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Run an application that answers 200 to everything, to measure a proxy in front of it
    Upstream {
        #[arg(default_value = "127.0.0.1:18081")]
        address: String,
    },
}

fn main() -> Result<ExitCode> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("no workspace root")?;
    let example = || root.join("examples/rakitra-waf.yaml");
    match Task::parse() {
        Task::ReleaseCheck { as_version } => release_check(root, as_version),
        Task::Dataset {
            directory,
            config,
            through,
            list,
        } => measure::dataset(
            &directory,
            &config.unwrap_or_else(example),
            through.as_deref(),
            list,
        )
        .map(|()| ExitCode::SUCCESS),
        Task::Upstream { address } => wire::upstream(&address).map(|()| ExitCode::SUCCESS),
        Task::Advisor {
            provider,
            model,
            key_file,
            region,
            cases,
            question,
        } => {
            let measure = match question.as_str() {
                "next" => "advisor::servers::measure_next",
                "ready" => "advisor::trials::measure_ready",
                "chat" => "advisor::talks::measure_chat",
                _ => "advisor::measure::measure",
            };
            let mut test = std::process::Command::new(env!("CARGO"));
            test.current_dir(root)
                .args(["test", "-q", "-p", "rakitra-control", measure])
                .args(["--", "--ignored", "--exact", "--nocapture"])
                .env("ADVISOR_PROVIDER", provider)
                .env("ADVISOR_MODEL", model)
                .env("ADVISOR_KEY_FILE", std::path::absolute(key_file)?)
                .env("ADVISOR_REGION", region.unwrap_or_default());
            if let Some(cases) = cases {
                test.env("ADVISOR_CASES", cases.to_string());
            }
            let done = test.status()?.success();
            Ok(if done {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Task::Bench => measure::bench(&example()).map(|()| ExitCode::SUCCESS),
        Task::CrsRegression { crs, report } => {
            crs::regression(&crs, &report).map(|()| ExitCode::SUCCESS)
        }
        Task::SignPatches { package, key, out } => {
            let signed = rakitra_control::sign_patches(
                &std::fs::read_to_string(&package)?,
                &std::fs::read(&key)?,
            )
            .map_err(anyhow::Error::msg)?;
            std::fs::write(&out, signed)?;
            Ok(ExitCode::SUCCESS)
        }
        Task::ReleaseKey { directory } => {
            package::release_key(&directory).map(|()| ExitCode::SUCCESS)
        }
        Task::Package {
            binary,
            version,
            target,
            notes,
            key,
            out,
        } => package::package(&binary, &version, &target, notes.as_deref(), &key, &out)
            .map(|()| ExitCode::SUCCESS),
    }
}

fn release_check(root: &Path, as_version: Option<Version>) -> Result<ExitCode> {
    let version = match as_version {
        Some(version) => version,
        None => Version::parse(env!("CARGO_PKG_VERSION"))?,
    };
    let brd = std::fs::read_to_string(root.join("xtask/BUSINESS-REQUIREMENTS.md"))?;
    let features = std::fs::read_to_string(root.join("xtask/features.toml"))?;
    let mut report = release::check(&brd, &features, &version, &|path, test| {
        std::fs::read_to_string(root.join(path)).is_ok_and(|text| text.contains(test))
    })?;
    let copies = release::outdated_copies(env!("CARGO_PKG_VERSION"), &|path| {
        Ok(std::fs::read_to_string(root.join(path))?)
    })?;
    report.problems.extend(copies);

    println!(
        "Version {version}: {} of {} items done.",
        report.done, report.total
    );
    for problem in &report.problems {
        eprintln!("- {problem}");
    }
    Ok(if report.problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("{} problems found.", report.problems.len());
        ExitCode::FAILURE
    })
}
