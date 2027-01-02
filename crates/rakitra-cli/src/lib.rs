// SPDX-License-Identifier: AGPL-3.0-only
//! Command line interface.

mod access;
mod accounts;
mod advisor;
mod apps;
mod backup;
mod chat;
mod cluster;
mod connect;
mod data;
mod dns;
mod incidents;
mod integrations;
mod manage;
mod panel;
mod protocols;
mod rules;
mod share;
mod statistics;
mod update;

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use rakitra_client::text::printable;
use rakitra_client::{Client, ClientError};
use rakitra_rules::Config;
use serde::Serialize;

pub use access::AccessCommand;
pub use accounts::{AuditArgs, InitArgs, TokenCommand, UserCommand};
pub use advisor::AdvisorCommand;
pub use apps::AppCommand;
pub use backup::{BackupCommand, read_passphrase};
pub use cluster::ClusterCommand;
pub use connect::{LoginArgs, Place, open};
pub use data::DataCommand;
pub use dns::DnsCommand;
pub use integrations::{MetricsCommand, NotificationCommand, SyslogCommand};
pub use manage::{
    EventsCommand, ExceptionCommand, FalsePositiveCommand, HistoryCommand, ReplayArgs,
};
pub use panel::PanelCommand;
pub use protocols::{FeedCommand, RuleSetCommand, SchemaCommand};
pub use rules::RuleCommand;
pub use statistics::StatisticsArgs;
pub use update::UpdateCommand;

pub const BINARY: &str = "rakitra-waf";
const DEFAULT_CONFIG: &str = "/etc/rakitra-waf/rakitra-waf.yaml";
const DEFAULT_SOCKET: &str = "/run/rakitra-waf/admin.sock";

#[derive(Debug, Parser)]
#[command(name = BINARY, version, about = "Web application firewall that is safe to run in block mode")]
pub struct Cli {
    /// Show times for this time zone, e.g. Asia/Jakarta. The one of this computer when absent
    // Last: otherwise it stands between the options of a command.
    #[arg(
        long,
        global = true,
        env = "RAKITRA_WAF_TIME_ZONE",
        display_order = 900
    )]
    pub time_zone: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy and panel on this server
    Run {
        #[arg(long, env = "RAKITRA_WAF_CONFIG", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Open the interactive terminal interface
    Tui {
        #[command(flatten)]
        place: Place,
    },
    /// Sign in to a server on another computer, with a password and MFA code
    Login(LoginArgs),
    /// End a session on another server
    Logout {
        /// Server address, e.g. https://waf.example.com
        server: String,
    },
    /// Create the first admin account
    Init(InitArgs),
    /// Manage panel users
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Manage API tokens for programs
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// See who changed what
    Audit(AuditArgs),
    /// Show the status of the running service
    Status {
        #[command(flatten)]
        server: Server,
    },
    /// Reload the configuration file without dropping connections
    Reload {
        #[command(flatten)]
        server: Server,
    },
    /// See the protected applications
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
    /// Manage detection rules and virtual patches
    Rule {
        #[command(subcommand)]
        command: RuleCommand,
    },
    /// Deny or allow IPs, countries, and ASNs
    Access {
        #[command(subcommand)]
        command: AccessCommand,
    },
    /// See blocked or flagged requests
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Ask the AI chat in your own words. It only reads
    Chat {
        #[command(subcommand)]
        command: chat::ChatCommand,
    },
    /// See attack chains, and make reports of them
    Incident {
        #[command(subcommand)]
        command: incidents::IncidentCommand,
    },
    /// See request counts, attacks, and latency over time
    Stats(StatisticsArgs),
    /// Make a link with which someone without an account can watch the live traffic
    Share(share::ShareArgs),
    /// Review requests that may have been blocked by mistake
    FalsePositive {
        #[command(subcommand)]
        command: FalsePositiveCommand,
    },
    /// Manage rule exceptions
    Exception {
        #[command(subcommand)]
        command: ExceptionCommand,
    },
    /// Test a configuration against recorded requests, without sending them to your application
    Replay(ReplayArgs),
    /// Show which rules are ready to block
    Readiness {
        #[command(flatten)]
        server: Server,
    },
    /// Look for ways to get around the protection
    Doctor {
        #[command(flatten)]
        server: Server,
    },
    /// Ask the AI Advisor about an event, and set it up
    Advisor {
        #[command(subcommand)]
        command: AdvisorCommand,
    },
    /// Set retention, sampling, and masked names
    Data {
        #[command(subcommand)]
        command: DataCommand,
    },
    /// Create, store, and restore encrypted backups
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Restore a backup file while the service is stopped
    Restore {
        /// File .rkbak
        file: PathBuf,
        #[arg(long, env = "RAKITRA_WAF_CONFIG", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        /// File containing the passphrase. You are asked if it is not given
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Also write missing files outside the data folder, e.g. certificates
        #[arg(long)]
        external: bool,
        /// Only check the backup's contents, change nothing
        #[arg(long)]
        check: bool,
    },
    /// Check for, prepare, and install signed updates
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Open the web panel on a domain, for other computers
    Panel {
        #[command(subcommand)]
        command: PanelCommand,
    },
    /// Manage domains and DNS records at a provider
    Dns {
        #[command(subcommand)]
        command: DnsCommand,
    },
    /// Set up and view metrics for Prometheus
    Metrics {
        #[command(subcommand)]
        command: MetricsCommand,
    },
    /// Set up Telegram, Discord, and webhook notifications
    Notification {
        #[command(subcommand)]
        command: NotificationCommand,
    },
    /// Send events and the audit log to a SIEM
    Syslog {
        #[command(subcommand)]
        command: SyslogCommand,
    },
    /// Manage the configuration and its history
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// OWASP CRS and ModSecurity rules
    RuleSet {
        #[command(subcommand)]
        command: RuleSetCommand,
    },
    /// Threat feeds and virtual patch packages
    Feed {
        #[command(subcommand)]
        command: FeedCommand,
    },
    /// Learned and approved API schemas
    Schema {
        #[command(subcommand)]
        command: SchemaCommand,
    },
    /// Cluster: certificates and node state
    Cluster {
        #[command(subcommand)]
        command: ClusterCommand,
    },
    /// Generate shell auto-completion scripts
    Completions { shell: Shell },
}

/// How to reach the running server, and how to show its answer.
#[derive(Debug, Args)]
pub struct Server {
    #[command(flatten)]
    place: Place,
    /// JSON output for automation
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Check the configuration file without applying it
    Check {
        #[arg(long, env = "RAKITRA_WAF_CONFIG", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
        /// JSON output for automation
        #[arg(long)]
        json: bool,
    },
    #[command(flatten)]
    History(HistoryCommand),
}

/// Runs every command except `run`, `tui` and `restore`, which need more than a client. `false` means exit code 1.
pub fn execute(command: &Command) -> Result<bool> {
    let result = match command {
        Command::Run { .. } | Command::Tui { .. } | Command::Restore { .. } => Ok(true),
        Command::Login(arguments) => connect::login(arguments),
        Command::Logout { server } => connect::logout(server),
        Command::Init(arguments) => accounts::init(arguments),
        Command::User { command } => accounts::users(command),
        Command::Token { command } => accounts::tokens(command),
        Command::Audit(arguments) => accounts::audit(arguments),
        Command::Status { server } => status(server).map(|()| true),
        Command::Reload { server } => reload(server).map(|()| true),
        Command::App { command } => apps::execute(command),
        Command::Rule { command } => rules::execute(command),
        Command::Access { command } => access::execute(command),
        Command::Events { command } => manage::events(command),
        Command::Chat { command } => chat::execute(command),
        Command::Incident { command } => incidents::execute(command),
        Command::Stats(arguments) => statistics::statistics(arguments),
        Command::Share(arguments) => share::share(arguments),
        Command::FalsePositive { command } => manage::false_positives(command),
        Command::Exception { command } => manage::exceptions(command),
        Command::Replay(arguments) => manage::replay(arguments),
        Command::Readiness { server } => manage::readiness(server),
        Command::Doctor { server } => manage::doctor(server),
        Command::Advisor { command } => advisor::execute(command),
        Command::Data { command } => data::execute(command),
        Command::Backup { command } => backup::execute(command),
        Command::Update { command } => update::execute(command),
        Command::Panel { command } => panel::panel(command),
        Command::Dns { command } => dns::execute(command),
        Command::Metrics { command } => integrations::metrics(command),
        Command::Notification { command } => integrations::notifications(command),
        Command::Syslog { command } => integrations::syslog(command),
        Command::Config {
            command: ConfigCommand::Check { config, json },
        } => config_check(config, *json),
        Command::Config {
            command: ConfigCommand::History(command),
        } => manage::history(command),
        Command::RuleSet { command } => protocols::rule_set(command).map(|()| true),
        Command::Feed { command } => protocols::feed(command).map(|()| true),
        Command::Schema { command } => protocols::schema(command).map(|()| true),
        Command::Cluster { command } => cluster::cluster(command).map(|()| true),
        Command::Completions { shell } => {
            // Writing to stdout directly would panic when nobody reads all of it.
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Cli::command(), BINARY, &mut script);
            io::stdout()
                .write_all(&script)
                .map(|()| true)
                .map_err(Into::into)
        }
    };
    // For example `rakitra-waf events list | head`.
    match result {
        Err(error) if is_broken_pipe(&error) => Ok(true),
        result => result,
    }
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

fn config_check(path: &Path, json: bool) -> Result<bool> {
    let result = Config::load(path);
    let mut out = io::stdout().lock();
    match (&result, json) {
        (Ok(config), true) => writeln!(
            out,
            "{}",
            serde_json::json!({ "valid": true, "apps": config.apps.len(), "rules": config.rules.len() })
        )?,
        (Err(error), true) => {
            writeln!(
                out,
                "{}",
                serde_json::json!({ "valid": false, "error": error.to_string() })
            )?;
        }
        (Ok(config), false) => {
            writeln!(
                out,
                "The configuration is valid. Applications: {}, rules: {}.",
                config.apps.len(),
                config.rules.len()
            )?;
            if !config.detects_attacks(None) {
                writeln!(
                    out,
                    "! No attack detectors are active. See the rules section of the example configuration."
                )?;
            }
        }
        (Err(error), false) => writeln!(io::stderr(), "{error}")?,
    }
    Ok(result.is_ok())
}

fn status(server: &Server) -> Result<()> {
    let health = ask(server, async |client| client.health().await)?;
    print(server, &health, |out| {
        writeln!(out, "● Online")?;
        writeln!(out, "Version       {}", health.version)?;
        writeln!(out, "Applications  {}", health.apps)?;
        writeln!(out, "Uptime        {} seconds", health.uptime_seconds)
    })
}

fn reload(server: &Server) -> Result<()> {
    let reloaded = ask(server, async |client| client.reload().await)
        .context("the new configuration was not used, the old one is still active")?;
    print(server, &reloaded, |out| {
        writeln!(
            out,
            "Configuration reloaded. Applications: {}.",
            reloaded.apps
        )?;
        reloaded
            .warnings
            .iter()
            .try_for_each(|warning| writeln!(out, "Warning: {warning}"))
    })
}

fn ask<T>(
    server: &Server,
    request: impl AsyncFnOnce(Client<'_>) -> Result<T, ClientError>,
) -> Result<T> {
    run(server, async |client| Ok(request(client).await?))
}

fn run<T>(server: &Server, work: impl AsyncFnOnce(Client<'_>) -> Result<T>) -> Result<T> {
    let target = server.place.target()?;
    let result = wait(work(Client::new(&target, "cli")))?;
    result.map_err(|error| connect::advise(error, &target))
}

fn wait<T>(work: impl Future<Output = T>) -> Result<T> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(runtime.block_on(work))
}

fn print(
    server: &Server,
    answer: &impl Serialize,
    text: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<()> {
    let mut out = io::stdout().lock();
    if server.json {
        writeln!(out, "{}", serde_json::to_string(answer)?)?;
    } else {
        let mut buffer = Vec::new();
        text(&mut buffer)?;
        write!(out, "{}", printable(&buffer))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
