// SPDX-License-Identifier: AGPL-3.0-only
//! The first account, users, API tokens and the audit log.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use rakitra_client::{
    ApiToken, AuditEntry, AuditQuery, Authenticator, Client, Confirmation, Done, Enrolled,
    Enrollment, Invited, NewInvitation, NewToken, RoleChange, User,
};

use rakitra_client::text::localize;

use crate::manage::{date, hours, one_line, output_file, saved};
use crate::{Server, ask, print, run};

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Only create a setup token, then continue in the web panel
    #[arg(long, conflicts_with = "token")]
    web: bool,
    /// Continue an invitation from `user invite` or `user reset` in this terminal
    #[arg(long)]
    token: Option<String>,
    #[command(flatten)]
    server: Server,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RoleName {
    /// Read only
    Viewer,
    /// Manages events and exceptions
    Operator,
    /// Everything, including configuration, users, and tokens
    Admin,
}

impl RoleName {
    fn text(self) -> String {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
        .into()
    }
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Show users
    List {
        #[command(flatten)]
        server: Server,
    },
    /// Create an invitation token. The person chooses their own password and MFA
    Invite {
        email: String,
        #[arg(long)]
        role: RoleName,
        /// Only this application. May be repeated. All applications without it
        #[arg(long)]
        app: Vec<String>,
        #[command(flatten)]
        server: Server,
    },
    /// Change a role, and which applications someone may use
    Role {
        email: String,
        role: RoleName,
        /// Only this application. May be repeated. Without it, the applications stay the same
        #[arg(long, conflicts_with = "all_apps")]
        app: Vec<String>,
        /// All applications, also those that are added later
        #[arg(long)]
        all_apps: bool,
        #[command(flatten)]
        server: Server,
    },
    /// Revoke the password, MFA, and sessions, then create a token to choose new ones
    Reset {
        email: String,
        #[command(flatten)]
        server: Server,
    },
    /// End all sessions and refuse sign-in
    Disable {
        email: String,
        #[command(flatten)]
        server: Server,
    },
    /// Allow sign-in again
    Enable {
        email: String,
        #[command(flatten)]
        server: Server,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Show API tokens
    List {
        /// Include expired and revoked ones
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        server: Server,
    },
    /// Create a token for a program. It is shown only once
    Add {
        name: String,
        /// Permission, e.g. events:read. May be repeated
        #[arg(long, required = true)]
        scope: Vec<String>,
        /// Limit to this application. May be repeated
        #[arg(long)]
        app: Vec<String>,
        /// How long it lasts, e.g. 90d
        #[arg(long, value_parser = hours)]
        expires: u32,
        #[command(flatten)]
        server: Server,
    },
    /// Revoke a token now
    Revoke {
        id: i64,
        #[command(flatten)]
        server: Server,
    },
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[arg(long)]
    actor: Option<String>,
    /// Start of the action name, e.g. config or user.invite
    #[arg(long)]
    action: Option<String>,
    /// Time range, e.g. 12h or 7d
    #[arg(long, value_parser = hours)]
    since: Option<u32>,
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// Save all matching entries as JSON Lines to a new file, or - for stdout
    #[arg(long, conflicts_with = "limit")]
    export: Option<PathBuf>,
    #[command(flatten)]
    server: Server,
}

pub fn init(arguments: &InitArgs) -> Result<bool> {
    let server = &arguments.server;
    if arguments.web {
        let invited = ask(server, invite_first)?;
        print(server, &invited, |out| {
            writeln!(
                out,
                "Open the /setup page of the web panel and enter this token:"
            )?;
            describe_invited(out, &invited)
        })?;
        return Ok(true);
    }
    if !io::stdin().is_terminal() {
        bail!("this command asks questions in a terminal. Without one, use --web");
    }
    run(server, async |client| {
        let token = match &arguments.token {
            Some(token) => token.clone(),
            None => {
                if !client.setup().await?.needed {
                    bail!(
                        "an account already exists. Add others with `rakitra-waf user invite`, \
                         or recover an account with `rakitra-waf user reset`"
                    );
                }
                invite_first(client).await?.token
            }
        };
        create(&client, token).await
    })?;
    Ok(true)
}

async fn invite_first(client: Client<'_>) -> Result<Invited, rakitra_client::ClientError> {
    client.invite(&NewInvitation::default()).await
}

async fn create(client: &Client<'_>, token: String) -> Result<()> {
    let known = client.open_invitation(&token).await?;
    println!("Creating an account: {}.", known.role);
    let mut account = Enrollment {
        token: token.clone(),
        name: match known.name {
            Some(name) => name,
            None => question("Name")?,
        },
        email: match known.email {
            Some(email) => {
                println!("Email: {email}");
                email
            }
            None => question("Email")?,
        },
        password: String::new(),
    };
    let authenticator = loop {
        account.password = rpassword::prompt_password("Password (at least 12 characters): ")?;
        if rpassword::prompt_password("Repeat password: ")? != account.password {
            println!("They do not match, try again.");
            continue;
        }
        match client.enroll(&account).await {
            Ok(authenticator) => break authenticator,
            Err(rakitra_client::ClientError::Refused(reason)) => {
                println!("Refused: {reason}.");
                // The address may be the problem, unless the invitation chose it.
                if reason.contains("email") && reason.contains("valid") {
                    account.email = question("Email")?;
                }
            }
            Err(error) => return Err(error.into()),
        }
    };
    show(&authenticator)?;
    let enrolled = loop {
        let code = question("6-digit code from your authenticator app")?;
        let confirmation = Confirmation {
            token: token.clone(),
            code,
        };
        match client.confirm(&confirmation).await {
            Ok(enrolled) => break enrolled,
            Err(rakitra_client::ClientError::Refused(reason)) => println!("Refused: {reason}."),
            Err(error) => return Err(error.into()),
        }
    };
    finish(&enrolled)
}

fn show(authenticator: &Authenticator) -> Result<()> {
    // Without a terminal there is no window to fit in.
    let window = crossterm::terminal::size().unwrap_or((80, 24));
    match qr_code(&authenticator.qr, (window.0.into(), window.1.into())) {
        Some(code) => println!("\nScan this with your authenticator app:\n\n{code}"),
        None => println!("\nThis window is too narrow for the QR code."),
    }
    println!("Or type this key: {}\n", authenticator.secret);
    Ok(())
}

fn finish(enrolled: &Enrolled) -> Result<()> {
    println!("\nAccount {} is ready.", enrolled.email);
    println!("Save these recovery codes. Each one works once if you lose your phone,");
    println!("and they will not be shown again:\n");
    for code in &enrolled.recovery_codes {
        println!("  {code}");
    }
    Ok(())
}

pub(crate) fn question(text: &str) -> Result<String> {
    loop {
        print!("{text}: ");
        io::stdout().flush()?;
        let mut answer = String::new();
        if io::stdin().read_line(&mut answer)? == 0 {
            bail!("cancelled");
        }
        if !answer.trim().is_empty() {
            return Ok(answer.trim().to_owned());
        }
    }
}

/// The empty border that scanners need, in squares.
const BORDER: usize = 4;

/// The code in the size that fits the window, or `None` when it is too narrow for any.
fn qr_code(rows: &[String], (width, height): (usize, usize)) -> Option<String> {
    let size = rows.len() + 2 * BORDER;
    // The question that follows needs a few lines too.
    if width >= 2 * size && height >= size + 6 {
        Some(large_code(rows))
    } else if width >= size {
        Some(small_code(rows))
    } else {
        None
    }
}

/// Whether a square is dark, with the border around the code.
fn is_dark(rows: &[String], row: usize, column: usize) -> bool {
    let square = || {
        let row = rows.get(row.checked_sub(BORDER)?)?;
        row.as_bytes().get(column.checked_sub(BORDER)?)
    };
    square() == Some(&b'1')
}

/// These two are the same in every color scheme, unlike the 16 basic colors.
fn color(dark: bool) -> u8 {
    if dark { 16 } else { 231 }
}

/// Two spaces for each square. There is no character that a font could draw with gaps.
fn large_code(rows: &[String]) -> String {
    let size = rows.len() + 2 * BORDER;
    let mut text = String::new();
    for row in 0..size {
        for column in 0..size {
            let back = color(is_dark(rows, row, column));
            text.push_str(&format!("\u{1b}[48;5;{back}m  "));
        }
        text.push_str("\u{1b}[0m\n");
    }
    text
}

/// Two rows per line. Only where they differ is a character drawn.
fn small_code(rows: &[String]) -> String {
    let size = rows.len() + 2 * BORDER;
    let mut text = String::new();
    for row in (0..size).step_by(2) {
        for column in 0..size {
            let (upper, lower) = (is_dark(rows, row, column), is_dark(rows, row + 1, column));
            let (back, front) = (color(upper), color(lower));
            let shown = if upper == lower { ' ' } else { '▄' };
            text.push_str(&format!("\u{1b}[48;5;{back};38;5;{front}m{shown}"));
        }
        text.push_str("\u{1b}[0m\n");
    }
    text
}

fn describe_invited(out: &mut dyn Write, invited: &Invited) -> io::Result<()> {
    writeln!(out, "\n  {}\n", invited.token)?;
    writeln!(
        out,
        "Can be used once, until {}. Do not send it over a public channel.",
        date(invited.expires)
    )
}

/// Changes a user that is named by their address.
async fn find(client: &Client<'_>, email: &str) -> Result<i64> {
    let users = client.users().await?;
    let found = users
        .iter()
        .find(|user| user.email.eq_ignore_ascii_case(email.trim()));
    match found {
        Some(user) => Ok(user.id),
        None => bail!("there is no user {email}"),
    }
}

pub fn users(command: &UserCommand) -> Result<bool> {
    let (server, done): (_, Done) = match command {
        UserCommand::List { server } => {
            let users = ask(server, async |client| client.users().await)?;
            print(server, &users, |out| {
                if users.is_empty() {
                    writeln!(out, "No accounts yet. Run `rakitra-waf init`.")?;
                }
                users.iter().try_for_each(|user| describe_user(out, user))
            })?;
            return Ok(true);
        }
        UserCommand::Invite {
            email,
            role,
            app,
            server,
        } => {
            let new = NewInvitation {
                email: Some(email.clone()),
                name: None,
                role: role.text(),
                apps: app.clone(),
            };
            let invited = run(server, async |client| {
                if client.setup().await?.needed {
                    bail!("create the first admin with `rakitra-waf init` first");
                }
                Ok(client.invite(&new).await?)
            })?;
            return show_invited(server, email, &invited);
        }
        UserCommand::Reset { email, server } => {
            let invited = run(server, async |client| {
                let id = find(&client, email).await?;
                Ok(client.reset_user(id).await?)
            })?;
            return show_invited(server, email, &invited);
        }
        UserCommand::Role {
            email,
            role,
            app,
            all_apps,
            server,
        } => {
            let role = RoleChange {
                role: role.text(),
                apps: (*all_apps || !app.is_empty()).then(|| app.clone()),
            };
            let done = run(server, async |client| {
                let id = find(&client, email).await?;
                Ok(client.set_role(id, &role).await?)
            })?;
            (server, done)
        }
        UserCommand::Disable { email, server } => (server, set_disabled(server, email, true)?),
        UserCommand::Enable { email, server } => (server, set_disabled(server, email, false)?),
    };
    print(server, &done, |out| {
        writeln!(out, "{}", localize(&done.message))
    })?;
    Ok(true)
}

fn set_disabled(server: &Server, email: &str, disabled: bool) -> Result<Done> {
    run(server, async |client| {
        let id = find(&client, email).await?;
        Ok(client.set_disabled(id, disabled).await?)
    })
}

fn show_invited(server: &Server, email: &str, invited: &Invited) -> Result<bool> {
    print(server, invited, |out| {
        writeln!(
            out,
            "Give this token to {email}, for the /setup page of the web panel:"
        )?;
        describe_invited(out, invited)
    })?;
    Ok(true)
}

fn describe_user(out: &mut dyn Write, user: &User) -> io::Result<()> {
    let state = match user.state.as_str() {
        "active" => "● active",
        "reset" => "◐ waiting for a new password",
        _ => "○ disabled",
    };
    writeln!(
        out,
        "{}  {state}  {}  {}",
        user.email,
        user.role,
        one_line(&user.name)
    )?;
    writeln!(out, "  applications: {}", apps_text(&user.apps))?;
    let login = user.last_login.map_or_else(|| "never".into(), date);
    writeln!(
        out,
        "  last sign-in {login}, sessions: {}, recovery codes: {}",
        user.sessions, user.recovery_codes
    )
}

fn apps_text(apps: &[String]) -> String {
    match apps {
        [] => "all".into(),
        some => some.join(", "),
    }
}

pub fn tokens(command: &TokenCommand) -> Result<bool> {
    match command {
        TokenCommand::List { all, server } => {
            let mut tokens = ask(server, async |client| client.tokens().await)?;
            tokens.retain(|token| *all || token.state == "active");
            print(server, &tokens, |out| {
                if tokens.is_empty() {
                    writeln!(out, "No tokens.")?;
                }
                tokens
                    .iter()
                    .try_for_each(|token| describe_token(out, token))
            })?;
        }
        TokenCommand::Add {
            name,
            scope,
            app,
            expires,
            server,
        } => {
            let new = NewToken {
                name: name.clone(),
                scopes: scope.clone(),
                apps: app.clone(),
                expires_days: expires.div_ceil(24),
            };
            let created = ask(server, async |client| client.add_token(&new).await)?;
            print(server, &created, |out| {
                writeln!(out, "Save this token now, it will not be shown again:")?;
                writeln!(out, "\n  {}\n", created.token)?;
                describe_token(out, &created.details)
            })?;
        }
        TokenCommand::Revoke { id, server } => {
            let done = ask(server, async |client| client.revoke_token(*id).await)?;
            print(server, &done, |out| {
                writeln!(out, "{}", localize(&done.message))
            })?;
        }
    }
    Ok(true)
}

fn describe_token(out: &mut dyn Write, token: &ApiToken) -> io::Result<()> {
    let state = match token.state.as_str() {
        "active" => "● active",
        "revoked" => "○ revoked",
        _ => "○ expired",
    };
    writeln!(out, "{}  {state}  {}", token.id, one_line(&token.name))?;
    let apps = apps_text(&token.apps);
    writeln!(out, "  permissions   {}", token.scopes.join(", "))?;
    writeln!(out, "  applications  {apps}")?;
    writeln!(
        out,
        "  valid         until {}, created by {}, last used {}",
        date(token.expires),
        token.creator,
        token.last_used.map_or_else(|| "never".into(), date)
    )
}

pub fn audit(arguments: &AuditArgs) -> Result<bool> {
    let query = AuditQuery {
        actor: arguments.actor.clone(),
        action: arguments.action.clone(),
        since_hours: arguments.since,
        before: None,
        limit: Some(arguments.limit),
    };
    if let Some(output) = &arguments.export {
        let mut file = output_file(output)?;
        let written = ask(&arguments.server, async |client| {
            let take = |bytes: &[u8]| file.write_all(bytes);
            client.export_audit(&query, take).await
        });
        saved(&arguments.server, output, written, "Entries")?;
        return Ok(true);
    }
    let entries = ask(&arguments.server, async |client| client.audit(&query).await)?;
    print(&arguments.server, &entries, |out| {
        if entries.is_empty() {
            writeln!(out, "No entries.")?;
        }
        entries
            .iter()
            .try_for_each(|entry| describe_entry(out, entry))
    })?;
    Ok(true)
}

fn describe_entry(out: &mut dyn Write, entry: &AuditEntry) -> io::Result<()> {
    let result = match entry.result.as_str() {
        "ok" => "✓ succeeded",
        "denied" => "⊘ not permitted",
        _ => "✕ refused",
    };
    writeln!(
        out,
        "{}  {result}  {}  {}",
        date(entry.time),
        entry.action,
        one_line(&entry.object)
    )?;
    write!(
        out,
        "  by {} via {} from {}",
        one_line(&entry.actor),
        entry.interface,
        entry.address
    )?;
    if !entry.detail.is_empty() {
        write!(out, ": {}", one_line(&entry.detail))?;
    }
    writeln!(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads the squares back from the colors, as a camera would.
    fn seen(drawn: &str, large: bool) -> Vec<String> {
        let mut rows = Vec::new();
        for line in drawn.lines() {
            let (mut upper, mut lower) = (String::new(), String::new());
            for cell in line.trim_end_matches("\u{1b}[0m").split("\u{1b}[").skip(1) {
                let (colors, shown) = cell.split_once('m').unwrap();
                let mut colors = colors.split(';').skip(2).step_by(3);
                let dark = |color: &str| if color == "16" { '1' } else { '0' };
                let back = dark(colors.next().unwrap());
                upper.push(back);
                lower.push(match (large, shown) {
                    (false, "▄") => dark(colors.next().unwrap()),
                    (false, " ") | (true, "  ") => back,
                    _ => panic!("{shown:?}"),
                });
            }
            rows.push(upper);
            if !large {
                rows.push(lower);
            }
        }
        rows
    }

    #[test]
    fn draws_every_square_in_both_sizes() {
        let code = ["101", "110", "001"].map(String::from);
        for (window, large) in [((22, 17), true), ((21, 17), false), ((22, 16), false)] {
            let rows = seen(&qr_code(&code, window).unwrap(), large);
            assert!(rows.len() >= 11 && rows.iter().all(|row| row.len() == 11));
            for (index, row) in rows.iter().enumerate() {
                let inside = index.checked_sub(BORDER).and_then(|index| code.get(index));
                let wanted = inside.map_or("0".repeat(11), |row| format!("0000{row}0000"));
                assert_eq!(*row, wanted, "{window:?} {index}");
            }
        }
        assert_eq!(qr_code(&code, (10, 50)), None);
    }
}
