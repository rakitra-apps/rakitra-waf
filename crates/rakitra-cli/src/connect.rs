// SPDX-License-Identifier: AGPL-3.0-only
//! Which server a command is for, and logging in to one on another computer.

use std::io::{self, IsTerminal};
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use clap::Args;
use rakitra_client::{
    Client, ClientError, Credential, Login, Remote, Servers, Target, Url, Verification,
};

use crate::accounts::question;
use crate::{DEFAULT_SOCKET, wait};

/// A flag wins over the environment, so that `--socket` always means this computer.
#[derive(Debug, Args)]
pub struct Place {
    /// Unix socket on this server [env: RAKITRA_WAF_SOCKET] [default: /run/rakitra-waf/admin.sock]
    #[arg(long, conflicts_with = "server")]
    socket: Option<PathBuf>,
    /// A server on another computer, e.g. https://waf.example.com [env: RAKITRA_WAF_SERVER].
    /// Sign in first with `login`, or set RAKITRA_WAF_TOKEN
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// Trust only a certificate with this SHA-256 fingerprint [env: RAKITRA_WAF_FINGERPRINT]
    #[arg(long, value_name = "SHA256", conflicts_with = "socket")]
    fingerprint: Option<String>,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Server address, e.g. https://waf.example.com
    server: String,
    /// SHA-256 fingerprint of its certificate, from `rakitra-waf doctor` on the server
    #[arg(long, value_name = "SHA256")]
    fingerprint: Option<String>,
}

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

impl Place {
    pub(crate) fn target(&self) -> Result<Target> {
        if let Some(socket) = &self.socket {
            return Ok(Target::Local(socket.clone()));
        }
        let server = self.server.clone();
        let Some(server) = server.or_else(|| environment("RAKITRA_WAF_SERVER")) else {
            let socket = environment("RAKITRA_WAF_SOCKET");
            return Ok(Target::Local(
                socket.unwrap_or_else(|| DEFAULT_SOCKET.into()).into(),
            ));
        };
        let url = Url::parse(&server).map_err(anyhow::Error::msg)?;
        let fingerprint = self.fingerprint.clone();
        let fingerprint = fingerprint.or_else(|| environment("RAKITRA_WAF_FINGERPRINT"));
        // Programs with a token do not need a home directory.
        let token = environment("RAKITRA_WAF_TOKEN");
        let mut remote = match Servers::open() {
            Ok(servers) => servers.remote(url, fingerprint.as_deref()),
            Err(_) if token.is_some() => Remote::new(url, fingerprint.as_deref()),
            Err(error) => return Err(error.into()),
        }
        .map_err(anyhow::Error::msg)?;
        if let Some(token) = token {
            remote.credential = Credential::Token(token);
        }
        Ok(Target::Remote(Box::new(remote)))
    }
}

/// For the TUI. Asks about an unknown certificate while there is still an ordinary terminal.
pub fn open(place: &Place) -> Result<Target> {
    match place.target()? {
        Target::Remote(remote) if io::stdin().is_terminal() => {
            let remote = wait(trusted(*remote))??;
            Ok(Target::Remote(Box::new(remote)))
        }
        target => Ok(target),
    }
}

/// Says what to do about an error.
pub(crate) fn advise(error: anyhow::Error, target: &Target) -> anyhow::Error {
    let Some(remote) = target.remote() else {
        return error;
    };
    let url = &remote.url;
    match error.downcast_ref::<ClientError>() {
        Some(ClientError::Unauthenticated(_))
            if matches!(remote.credential, Credential::Token(_)) =>
        {
            anyhow!("the token in RAKITRA_WAF_TOKEN is not valid, was revoked, or has expired")
        }
        Some(ClientError::Unauthenticated(reason)) => {
            anyhow!("{reason}. Run `rakitra-waf login {url}`")
        }
        Some(ClientError::Untrusted { .. }) => anyhow!(
            "{error}. Compare with the output of `rakitra-waf doctor` on the server, then run \
             `rakitra-waf login {url} --fingerprint FINGERPRINT`"
        ),
        _ => error,
    }
}

/// Asks once whether an unknown certificate is the right one. One that changed is refused.
async fn trusted(remote: Remote) -> Result<Remote> {
    let known = remote.fingerprint().is_some();
    let target = Target::Remote(Box::new(remote.clone()));
    let health = Client::new(&target, "cli").health().await;
    let (reason, fingerprint) = match health {
        Err(ClientError::Untrusted {
            reason,
            fingerprint,
            ..
        }) if !known => (reason, fingerprint),
        Err(ClientError::Untrusted { fingerprint, .. }) => bail!(
            "the certificate of {} has changed. Its fingerprint is now {fingerprint}. If the server's \
             admin really replaced it, run `rakitra-waf login {} --fingerprint FINGERPRINT`. If not, \
             someone may be intercepting this connection",
            remote.url,
            remote.url
        ),
        Err(error) => return Err(error.into()),
        Ok(_) => return Ok(remote),
    };
    println!(
        "The certificate of {} is not known yet: {reason}.",
        remote.url
    );
    println!("SHA-256 fingerprint:\n\n  {fingerprint}\n");
    println!("Compare it with the output of `rakitra-waf doctor` on the server.");
    if question("Exactly the same? Type yes to trust it")? != "yes" {
        bail!("cancelled, nothing was sent");
    }
    let mut pinned =
        Remote::new(remote.url.clone(), Some(&fingerprint)).map_err(anyhow::Error::msg)?;
    pinned.credential = remote.credential;
    Servers::open()?.change(&remote.url, |known| known.fingerprint = Some(fingerprint))?;
    Ok(pinned)
}

pub(crate) fn login(arguments: &LoginArgs) -> Result<bool> {
    let url = Url::parse(&arguments.server).map_err(anyhow::Error::msg)?;
    let servers = Servers::open()?;
    let remote = servers.remote(url.clone(), arguments.fingerprint.as_deref());
    let mut remote = remote.map_err(anyhow::Error::msg)?;
    remote.credential = Credential::None;
    if !io::stdin().is_terminal() {
        bail!("login asks questions in a terminal. For programs, use a token in RAKITRA_WAF_TOKEN");
    }
    wait(async {
        let remote = trusted(remote).await?;
        let fingerprint = remote.fingerprint().map(Into::into);
        let target = Target::Remote(Box::new(remote));
        let client = Client::new(&target, "cli");
        let ticket = loop {
            let login = Login {
                email: question("Email")?,
                password: rpassword::prompt_password("Password: ")?,
            };
            match client.login(&login).await {
                Ok(ticket) => break ticket.ticket,
                Err(ClientError::Unauthenticated(reason)) => println!("Refused: {reason}."),
                Err(error) => return Err(error.into()),
            }
        };
        let session = loop {
            let verification = Verification {
                ticket: ticket.clone(),
                code: question("6-digit code, or a recovery code")?,
            };
            match client.verify(&verification).await {
                Ok(session) => break session,
                Err(ClientError::Unauthenticated(reason)) if !reason.contains("start over") => {
                    println!("Refused: {reason}.");
                }
                Err(error) => return Err(error.into()),
            }
        };
        servers.change(&url, |known| {
            known.session = Some(session);
            known.fingerprint = fingerprint;
        })?;
        println!("Signed in to {url}. The session ends after 12 hours, or 1 hour of inactivity.");
        println!("Use it with --server {url}, for example: rakitra-waf status --server {url}");
        Ok(true)
    })?
}

/// Forgets the session here, also when the server cannot be reached.
pub(crate) fn logout(server: &str) -> Result<bool> {
    let url = Url::parse(server).map_err(anyhow::Error::msg)?;
    let servers = Servers::open()?;
    let remote = servers
        .remote(url.clone(), None)
        .map_err(anyhow::Error::msg)?;
    if remote.credential == Credential::None {
        println!("There is no session for {url}.");
        return Ok(true);
    }
    let target = Target::Remote(Box::new(remote));
    let ended = wait(async { Client::new(&target, "cli").logout().await })?;
    servers.change(&url, |known| known.session = None)?;
    match ended {
        Ok(_) | Err(ClientError::Unauthenticated(_)) => {
            println!("The session on {url} has ended.");
            Ok(true)
        }
        Err(error) => bail!(
            "the session was removed from this computer, but the server could not be told: {error}. \
             It will expire by itself"
        ),
    }
}
