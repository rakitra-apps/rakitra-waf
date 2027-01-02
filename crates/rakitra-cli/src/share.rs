// SPDX-License-Identifier: AGPL-3.0-only
//! `share`: a link to the live traffic. The panel shows the traffic and manages the links.

use std::io::{self, IsTerminal};

use anyhow::{Result, bail};
use clap::{Args, ValueEnum};
use rakitra_client::text::{date, hours};
use rakitra_client::{NewShare, ShareAddresses};

use crate::accounts::question;
use crate::{Server, ask, print};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Addresses {
    /// Not at all
    Hidden,
    /// Only the network, e.g. 203.0.113.x
    Masked,
    Full,
}

#[derive(Debug, Args)]
pub struct ShareArgs {
    /// How long it works, e.g. 24h. At most 7d
    #[arg(long = "for", value_name = "TIME", value_parser = hours, default_value = "24h")]
    hours: u32,
    /// How the IP addresses of visitors are shown
    #[arg(long, value_enum, default_value = "masked")]
    addresses: Addresses,
    /// Limit to this application. May be repeated
    #[arg(long)]
    app: Vec<String>,
    /// Admin whose authenticator app the code is from. Only needed on the server itself
    #[arg(long = "as", value_name = "EMAIL")]
    email: Option<String>,
    /// Code from the authenticator app. You are asked if it is not given
    #[arg(long)]
    code: Option<String>,
    #[command(flatten)]
    server: Server,
}

pub fn share(arguments: &ShareArgs) -> Result<bool> {
    let server = &arguments.server;
    let code = match &arguments.code {
        Some(code) => code.clone(),
        None if io::stdin().is_terminal() => question("6-digit code")?,
        None => bail!("give the code of the authenticator app with --code"),
    };
    let new = NewShare {
        apps: arguments.app.clone(),
        addresses: match arguments.addresses {
            Addresses::Hidden => ShareAddresses::Hidden,
            Addresses::Masked => ShareAddresses::Masked,
            Addresses::Full => ShareAddresses::Full,
        },
        hours: arguments.hours,
        code,
        email: arguments.email.clone(),
    };
    let created = ask(server, async |client| client.add_share(&new).await)?;
    print(server, &created, |out| {
        writeln!(out, "Save this link now, it will not be shown again:")?;
        let address = created.urls.first().map_or("", String::as_str);
        writeln!(out, "\n  {address}{}\n", created.path)?;
        if address.is_empty() {
            writeln!(
                out,
                "Put the address of the panel in front. It can only be opened on this server, so \
                 the link does not work for others yet. See: rakitra-waf panel"
            )?;
        }
        writeln!(
            out,
            "It works until {}, on the first device that uses it.",
            date(created.share.expires)
        )
    })?;
    Ok(true)
}
