// SPDX-License-Identifier: AGPL-3.0-only
//! Asks DNS for the name servers of a domain. The system only looks up addresses.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(2);
const NS: u16 = 2;

/// The name servers that the internet asks, in lower case. Empty when there are none, and absent
/// when nobody answered.
pub(super) async fn name_servers(domain: &str) -> Option<Vec<String>> {
    let config = tokio::fs::read_to_string("/etc/resolv.conf").await.ok()?;
    for server in servers(&config) {
        if let Ok(Some(found)) = timeout(PATIENCE, ask(server, domain)).await {
            return Some(found);
        }
    }
    None
}

fn servers(config: &str) -> Vec<SocketAddr> {
    let addresses = config.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let address = (words.next() == Some("nameserver")).then(|| words.next())??;
        address.parse::<IpAddr>().ok()
    });
    addresses.map(|ip| (ip, 53).into()).take(3).collect()
}

async fn ask(server: SocketAddr, domain: &str) -> Option<Vec<String>> {
    let from = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(from).await.ok()?;
    // Only answers of this server arrive then.
    socket.connect(server).await.ok()?;
    let mut id = [0; 2];
    getrandom::fill(&mut id).ok()?;
    socket.send(&question(id, domain)?).await.ok()?;
    let mut buffer = [0; 4096];
    loop {
        let length = socket.recv(&mut buffer).await.ok()?;
        let answer = &buffer[..length];
        if answer.get(..2) == Some(&id) {
            return read(answer);
        }
    }
}

fn question(id: [u8; 2], domain: &str) -> Option<Vec<u8>> {
    // One question that wants recursion.
    let mut out = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in domain.split('.') {
        let length = u8::try_from(label.len()).ok();
        out.push(length.filter(|length| (1..64).contains(length))?);
        out.extend(label.bytes());
    }
    out.extend([0, 0, NS as u8, 0, 1]);
    Some(out)
}

fn read(answer: &[u8]) -> Option<Vec<String>> {
    let pair = |at: usize| Some(u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?]));
    match pair(2)? & 15 {
        0 => {}
        // There is no such domain.
        3 => return Some(Vec::new()),
        _ => return None,
    }
    let (questions, answers) = (pair(4)?, pair(6)?);
    let mut at = 12;
    for _ in 0..questions {
        at = name(answer, at)?.1 + 4;
    }
    let mut found = Vec::new();
    for _ in 0..answers {
        at = name(answer, at)?.1;
        let (kind, length) = (pair(at)?, pair(at + 8)?);
        at += 10;
        if kind == NS {
            found.push(name(answer, at)?.0.to_ascii_lowercase());
        }
        at += usize::from(length);
    }
    Some(found)
}

/// A name, and where the bytes after it begin. Names may lead back to an earlier part.
fn name(answer: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let (mut at, mut end) = (start, None);
    // More would be a circle.
    for _ in 0..128 {
        let length = *answer.get(at)?;
        match length {
            0 => return Some((labels.join("."), end.unwrap_or(at + 1))),
            192.. => {
                let low = *answer.get(at + 1)?;
                end = end.or(Some(at + 2));
                at = usize::from(u16::from_be_bytes([length & 63, low]));
            }
            _ => {
                let label = answer.get(at + 1..at + 1 + usize::from(length))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + usize::from(length);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(code: u8, records: u8) -> Vec<u8> {
        let mut out = question([7, 7], "shop.test").unwrap();
        (out[3], out[7]) = (code, records);
        for label in ["ns1", "ns2"].iter().take(records.into()) {
            // The name of the question, NS, IN, a TTL, and a name that ends like the question.
            out.extend([192, 12, 0, 2, 0, 1, 0, 0, 0, 9, 0, 6, 3]);
            out.extend(label.to_uppercase().bytes());
            out.extend([192, 12]);
        }
        out
    }

    #[test]
    fn reads_answers() {
        let found = read(&answer(0, 2));
        assert_eq!(found.unwrap(), ["ns1.shop.test", "ns2.shop.test"]);
        assert_eq!(read(&answer(3, 0)), Some(Vec::new()));
        assert_eq!(read(&answer(2, 0)), None);
        let whole = answer(0, 2);
        for length in 0..whole.len() {
            assert_eq!(read(&whole[..length]), None, "{length} bytes");
        }
        // A name that leads to itself.
        assert_eq!(name(&[192, 0], 0), None);
    }

    #[test]
    fn finds_the_servers_to_ask() {
        let config = "# nameserver 192.0.2.9\nsearch lan\nnameserver 192.0.2.1\nnameserver x\n";
        assert_eq!(servers(config), ["192.0.2.1:53".parse().unwrap()]);
        assert_eq!(question([0, 0], "a..b"), None);
    }
}
