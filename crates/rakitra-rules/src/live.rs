// SPDX-License-Identifier: AGPL-3.0-only
//! Showing requests while they happen.

use serde::{Deserialize, Serialize};

const MOST_LINKS: u32 = 50;

/// Off unless someone turns it on, because it shows addresses of visitors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LiveTrafficConfig {
    /// Keeps the last requests in memory, for the panel, the CLI and the TUI.
    pub enabled: bool,
    /// Allows links with which someone without an account can watch.
    pub sharing: bool,
    /// Links that can exist at the same time.
    pub max_links: u32,
}

impl Default for LiveTrafficConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sharing: false,
            max_links: 1,
        }
    }
}

impl LiveTrafficConfig {
    /// Whether links work.
    pub fn shares(&self) -> bool {
        self.enabled && self.sharing
    }

    pub(crate) fn problems(&self, problems: &mut Vec<String>) {
        if !(1..=MOST_LINKS).contains(&self.max_links) {
            problems.push(format!("live_traffic.max_links must be 1 to {MOST_LINKS}"));
        }
        if self.sharing && !self.enabled {
            problems.push("live_traffic.sharing needs live_traffic.enabled".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Config, LiveTrafficConfig, edit_live_traffic};

    const FILE: &str = "version: 1\nproxy: {listen: ['127.0.0.1:80']}\n# keep\n";

    #[test]
    fn is_off_until_someone_turns_it_on() {
        let config = Config::parse(FILE).unwrap().live_traffic;
        assert!(!config.enabled && !config.sharing && !config.shares());
        assert_eq!(config.max_links, 1);
    }

    #[test]
    fn refuses_what_makes_no_sense() {
        for (text, problem) in [
            ("{enabled: true, max_links: 0}", "1 to 50"),
            ("{enabled: true, max_links: 51}", "1 to 50"),
            ("{sharing: true}", "needs live_traffic.enabled"),
        ] {
            let error = Config::parse(&format!("{FILE}live_traffic: {text}\n")).unwrap_err();
            assert!(error.to_string().contains(problem), "{error}");
        }
    }

    #[test]
    fn changes_only_its_own_section() {
        let on = LiveTrafficConfig {
            enabled: true,
            sharing: true,
            max_links: 3,
        };
        let text = edit_live_traffic(FILE, &on).unwrap();
        assert!(
            text.contains("# keep") && text.contains("max_links: 3"),
            "{text}"
        );
        assert_eq!(Config::parse(&text).unwrap().live_traffic, on);
        let off = edit_live_traffic(&text, &LiveTrafficConfig::default()).unwrap();
        assert!(!off.contains("live_traffic"), "{off}");
    }
}
