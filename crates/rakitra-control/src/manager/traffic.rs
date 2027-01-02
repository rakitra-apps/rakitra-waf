// SPDX-License-Identifier: AGPL-3.0-only
//! Showing requests while they happen.

use rakitra_client::{LiveChange, LiveSettings, LiveTraffic, Plan};
use rakitra_rules::{LiveTrafficConfig, edit_live_traffic};

use super::{Manager, Outcome, Target, running};

impl Manager {
    pub(crate) fn traffic(&self, after: Option<i64>, chosen: impl Fn(&str) -> bool) -> LiveTraffic {
        self.recorder.traffic(after, chosen)
    }

    pub(crate) async fn live_settings(&self) -> LiveSettings {
        let config = self.active.lock().await.config.live_traffic;
        LiveSettings {
            enabled: config.enabled,
            sharing: config.sharing,
            max_links: config.max_links,
        }
    }

    /// Where other computers can open the panel.
    pub(crate) async fn panel_urls(&self) -> Vec<String> {
        if !self.active.lock().await.config.admin.web_ui {
            return Vec::new();
        }
        let remote = self.remote_access().await;
        let vpn = self.vpn_access().await.open;
        let remote = remote.into_iter().flat_map(|remote| remote.urls);
        remote.chain(vpn.map(|vpn| vpn.url)).collect()
    }

    pub(crate) async fn set_live(&self, change: &LiveChange, actor: &str) -> Outcome<Plan> {
        let mut active = self.active.lock().await;
        let store = self.store()?;
        let wanted = &change.settings;
        let config = LiveTrafficConfig {
            enabled: wanted.enabled,
            sharing: wanted.sharing,
            max_links: wanted.max_links,
        };
        let yaml = edit_live_traffic(&active.yaml, &config)?;
        let all = store.exceptions().await?;
        let target = Target {
            yaml: &yaml,
            exceptions: running(&all),
            note: "changed live traffic settings",
            actor,
        };
        let (dry_run, accept) = (change.dry_run, change.accept_loosening);
        self.change(&mut active, store, all, target, dry_run, accept)
            .await
    }
}
