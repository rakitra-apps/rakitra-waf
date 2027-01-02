// SPDX-License-Identifier: AGPL-3.0-only
//! Links with which someone without an account can watch the traffic.

use sqlx::Row;
use sqlx::any::AnyRow;

use super::{Result, Store, list, now, parse, small};

/// Watching should not write to the database every second.
const SEEN: i64 = 60 * 1000;

#[derive(Debug, Clone, Default)]
pub(crate) struct StoredShare {
    pub id: String,
    pub hash: String,
    pub creator: i64,
    pub apps: Vec<String>,
    pub addresses: String,
    pub hours: u32,
    pub created: i64,
    pub expires: i64,
    pub device: Option<String>,
    pub device_name: Option<String>,
    pub device_address: Option<String>,
    pub seen: Option<i64>,
}

impl Store {
    pub(crate) async fn shares(&self) -> Result<Vec<StoredShare>> {
        let rows = sqlx::query("SELECT * FROM shares ORDER BY created, id")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(share).collect()
    }

    pub(crate) async fn share(&self, hash: &str) -> Result<Option<StoredShare>> {
        let row = sqlx::query("SELECT * FROM shares WHERE hash = $1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(share).transpose()
    }

    pub(crate) async fn add_share(&self, new: &StoredShare) -> Result<()> {
        sqlx::query(
            "INSERT INTO shares (id, hash, creator, apps, addresses, hours, created, expires)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&new.id)
        .bind(&new.hash)
        .bind(new.creator)
        .bind(list(&new.apps))
        .bind(&new.addresses)
        .bind(i64::from(new.hours))
        .bind(new.created)
        .bind(new.expires)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns `false` when a device already uses it, also when both ask at the same time.
    pub(crate) async fn claim_share(
        &self,
        id: &str,
        device: &str,
        name: &str,
        address: &str,
    ) -> Result<bool> {
        let changed = sqlx::query(
            "UPDATE shares SET device = $1, device_name = $2, device_address = $3, seen = $4
             WHERE id = $5 AND device IS NULL",
        )
        .bind(device)
        .bind(name)
        .bind(address)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub(crate) async fn share_seen(&self, share: &StoredShare, address: &str) -> Result<()> {
        let recent = share.seen.is_some_and(|seen| now() - seen < SEEN);
        if recent && share.device_address.as_deref() == Some(address) {
            return Ok(());
        }
        sqlx::query(
            "UPDATE shares SET seen = $1, device_address = $2 WHERE id = $3 AND device = $4",
        )
        .bind(now())
        .bind(address)
        .bind(&share.id)
        .bind(share.device.as_deref())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Returns whether there is such a link.
    pub(crate) async fn release_share(&self, id: &str) -> Result<bool> {
        let changed = sqlx::query(
            "UPDATE shares SET device = NULL, device_name = NULL, device_address = NULL,
                 seen = NULL
             WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(changed.rows_affected() == 1)
    }

    /// Returns `false` when it was withdrawn or given to another device in the meantime.
    pub(crate) async fn renew_share(&self, share: &StoredShare, expires: i64) -> Result<bool> {
        let changed = sqlx::query("UPDATE shares SET expires = $1 WHERE id = $2 AND device = $3")
            .bind(expires)
            .bind(&share.id)
            .bind(share.device.as_deref())
            .execute(&self.pool)
            .await?;
        Ok(changed.rows_affected() == 1)
    }

    pub(crate) async fn delete_share(&self, id: &str) -> Result<bool> {
        let deleted = sqlx::query("DELETE FROM shares WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(deleted.rows_affected() == 1)
    }
}

fn share(row: &AnyRow) -> Result<StoredShare> {
    Ok(StoredShare {
        id: row.try_get("id")?,
        hash: row.try_get("hash")?,
        creator: row.try_get("creator")?,
        apps: parse(row, "apps")?,
        addresses: row.try_get("addresses")?,
        hours: small(row.try_get("hours")?).unwrap_or(1),
        created: row.try_get("created")?,
        expires: row.try_get("expires")?,
        device: row.try_get("device")?,
        device_name: row.try_get("device_name")?,
        device_address: row.try_get("device_address")?,
        seen: row.try_get("seen")?,
    })
}
