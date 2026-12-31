// SPDX-License-Identifier: AGPL-3.0-only
//! For providers that keep all records of the same name and type together, with one TTL.

use async_trait::async_trait;
use rakitra_client::DnsRecord;
use serde_json::Value;

use super::{Outcome, Zone, singles, text};
use crate::manager::Refusal;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Entry {
    /// Exactly as the provider wrote it.
    pub raw: String,
    pub record: DnsRecord,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Set {
    pub name: String,
    pub kind: String,
    /// 1 is the usual one of the domain.
    pub ttl: u32,
    pub entries: Vec<Entry>,
    /// Why it can only be changed at the provider.
    pub locked: Option<String>,
    /// What only this provider needs to know.
    pub rest: Value,
    /// Changes whenever someone changes the set, at providers that have such a thing.
    pub tag: Option<String>,
}

impl Set {
    /// Adds a value as the provider wrote it.
    pub fn push(&mut self, raw: &str, zone: Option<&str>, comment: &str) {
        let mut record = text::record(self.name.clone(), &self.kind, raw, zone);
        record.id = Some(text::id(&self.kind, &self.name, raw));
        record.ttl = self.ttl;
        record.comment = comment.into();
        if self.locked.is_some() {
            record.locked.clone_from(&self.locked);
        }
        self.entries.push(Entry {
            raw: raw.into(),
            record,
        });
    }

    fn has(&self, record: &DnsRecord) -> Option<usize> {
        let same = |entry: &Entry| text::same(&entry.record, record);
        self.entries.iter().position(same)
    }
}

/// What becomes of a set. One of both is always there.
#[derive(Debug, PartialEq)]
pub(super) struct Move {
    pub before: Option<Set>,
    pub after: Option<Set>,
}

/// Puts changes to records together to changes of sets. `write` makes the text that the provider
/// wants. Sets that are not in `present` are new.
pub(super) fn moves(
    present: Vec<Set>,
    add: &[DnsRecord],
    change: &[(DnsRecord, DnsRecord)],
    remove: &[DnsRecord],
    write: fn(&DnsRecord) -> String,
) -> Outcome<Vec<Move>> {
    let mut all: Vec<_> = present
        .into_iter()
        .map(|set| Move {
            before: Some(set.clone()),
            after: Some(set),
        })
        .collect();
    let invalid = |record: &DnsRecord, what: &str| {
        Refusal::Invalid(format!("{} {}: {what}", record.kind, record.name))
    };
    for old in change.iter().map(|(old, _)| old).chain(remove) {
        let mut sets = all.iter_mut().filter_map(|one| one.after.as_mut());
        let found = sets.find_map(|set| Some((set.has(old)?, set)));
        let (at, set) = found.ok_or_else(|| invalid(old, "it is not there any more"))?;
        if let Some(why) = &set.locked {
            return Err(invalid(old, why));
        }
        set.entries.remove(at);
    }
    for new in change.iter().map(|(_, new)| new).chain(add) {
        let raw = write(new);
        let position = all.iter().position(|one| {
            let set = one.after.as_ref();
            set.is_some_and(|set| set.kind == new.kind && set.name == new.name)
        });
        let at = position.unwrap_or_else(|| {
            all.push(Move {
                before: None,
                after: Some(Set {
                    name: new.name.clone(),
                    kind: new.kind.clone(),
                    ..Set::default()
                }),
            });
            all.len() - 1
        });
        let Some(set) = &mut all[at].after else {
            continue;
        };
        if let Some(why) = &set.locked {
            return Err(invalid(new, why));
        }
        if set.has(new).is_some() {
            return Err(invalid(new, "this record is there already"));
        }
        set.ttl = new.ttl;
        for entry in &mut set.entries {
            entry.record.ttl = new.ttl;
        }
        set.entries.push(Entry {
            raw,
            record: new.clone(),
        });
    }
    for one in &mut all {
        if one.after.as_ref().is_some_and(|set| set.entries.is_empty()) {
            one.after = None;
        }
    }
    all.retain(|one| one.before != one.after);
    Ok(all)
}

/// For providers that change one set at a time.
#[async_trait]
pub(super) trait Sets: Send + Sync {
    async fn sets(&self, zone: &Zone) -> Outcome<Vec<Set>>;
    /// Makes, changes or removes a set.
    async fn shift(&self, zone: &Zone, step: &Move) -> Outcome<()>;
}

pub(super) fn records(sets: Vec<Set>) -> Vec<DnsRecord> {
    let entries = sets.into_iter().flat_map(|set| set.entries);
    entries.map(|entry| entry.record).collect()
}

/// Does all changes. When one fails, those before it are undone.
pub(super) async fn batch(
    provider: &dyn Sets,
    zone: &Zone,
    add: &[DnsRecord],
    change: &[(DnsRecord, DnsRecord)],
    remove: &[DnsRecord],
    write: fn(&DnsRecord) -> String,
) -> Outcome<()> {
    let present = provider.sets(zone).await?;
    let mut steps = moves(present, add, change, remove, write)?;
    // A CNAME has to go before other records come.
    steps.sort_by_key(|step| step.after.is_some());
    for (at, step) in steps.iter().enumerate() {
        let Err(error) = provider.shift(zone, step).await else {
            continue;
        };
        if at == 0 {
            return Err(error);
        }
        let mut stuck = 0;
        for done in steps[..at].iter().rev() {
            // Its tag is another one by now.
            let without = |set: &Option<Set>| {
                let set = set.clone();
                set.map(|set| Set { tag: None, ..set })
            };
            let back = Move {
                before: without(&done.after),
                after: without(&done.before),
            };
            stuck += usize::from(provider.shift(zone, &back).await.is_err());
        }
        return Err(singles::undone(error, stuck));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(kind: &str, values: &[&str]) -> Set {
        let mut set = Set {
            name: "a.test".into(),
            kind: kind.into(),
            ttl: 300,
            ..Set::default()
        };
        for value in values {
            set.push(value, None, "");
        }
        set
    }

    fn values(set: Option<&Set>) -> Vec<&str> {
        let entries = set.into_iter().flat_map(|set| &set.entries);
        entries.map(|entry| entry.raw.as_str()).collect()
    }

    #[test]
    fn puts_changes_together() {
        let old = set("A", &["192.0.2.1", "192.0.2.2"]);
        let (first, second) = (old.entries[0].record.clone(), old.entries[1].record.clone());
        let mut new = first.clone();
        (new.content, new.ttl) = ("192.0.2.3".into(), 60);

        let run = |add: &[_], change: &[_], remove: &[_]| {
            moves(vec![old.clone()], add, change, remove, text::full)
        };
        let done = run(&[], &[(first.clone(), new.clone())], &[]).unwrap();
        assert_eq!(done.len(), 1);
        let after = done[0].after.as_ref();
        assert_eq!(values(after), ["192.0.2.2", "192.0.2.3"]);
        assert_eq!(after.unwrap().ttl, 60, "all have the same");

        let done = run(&[], &[], &[first.clone(), second]).unwrap();
        assert_eq!(done[0].after, None);
        let cname = set("CNAME", &["b.test"]).entries[0].record.clone();
        let done = run(std::slice::from_ref(&cname), &[], &[]).unwrap();
        assert_eq!((done.len(), &done[0].before), (1, &None));
        assert!(run(std::slice::from_ref(&first), &[], &[]).is_err());
        assert!(run(&[], &[], &[cname]).is_err());
        assert!(
            run(&[], &[(first.clone(), first)], &[]).unwrap()[0]
                .after
                .is_some()
        );

        let mut locked = old.clone();
        locked.locked = Some("An alias".into());
        let error = moves(vec![locked], &[new], &[], &[], text::full).unwrap_err();
        assert!(error.to_string().contains("An alias"));
    }
}
