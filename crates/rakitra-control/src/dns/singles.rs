// SPDX-License-Identifier: AGPL-3.0-only
//! For providers that take one change at a time. When one fails, those before it are undone.

use async_trait::async_trait;
use rakitra_client::DnsRecord;

use super::{Outcome, Zone};
use crate::manager::Refusal;

#[async_trait]
pub(super) trait Singles: Send + Sync {
    /// Returns the id of the new record.
    async fn add(&self, zone: &Zone, new: &DnsRecord) -> Outcome<String>;
    async fn edit(&self, zone: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()>;
    async fn remove(&self, zone: &Zone, old: &DnsRecord) -> Outcome<()>;

    /// Whether `edit` can do this. Otherwise the old record goes and the new one comes.
    fn edits(&self, old: &DnsRecord, new: &DnsRecord) -> bool {
        old.kind == new.kind
    }

    /// Runs once after all changes.
    async fn finish(&self, _zone: &Zone) -> Outcome<()> {
        Ok(())
    }
}

#[derive(Clone)]
enum Step {
    Remove(DnsRecord),
    Edit(Box<(DnsRecord, DnsRecord)>),
    Add(DnsRecord),
}

impl Step {
    /// Does it, and returns what undoes it.
    async fn run(self, provider: &dyn Singles, zone: &Zone) -> Outcome<Self> {
        Ok(match self {
            Self::Remove(old) => {
                provider.remove(zone, &old).await?;
                Self::Add(old)
            }
            Self::Edit(pair) => {
                let (old, new) = *pair;
                provider.edit(zone, &old, &new).await?;
                let id = old.id.clone();
                Self::Edit(Box::new((DnsRecord { id, ..new }, old)))
            }
            Self::Add(new) => {
                let id = Some(provider.add(zone, &new).await?);
                Self::Remove(DnsRecord { id, ..new })
            }
        })
    }
}

/// In an order that never has a CNAME next to another record.
fn steps(
    provider: &dyn Singles,
    add: &[DnsRecord],
    change: &[(DnsRecord, DnsRecord)],
    remove: &[DnsRecord],
) -> Vec<Step> {
    let (mut gone, mut edits, mut new) = (Vec::new(), Vec::new(), Vec::new());
    let mut pairs: Vec<_> = change.to_vec();
    let mut add = add.to_vec();
    for old in remove {
        // Changing a record leaves no moment without an answer.
        let same = |one: &DnsRecord| one.kind == old.kind && one.name == old.name;
        match add.iter().position(same) {
            Some(at) => pairs.push((old.clone(), add.remove(at))),
            None => gone.push(Step::Remove(old.clone())),
        }
    }
    for (old, after) in pairs {
        if provider.edits(&old, &after) {
            edits.push(Step::Edit(Box::new((old, after))));
        } else {
            gone.push(Step::Remove(old));
            new.push(Step::Add(after));
        }
    }
    new.extend(add.into_iter().map(Step::Add));
    gone.into_iter().chain(edits).chain(new).collect()
}

/// Tells what became of the changes before the one that failed.
pub(super) fn undone(refusal: Refusal, stuck: usize) -> Refusal {
    let more = match stuck {
        0 => "The changes before it were undone".to_owned(),
        stuck => format!(
            "{stuck} of the changes before it could not be undone. Load the records again to see \
             them"
        ),
    };
    match refusal {
        Refusal::Invalid(text) => Refusal::Invalid(format!("{text}. {more}")),
        Refusal::Unavailable(text) => Refusal::Unavailable(format!("{text}. {more}")),
        Refusal::Throttled(text) => Refusal::Throttled(format!("{text}. {more}")),
        other => other,
    }
}

pub(super) async fn batch(
    provider: &dyn Singles,
    zone: &Zone,
    add: &[DnsRecord],
    change: &[(DnsRecord, DnsRecord)],
    remove: &[DnsRecord],
) -> Outcome<()> {
    let mut undo = Vec::new();
    for step in steps(provider, add, change, remove) {
        let error = match step.run(provider, zone).await {
            Ok(back) => {
                undo.push(back);
                continue;
            }
            Err(error) => error,
        };
        if undo.is_empty() {
            return Err(error);
        }
        let mut stuck = 0;
        for back in undo.into_iter().rev() {
            stuck += usize::from(back.run(provider, zone).await.is_err());
        }
        let _ = provider.finish(zone).await;
        return Err(undone(error, stuck));
    }
    provider.finish(zone).await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Notes what happens, and refuses the value `bad`.
    #[derive(Default)]
    struct Notes(Mutex<Vec<String>>);

    impl Notes {
        fn note(&self, text: String) -> Outcome<()> {
            if text.contains("bad") {
                return Err(Refusal::Invalid("no".into()));
            }
            self.0.lock().unwrap().push(text);
            Ok(())
        }
    }

    #[async_trait]
    impl Singles for Notes {
        async fn add(&self, _: &Zone, new: &DnsRecord) -> Outcome<String> {
            self.note(format!("+{}", new.content))?;
            Ok(format!("id-{}", new.content))
        }
        async fn edit(&self, _: &Zone, old: &DnsRecord, new: &DnsRecord) -> Outcome<()> {
            self.note(format!("{}>{}", old.content, new.content))
        }
        async fn remove(&self, _: &Zone, old: &DnsRecord) -> Outcome<()> {
            self.note(format!("-{}", old.id.as_deref().unwrap_or("?")))
        }
    }

    fn record(kind: &str, content: &str) -> DnsRecord {
        DnsRecord {
            id: Some(content.into()),
            kind: kind.into(),
            content: content.into(),
            ..DnsRecord::default()
        }
    }

    #[tokio::test]
    async fn undoes_everything_when_one_fails() {
        let zone = Zone::default();
        let notes = Notes::default();
        let remove = [record("CNAME", "old"), record("A", "1")];
        let add = [record("A", "2"), record("A", "3")];
        batch(&notes, &zone, &add, &[], &remove).await.unwrap();
        assert_eq!(*notes.0.lock().unwrap(), ["-old", "1>2", "+3"]);

        let notes = Notes::default();
        let add = [record("A", "2"), record("A", "3"), record("A", "bad")];
        let error = batch(&notes, &zone, &add, &[], &remove).await.unwrap_err();
        assert!(error.to_string().contains("were undone"), "{error}");
        assert_eq!(
            *notes.0.lock().unwrap(),
            ["-old", "1>2", "+3", "-id-3", "2>1", "+old"]
        );
    }
}
