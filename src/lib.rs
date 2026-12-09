use sha2::{Digest, Sha256};
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: String,
    pub timestamp: u64,
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub sequence: u64,
    pub record: AuditRecord,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRegistry {
    entries: Vec<AuditEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyField,
    DuplicateRecordId,
    SequenceOverflow,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn append(&mut self, record: AuditRecord) -> Result<&AuditEntry, AuditError> {
        validate_record(&record)?;
        if self
            .entries
            .iter()
            .any(|entry| entry.record.id == record.id)
        {
            return Err(AuditError::DuplicateRecordId);
        }
        let sequence = u64::try_from(self.entries.len())
            .map_err(|_| AuditError::SequenceOverflow)?
            .checked_add(1)
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self
            .entries
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |entry| entry.hash.clone());
        let hash = hash_entry(sequence, &record, &previous_hash);
        self.entries.push(AuditEntry {
            sequence,
            record,
            previous_hash,
            hash,
        });
        Ok(self.entries.last().expect("entry was appended"))
    }

    pub fn verify(&self) -> bool {
        let mut previous_hash = GENESIS_HASH.to_owned();
        for (index, entry) in self.entries.iter().enumerate() {
            let Ok(expected_sequence) = u64::try_from(index + 1) else {
                return false;
            };
            if entry.sequence != expected_sequence
                || entry.previous_hash != previous_hash
                || validate_record(&entry.record).is_err()
                || hash_entry(entry.sequence, &entry.record, &entry.previous_hash) != entry.hash
            {
                return false;
            }
            previous_hash.clone_from(&entry.hash);
        }
        true
    }
}

fn validate_record(record: &AuditRecord) -> Result<(), AuditError> {
    if [
        record.id.as_str(),
        record.actor.as_str(),
        record.action.as_str(),
        record.subject.as_str(),
    ]
    .iter()
    .any(|field| field.trim().is_empty())
    {
        return Err(AuditError::EmptyField);
    }
    Ok(())
}

fn hash_entry(sequence: u64, record: &AuditRecord, previous_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-transport-audit-entry-v1");
    hasher.update(sequence.to_be_bytes());
    hasher.update(record.timestamp.to_be_bytes());
    hash_field(&mut hasher, previous_hash.as_bytes());
    hash_field(&mut hasher, record.id.as_bytes());
    hash_field(&mut hasher, record.actor.as_bytes());
    hash_field(&mut hasher, record.action.as_bytes());
    hash_field(&mut hasher, record.subject.as_bytes());
    hash_field(&mut hasher, record.payload.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

#[cfg(test)]
mod tests {
    use super::{AuditError, AuditRecord, AuditRegistry, GENESIS_HASH};

    fn record(id: &str, action: &str) -> AuditRecord {
        AuditRecord {
            id: id.into(),
            timestamp: 1_735_689_600,
            actor: "dispatcher-7".into(),
            action: action.into(),
            subject: "route-42".into(),
            payload: "vehicle assigned".into(),
        }
    }

    #[test]
    fn appends_records_to_a_verifiable_hash_chain() {
        let mut registry = AuditRegistry::new();
        registry.append(record("evt-1", "created")).expect("append");
        registry
            .append(record("evt-2", "assigned"))
            .expect("append");

        assert!(registry.verify());
        assert_eq!(registry.entries()[0].previous_hash, GENESIS_HASH);
        assert_eq!(registry.entries()[1].sequence, 2);
        assert_eq!(
            registry.entries()[1].previous_hash,
            registry.entries()[0].hash
        );
    }

    #[test]
    fn rejects_duplicate_ids_and_blank_required_fields() {
        let mut registry = AuditRegistry::new();
        registry.append(record("evt-1", "created")).expect("append");
        assert_eq!(
            registry.append(record("evt-1", "changed")),
            Err(AuditError::DuplicateRecordId)
        );
        assert_eq!(
            registry.append(record(" ", "created")),
            Err(AuditError::EmptyField)
        );
    }

    #[test]
    fn detects_record_tampering() {
        let mut registry = AuditRegistry::new();
        registry.append(record("evt-1", "created")).expect("append");
        registry.entries[0].record.action = "deleted".into();
        assert!(!registry.verify());
    }

    #[test]
    fn detects_link_tampering_in_later_entries() {
        let mut registry = AuditRegistry::new();
        registry.append(record("evt-1", "created")).expect("append");
        registry
            .append(record("evt-2", "assigned"))
            .expect("append");
        registry.entries[1].previous_hash = GENESIS_HASH.into();
        assert!(!registry.verify());
    }
}
