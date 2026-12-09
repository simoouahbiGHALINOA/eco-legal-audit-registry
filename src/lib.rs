use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

const DOMAIN_SEPARATOR: &[u8] = b"ECO-SYS legal audit registry v1\0";
const MAX_FIELD_BYTES: u32 = 1_048_576;
const FIELD_COUNT: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub occurred_at: String,
    pub matter_ref: String,
    pub actor_ref: String,
    pub action: String,
    pub evidence_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    sequence: u64,
    previous_hash: [u8; 32],
    event: AuditEvent,
    hash: [u8; 32],
}

impl AuditRecord {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn previous_hash_hex(&self) -> String {
        encode_hex(&self.previous_hash)
    }

    pub fn hash_hex(&self) -> String {
        encode_hex(&self.hash)
    }

    pub fn event(&self) -> &AuditEvent {
        &self.event
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyField(&'static str),
    InvalidEvidenceDigest,
    FieldTooLarge,
    SequenceOverflow,
    InvalidEncoding,
    SequenceMismatch,
    PreviousHashMismatch,
    HashMismatch,
    Io(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditRegistry {
    records: Vec<AuditRecord>,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn append(&mut self, event: AuditEvent) -> Result<&AuditRecord, AuditError> {
        validate_event(&event)?;
        let sequence = u64::try_from(self.records.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self.records.last().map_or([0; 32], |record| record.hash);
        let hash = calculate_hash(sequence, &previous_hash, &event);
        self.records.push(AuditRecord {
            sequence,
            previous_hash,
            event,
            hash,
        });
        Ok(self.records.last().expect("record was just appended"))
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut previous_hash = [0; 32];
        for (index, record) in self.records.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .ok_or(AuditError::SequenceOverflow)?;
            if record.sequence != expected_sequence {
                return Err(AuditError::SequenceMismatch);
            }
            if record.previous_hash != previous_hash {
                return Err(AuditError::PreviousHashMismatch);
            }
            validate_event(&record.event)?;
            if calculate_hash(record.sequence, &record.previous_hash, &record.event) != record.hash
            {
                return Err(AuditError::HashMismatch);
            }
            previous_hash = record.hash;
        }
        Ok(())
    }

    pub fn write_to<W: Write>(&self, mut writer: W) -> Result<(), AuditError> {
        self.verify()?;
        for record in &self.records {
            write_record(&mut writer, record)?;
        }
        writer.flush().map_err(io_error)
    }

    pub fn read_from<R: Read>(mut reader: R) -> Result<Self, AuditError> {
        let mut records = Vec::new();
        while let Some(record) = read_record(&mut reader)? {
            records.push(record);
        }
        let registry = Self { records };
        registry.verify()?;
        Ok(registry)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let file = File::open(path).map_err(io_error)?;
        Self::read_from(file)
    }

    pub fn append_file(
        path: impl AsRef<Path>,
        event: AuditEvent,
    ) -> Result<AuditRecord, AuditError> {
        validate_event(&event)?;
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .map_err(io_error)?;
        let mut registry = Self::read_from(&mut file)?;
        registry.append(event)?;
        let record = registry
            .records
            .last()
            .expect("record was just appended")
            .clone();
        let mut encoded = Vec::new();
        write_record(&mut encoded, &record)?;
        file.write_all(&encoded).map_err(io_error)?;
        file.flush().map_err(io_error)?;
        Ok(record)
    }
}

fn validate_event(event: &AuditEvent) -> Result<(), AuditError> {
    for (field, name) in [
        (&event.occurred_at, "occurred_at"),
        (&event.matter_ref, "matter_ref"),
        (&event.actor_ref, "actor_ref"),
        (&event.action, "action"),
        (&event.evidence_sha256, "evidence_sha256"),
    ] {
        if field.trim().is_empty() {
            return Err(AuditError::EmptyField(name));
        }
        if field.len() > MAX_FIELD_BYTES as usize {
            return Err(AuditError::FieldTooLarge);
        }
    }
    if event.evidence_sha256.len() != 64
        || !event
            .evidence_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(AuditError::InvalidEvidenceDigest);
    }
    Ok(())
}

fn event_fields(event: &AuditEvent) -> [&str; FIELD_COUNT] {
    [
        &event.occurred_at,
        &event.matter_ref,
        &event.actor_ref,
        &event.action,
        &event.evidence_sha256,
    ]
}

fn calculate_hash(sequence: u64, previous_hash: &[u8; 32], event: &AuditEvent) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SEPARATOR);
    hasher.update(sequence.to_be_bytes());
    hasher.update(previous_hash);
    for field in event_fields(event) {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.finalize().into()
}

fn write_record<W: Write>(writer: &mut W, record: &AuditRecord) -> Result<(), AuditError> {
    writer
        .write_all(&record.sequence.to_be_bytes())
        .map_err(io_error)?;
    writer.write_all(&record.previous_hash).map_err(io_error)?;
    for field in event_fields(&record.event) {
        let length = u32::try_from(field.len()).map_err(|_| AuditError::FieldTooLarge)?;
        if length > MAX_FIELD_BYTES {
            return Err(AuditError::FieldTooLarge);
        }
        writer.write_all(&length.to_be_bytes()).map_err(io_error)?;
        writer.write_all(field.as_bytes()).map_err(io_error)?;
    }
    writer.write_all(&record.hash).map_err(io_error)?;
    Ok(())
}

fn read_record<R: Read>(reader: &mut R) -> Result<Option<AuditRecord>, AuditError> {
    let mut first_byte = [0; 1];
    match reader.read(&mut first_byte) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(error) => return Err(io_error(error)),
    }
    let mut sequence_bytes = [0; 8];
    sequence_bytes[0] = first_byte[0];
    read_exact(reader, &mut sequence_bytes[1..])?;
    let sequence = u64::from_be_bytes(sequence_bytes);
    let mut previous_hash = [0; 32];
    read_exact(reader, &mut previous_hash)?;

    let mut fields = Vec::with_capacity(FIELD_COUNT);
    for _ in 0..FIELD_COUNT {
        let mut length_bytes = [0; 4];
        read_exact(reader, &mut length_bytes)?;
        let length = u32::from_be_bytes(length_bytes);
        if length == 0 || length > MAX_FIELD_BYTES {
            return Err(AuditError::InvalidEncoding);
        }
        let mut bytes = vec![0; length as usize];
        read_exact(reader, &mut bytes)?;
        fields.push(String::from_utf8(bytes).map_err(|_| AuditError::InvalidEncoding)?);
    }

    let mut hash = [0; 32];
    read_exact(reader, &mut hash)?;
    let mut fields = fields.into_iter();
    let event = AuditEvent {
        occurred_at: fields.next().expect("fixed field count"),
        matter_ref: fields.next().expect("fixed field count"),
        actor_ref: fields.next().expect("fixed field count"),
        action: fields.next().expect("fixed field count"),
        evidence_sha256: fields.next().expect("fixed field count"),
    };
    Ok(Some(AuditRecord {
        sequence,
        previous_hash,
        event,
        hash,
    }))
}

fn read_exact<R: Read>(reader: &mut R, bytes: &mut [u8]) -> Result<(), AuditError> {
    reader.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            AuditError::InvalidEncoding
        } else {
            io_error(error)
        }
    })
}

fn io_error(error: io::Error) -> AuditError {
    AuditError::Io(error.to_string())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::{AuditError, AuditEvent, AuditRegistry};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

    fn event(action: &str) -> AuditEvent {
        AuditEvent {
            occurred_at: "2026-12-09T03:04:00Z".into(),
            matter_ref: "matter-opaque-42".into(),
            actor_ref: "user-opaque-7".into(),
            action: action.into(),
            evidence_sha256: "a".repeat(64),
        }
    }

    fn temporary_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "eco-legal-audit-{}-{}.bin",
            std::process::id(),
            NEXT_FILE.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn appends_and_verifies_a_hash_linked_chain() {
        let mut registry = AuditRegistry::new();
        let first = registry
            .append(event("document-received"))
            .expect("first record")
            .clone();
        let second = registry
            .append(event("filing-reviewed"))
            .expect("second record")
            .clone();
        assert_eq!(first.sequence(), 1);
        assert_eq!(second.sequence(), 2);
        assert_eq!(second.previous_hash_hex(), first.hash_hex());
        registry.verify().expect("valid chain");
    }

    #[test]
    fn binary_round_trip_preserves_and_verifies_records() {
        let mut registry = AuditRegistry::new();
        registry.append(event("matter-opened")).expect("append");
        registry.append(event("deadline-updated")).expect("append");
        let mut encoded = Vec::new();
        registry.write_to(&mut encoded).expect("encode");
        assert_eq!(
            AuditRegistry::read_from(encoded.as_slice()).expect("decode"),
            registry
        );
    }

    #[test]
    fn tampering_with_event_data_breaks_verification() {
        let mut registry = AuditRegistry::new();
        registry.append(event("evidence-indexed")).expect("append");
        registry.records[0].event.action = "evidence-deleted".into();
        assert_eq!(registry.verify(), Err(AuditError::HashMismatch));
    }

    #[test]
    fn rejects_invalid_evidence_digest_and_truncated_records() {
        let mut registry = AuditRegistry::new();
        let mut bad = event("filing-signed");
        bad.evidence_sha256 = "not-a-sha256".into();
        assert_eq!(registry.append(bad), Err(AuditError::InvalidEvidenceDigest));
        assert_eq!(
            AuditRegistry::read_from([1, 2, 3].as_slice()),
            Err(AuditError::InvalidEncoding)
        );
    }

    #[test]
    fn appends_to_a_file_and_rejects_modified_history() {
        let path = temporary_path();
        let first =
            AuditRegistry::append_file(&path, event("document-sealed")).expect("append file");
        let second =
            AuditRegistry::append_file(&path, event("filing-submitted")).expect("append file");
        assert_eq!(first.sequence(), 1);
        assert_eq!(second.sequence(), 2);
        assert_eq!(
            AuditRegistry::open(&path)
                .expect("open valid log")
                .records()
                .len(),
            2
        );

        let mut bytes = fs::read(&path).expect("read audit file");
        bytes[48] ^= 1;
        fs::write(&path, bytes).expect("tamper for verification test");
        assert!(matches!(
            AuditRegistry::open(&path),
            Err(AuditError::HashMismatch)
        ));
        fs::remove_file(path).expect("remove test file");
    }
}
