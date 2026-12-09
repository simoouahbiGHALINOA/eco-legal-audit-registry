use eco_legal_audit_registry::{AuditEvent, AuditRegistry};

fn main() {
    let mut registry = AuditRegistry::new();
    let event = AuditEvent {
        occurred_at: "2026-12-09T00:00:00Z".into(),
        matter_ref: "matter-opaque-42".into(),
        actor_ref: "user-opaque-7".into(),
        action: "filing-reviewed".into(),
        evidence_sha256: "a".repeat(64),
    };
    let result = registry.append(event).map(|_| ());
    match result.and_then(|_| registry.verify()) {
        Ok(()) => {
            for record in registry.records() {
                println!(
                    "sequence={} sha256={}",
                    record.sequence(),
                    record.hash_hex()
                );
            }
        }
        Err(error) => {
            eprintln!("audit registry rejected the record: {error:?}");
            std::process::exit(1);
        }
    }
}
