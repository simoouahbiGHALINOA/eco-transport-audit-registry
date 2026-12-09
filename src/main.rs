use eco_transport_audit_registry::{AuditRecord, AuditRegistry};

fn main() {
    let mut registry = AuditRegistry::new();
    let record = AuditRecord {
        id: "trip-evt-0001".into(),
        timestamp: 1_735_689_600,
        actor: "dispatcher-7".into(),
        action: "vehicle-assigned".into(),
        subject: "trip-42".into(),
        payload: "vehicle-12 assigned to route north".into(),
    };
    match registry.append(record) {
        Ok(entry) => println!("record {} hash {}", entry.sequence, entry.hash),
        Err(error) => {
            eprintln!("audit append failed: {error:?}");
            std::process::exit(1);
        }
    }
    println!("chain valid: {}", registry.verify());
}
