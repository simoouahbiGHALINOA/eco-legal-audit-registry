# Architecture

## Data model

An `AuditEvent` contains a timestamp string, opaque matter and actor references, an action, and a 64-character hexadecimal SHA-256 digest of external evidence. Event fields are length-limited and must be nonempty. The library stores no client/evidence content. `AuditRecord` includes a monotonically increasing sequence, previous-record digest, event, and its own digest. Record internals are private and callers receive immutable access.

## Chain and persistence

Each record digest is SHA-256 over a versioned domain separator, big-endian sequence, previous digest, and each event field prefixed by its 64-bit byte length. The first record links to 32 zero bytes. The binary file encodes fixed-width sequence/hash values and 32-bit-length-prefixed UTF-8 fields. Opening a file parses the complete stream and validates every record before returning a registry. `append_file` verifies existing history before appending the next serialized record; malformed or tampered logs are rejected.

The binary format is versioned by the hash domain separator; format evolution should introduce a new explicit format version. Truncated records and oversized fields fail closed. Append operations require a single writer or caller-provided coordination to prevent concurrent writers from racing.

## Security and operations

The chain provides tamper evidence, not tamper prevention: an attacker able to rewrite the whole file can recompute hashes. Protect the file with OS permissions, backups, and external anchoring/signatures when stronger evidence is required. The core library does not provide authorization, key management, trusted time, or legal compliance certification. Keep privileged material outside the audit file and use opaque references.