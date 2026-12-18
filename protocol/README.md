# Caduceus staff protocol seat

The protocol schema seats live under `schema/`: `schema/caduceus.staff.v1.json` defines the staff envelope, and `schema/intents/` holds intent schemas. `build.rs` reads the staff envelope seat and emits typed metadata into `OUT_DIR`; `index.rs` includes that generated metadata while retaining the raw envelope so unknown top-level fields survive round trips.

The kernel fields and origin of intent are defined by the seat. Flags are presence-gated and represented generically without version comparison. Gate receipts append declared stamps while preserving raw fields.
