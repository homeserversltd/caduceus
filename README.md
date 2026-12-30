![Caduceus — One Typed Control Door for Every Appliance](assets/hero.png)

# Caduceus

**One typed Rust control door for every appliance in your house.**

Caduceus is the local CLI and HTTP API behind [HOMESERVER LLC](https://arpaservers.com) appliances (**HomeServer**, **HomeSI**, and **HomeTV**). Instead of letting web apps touch system files or run scattered root scripts, every interface and CLI command talks through one compiled, profile-gated actuator that returns typed JSON receipts.

---

## How it works

![How Caduceus Handles an Action — Receive, Gate, Act, Receipt](assets/how-it-works.png)

- **Receive:** Accepts requests from the local CLI (`caduceus ...`) or HTTP API (`:3014` on the HomeServer gateway; `:8787` on non-gateway HomeSI and HomeTV appliances).
- **Gate:** Checks the product's compiled route carapace (`schema/carapace/<name>.json`) and PIN attendance. Undeclared routes do not exist in the binary.
- **Act:** Executes fast native Rust doors (TLS certificates, stats, PID-2 routines, health) or delegates privileged system actions to typed staff bands.
- **Receipt:** Returns a structured JSON receipt and records one short audit line.

---

## Build profiles and protocol

The Sovereign Three carapace profiles are `homeserver`, `homesi`, and `hometv`.

[`schema/caduceus.staff.v1.json`](schema/caduceus.staff.v1.json) defines the request envelope;
[`schema/caduceus.staff.receipt.v1.json`](schema/caduceus.staff.receipt.v1.json) defines the staff receipt.
[`schema/intents/`](schema/intents/) holds the intent schemas. `build.rs` generates typed
metadata in `OUT_DIR`, which [`src/protocol/mod.rs`](src/protocol/mod.rs) includes.
Flags are presence-gated; the protocol retains the raw envelope so unknown fields
survive round trips, including when the gate appends declared receipt stamps.

## Command & HTTP highlights

- `caduceus --version` (or `-V`) prints the version, active profile, and build SHA.
- `caduceus --help` groups commands into Core & Local Utilities, Service Control (PID 2), and Appliance Domains. Use `caduceus help <keyword>` to search compiled commands offline or `caduceus <command> --help` for command-specific help.
- `caduceus config set <key> <value>` sets one key. It accepts plain strings and valid JSON, but rejects malformed values starting with `{`, `[`, or `"`. `caduceus config patch <json>` merges multiple values and requires a valid JSON object.
- `GET /api/v1/doors` returns the `routes` list and `doors` descriptors. `GET /api/v1/schema` lists `schemas` and the active profile's `intents`.

```bash
# Inspect the HomeServer gateway. Use port 8787 on HomeSI or HomeTV.
curl http://127.0.0.1:3014/health
curl http://127.0.0.1:3014/api/v1/carapace
curl http://127.0.0.1:3014/api/v1/doors
curl http://127.0.0.1:3014/api/v1/schema
```

**PIN and access:** When a CLI call requires an Exousia PIN, `CliGate` handles it for that call only, with no persistent CLI session cache. Supply the PIN through the interactive `/dev/tty` prompt or as `flags.exousia.pin` in JSON on stdin, never as a command-line argument. Customers and AI agents use only `caduceus` (CLI or HTTP), not its `agathodaimon` backend. Direct calls to PIN-protected stops as the unprivileged `owner` account are refused with `exousia-root-or-caduceus-required`; use the corresponding `caduceus` command instead.

### Household TLS (Hestia Anchor)

HomeServer issues TLS certificates under a household root CA. Use `caduceus cert status` to check certificate status. On HomeSI and HomeTV, use `cert trust-install` to trust the household CA:

```bash
caduceus cert status
caduceus cert trust-install <bundle> [--platform linux] [--dry-run]
```

See [routes/](routes/) for canonical route declarations.

---

## Part of the Sovereign 3

Caduceus is one piece of the [HOMESERVER LLC](https://arpaservers.com) Sovereign 3 appliance stack:

- **[Harmonia](https://github.com/homeserversltd/harmonia)** — Self-healing transactional Rust update engine
- **[Coronatio](https://github.com/homeserversltd/coronatio)** — Rust web crown for HomeServer
- **[Noesis](https://github.com/homeserversltd/noesis)** — Rust web face for HomeSI
- **[Rebis](https://github.com/homeserversltd/rebis)** — Zero-dependency Rust fail-closed network posture engine
- **[Keyman](https://github.com/homeserversltd/keyman)** — Zeroizing encrypted credential vault and offline Ed25519 signing

## License

Licensed under the **Business Source License 1.1**, automatically converting to **GNU Affero General Public License v3.0 (AGPL v3.0)** three years after each version's release. See [license](license).
