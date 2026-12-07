# Caduceus

Caduceus provides a local CLI and HTTP API for managing HomeServer, HomeSI,
and HomeTV devices. Available commands depend on the product.

## Command surface

Core:

```text
caduceus help
caduceus identity show
caduceus profile show
caduceus health
caduceus serve
```

Sync, update, receipts, staff, network, PJLink, and profile-specific routes are
declared per product in `schema/carapace/<name>.json`. Run `caduceus help` on
your device to see the commands it supports.

### Cert band (Hestia Anchor household TLS)

HomeServer issues TLS certificates under a household root CA. Clients can
trust that CA using the exported bundle. See the [route declarations](routes/).

HomeServer:

```text
caduceus cert status
caduceus cert issue-leaf [identity] [--sans h1,h2] [--ips a,b] [--dry-run]
caduceus cert bundle create [platform] [--dry-run]
caduceus cert apply <portal> <upstream> <certificate> <key> [--dry-run]
caduceus cert portal-admit <portal> <lan-ip> <upstream> [--aliases a,b] [--dry-run]
```

Client trust:

```text
caduceus cert status
caduceus cert trust-install <bundle> [--platform linux] [--dry-run]
```

## HTTP (LAN-open, profile-gated)

The listener reads the `caduceus.bind` string from `/etc/appliance/config.json`.
Declare an IP address and port (for example, `{"caduceus":{"bind":"127.0.0.1:8787"}}`).
There is no default bind or environment override. Missing or invalid declarations
stop `caduceus serve` with `caduceus-bind-undeclared` and exit status 1.

Core:

```text
GET /health
GET /api/v1/identity
GET /api/v1/profile
GET /api/v1/health
```

Cert routes:

```text
GET  /api/v1/cert/status
POST /api/v1/cert/issue-leaf
POST /api/v1/cert/bundle
POST /api/v1/cert/bundle/create
POST /api/v1/cert/apply
POST /api/v1/cert/trust-install
POST /api/v1/cert/portal-admit
```

`GET /api/v1/doors` lists the routes available on the device. Caduceus
returns JSON receipts for commands.

### Run a command for a Xenia cartridge

| Method | Route | Body | Success |
|---|---|---|---|
| POST | `/api/v1/xenia/<id>/run` | `{ "band": "<band>", "envelope": { ... } }` | Receipt with `verdict: ran` and one audit entry. |

## Product profiles

`GET /api/v1/carapace` reports the device's compiled profile declaration and
build identity. Profiles select CLI commands and HTTP routes without renaming
namespaces such as `console/restart`.

HomeSI provides the Noesis interface and supports `sway`, `pactl`, `desktop`,
and `gtk4` commands.

## Legacy script discovery

`caduceus legacy-sbin list` and `caduceus legacy-sbin show <script-id>` are
read-only discovery commands. They do not execute scripts. For household TLS,
use the `cert` commands above.

## Bands

Public command bands are selected from route leaves and the carapace. Each band may ship a
`README.md` explaining what powers it grants — start with **cert** for household
TLS.

## Roadmap

Planned for HomeTV: **PJLink** control of network projectors and displays
(power, input, and status) through the CLI and HTTP API.