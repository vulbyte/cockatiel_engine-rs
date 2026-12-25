# cockatiel-node

Headless Cockatiel placement node daemon. Connects to an engine over a
pinned-TLS WebSocket, advertises the modules it can run, and starts/stops them
on engine command. See `DEV.md` for the broader architecture.

## Command

```sh
# from the repo root (builds `cockatiel_engine-rs/target/release/cockatiel-node`)
./RUN-UNIX.sh --remote
./RUN-UNIX.sh --remote --config path/to/node.json

# or build/run directly
cargo build --release -p cockatiel-node --manifest-path cockatiel_engine-rs/Cargo.toml
COCKATIEL_TLS_CERT=... COCKATIEL_NODE_TOKEN=... \
  cockatiel_engine-rs/target/release/cockatiel-node [--config <path>]
```

CLI args: `--config <path>` / `-c <path>` / `--config=<path>`, `--listen <addr|port>` / `--listen=<addr|port>`, `--help`.
Any other argument is an error (`cockatiel-node` exits 2). `--listen` accepts
`0.0.0.0:PORT`, `[::]:PORT`, or a bare `PORT` (`0.0.0.0:PORT`). The daemon logs to
stderr (tracing, INFO), reconnects with backoff (500 ms doubling to 30 s),
and stops all child modules on SIGINT/SIGTERM or an engine `Shutdown` op.

## Config

Precedence: env > `--config` JSON file > built-in defaults, field by field.
Secrets are redacted in `Debug`.

| Env var | JSON keys (aliases) | Default | Purpose |
|---|---|---|---|
| `COCKATIEL_ENGINE_IP` | `engine_ip`, `engineIp`, `COCKATIEL_ENGINE_IP` | `127.0.0.1` | Engine host/IP |
| `COCKATIEL_ENGINE_PORT` | `engine_port`, `enginePort`, `COCKATIEL_ENGINE_PORT` | `9735` | Engine WSS port |
| `COCKATIEL_TLS_CERT` | `tls_cert`, `tlsCert`, `COCKATIEL_TLS_CERT` | **required unless listen mode** | Path to engine cert PEM to pin; `~` expanded. Enables outbound dialing when set with token |
| `COCKATIEL_NODE_TOKEN` | `node_token`, `nodeToken`, `COCKATIEL_NODE_TOKEN` | **required unless listen mode** | Shared token sent in `Register` (in listen mode, engine sends token) |
| `COCKATIEL_NODE_LISTEN` | `listen`, `node_listen`, `nodeListen`, `COCKATIEL_NODE_LISTEN` | unset / persisted `listen_addr` | Inbound WSS address (`ADDR:PORT` or bare `PORT`); enables listen mode and disables outbound dialing unless TLS cert + token are also set |
| `COCKATIEL_PINNED_ENGINE_FINGERPRINT` | `pinned_engine_fingerprint`, `pinnedEngineFingerprint`, `COCKATIEL_PINNED_ENGINE_FINGERPRINT` | unset | Optional `sha256:<hex>` engine client-cert fingerprint override/pre-seed for inbound listen mode |
| `COCKATIEL_NODE_NAME` | `node_name`, `nodeName`, `COCKATIEL_NODE_NAME` | `$HOSTNAME` / `$COMPUTERNAME` / `/etc/hostname` / `node` | Display name |
| `COCKATIEL_NODE_DATA_DIR` | `node_data_dir`, `data_dir`, `dataDir`, `COCKATIEL_NODE_DATA_DIR` | `~/.cockatiel-node` | Data/state directory; `~` expanded |
| `COCKATIEL_NODE_ID` | `node_id`, `nodeId`, `COCKATIEL_NODE_ID` | persisted `node_id` or generated UUID7 | Explicit node id override |
| `COCKATIEL_MODULE_PATHS` | `module_paths`, `modulePaths`, `COCKATIEL_MODULE_PATHS` | `./modules` (+ `../modules` if it exists) | Module scan dirs; env: colon/comma separated, JSON: string or array |
| `COCKATIEL_NODE_ENGINE_EPOCH_FILE` | `node_engine_epoch_file`, `engine_epoch_file`, `engineEpochFile`, `COCKATIEL_NODE_ENGINE_EPOCH_FILE` | `<data_dir>/engine_epoch` | Epoch fencing file; `~` expanded |

## Data files

All under `data_dir`, written atomically (`0600`):

- `node_id` — persisted UUID7 node id (when `COCKATIEL_NODE_ID` is unset).
- `engine_epoch` — highest accepted engine epoch; stale `RegisterAck` epochs
  are rejected.
- `listen_addr` — effective bound address of the inbound listener, written by
  `SET_LISTEN` and honored at startup when env/CLI don't set a listen address.
- `pinned_engine_fingerprint` — SHA-256 hex of the engine client certificate,
  pinned TOFU on the first accepted inbound connection (or from env). Later
  connections with a different fingerprint are dropped.
- `engine-cert.pem` — node-local PEM copy of the engine client certificate
  captured during an accepted inbound handshake, used as `COCKATIEL_TLS_CERT`
  for modules launched by a listen-only node.
- `modules/<name>/config.json` — last `config_json` pushed by the engine via
  `Start` / `ApplyConfig`; used as `cwd` for prebuilt module binaries.
- **Logs:** no log files. Child stdout/stderr is prefixed
  `[<module>/<instance>:out|err]` on the node's stderr, kept in a 64 KiB
  in-memory ring per instance, and streamed to the engine as `NodeLogChunk`
  (≤4 KiB chunks, per-instance monotonic `seq`; bounded log queue drops under
  flood so heartbeats/reaping never block). Build output is streamed the same
  way (instance id, else module name).

Module discovery scans `module_paths` (depth ≤ 8) for
`cockatiel_module_info.json`, skipping `kind != "module"`, malformed, duplicate,
and missing-binary manifests. Prebuilt `binary` routes win over
`launch_command`; modules receive `--ip`, `--port`, `--name` plus
`COCKATIEL_NODE_ID`, `COCKATIEL_NODE_BOOT_ID`,
`COCKATIEL_PLACEMENT_INSTANCE_ID`, `COCKATIEL_MODULE_DATA_DIR`,
`COCKATIEL_DATA_DIR`, `COCKATIEL_TLS_CERT` (never `COCKATIEL_NODE_TOKEN`).

## Protocol summary

Protobuf `NodeEnvelope` v1 over `wss://<engine_ip>:<engine_port>` (rustls,
custom root = pinned `tls_cert` only). Envelopes carry `version`,
`engine_epoch`, `node_id`, `correlation_id`, `seq`.

- **Register:** node sends `NodeIdentity` (node id, per-boot UUID7, name, os,
  arch, version), `protocol_version`, `engine_epoch`, `auth_token` (shared
  token). Engine replies `RegisterAck` (`accepted`, `engine_epoch`,
  `heartbeat_interval_secs`, default 5 s). Throws away in-flight ops, fences
  stale epochs, then sends `Inventory` and `StateReport`.
- **Heartbeat:** periodic `Heartbeat` (`engine_epoch`, `seq`, `sent_at_ms`);
  `HeartbeatAck` epoch behind current is logged.
- **Inventory / state:** `Inventory` on register + every 30 s (modules,
  hashes, CPU/RAM); `StateReport` on register, every 10 s, and on instance
  change (children polled every 500 ms).
- **Operations:** engine sends `Operation` with idempotent `op_id` (journal
  capped at 4096, completed responses cached across reconnects), epoch fence,
  and per-instance placement-generation fence. Kinds: `Start`, `Stop`,
  `Restart`, `Build`, `ApplyConfig`, `StandbyRequest`, `SetListen`, `Shutdown`; replies are
  `OperationAck` → `OperationProgress` → `OperationResult` (or
  `StandbyDecision`). `SetListen` starts/replaces or stops the inbound WSS
  listener and returns detail `listening on <addr>` / `listener disabled`. `Build` runs the manifest `build_command`/`build_flags`
  (default `cargo build --release`) in the module dir in a background task,
  reporting `Building` progress and a bounded output tail on failure; it does
  not start the module. Builds are serialized per instance/module and killed on
  shutdown.
- **Auth:** pinned engine TLS + shared `COCKATIEL_NODE_TOKEN`; the node also
  presents a self-signed client certificate (`<data_dir>/tls/node-cert.pem` +
  `node-key.pem`, generated on first run) so the engine can enforce an mTLS
  fingerprint allowlist. Run `cockatiel-node --fingerprint` (or read the startup
  log) and paste `sha256:<hex>` into the engine's `.env` as
  `COCKATIEL_NODE_FINGERPRINTS` (comma/whitespace separated). When that allowlist
  is non-empty the engine requires a matching client certificate. The token is
  never passed to module processes.

## Standby

`StandbyRequest` is decided from the instance's `allow_standby` start param and
its current state (only `RUNNING` can enter standby). An accepted request
schedules a per-instance token-guarded timer: when it fires the node gracefully
stops the process group (2s grace escalation), reaps it, sets state `STANDBY`,
emits a `StateReport`, and keeps the record/start params so a later `START`
cold-starts. Any new operation for the instance, an explicit `STOP`, node
`SHUTDOWN`, or an unexpected exit cancels the pending timer; explicit `STOP`
always wins (`STOPPED`, not `STANDBY`).

## Inbound listen mode

With `COCKATIEL_NODE_LISTEN` / `--listen` (or persisted `listen_addr`) the node
binds an inbound mTLS WebSocket listener using its own `TlsIdentity` cert/key.
TLS requires a client certificate (accepted at handshake by a custom verifier,
then checked against `pinned_engine_fingerprint`), and the accepted WebSocket
runs the same `run_ws_session` register/heartbeat/inventory/ops state machine
as outbound mode. Multiple sequential engine connections are accepted. The
engine dials the node, presents its certificate, and sends `RegisterAck` with
the auth token expected from the node. Outbound dialing still works when
`COCKATIEL_TLS_CERT` + `COCKATIEL_NODE_TOKEN` are explicitly set; with neither,
listen-only mode requires no outbound settings.

## Notes

- **NixOS / runtime libraries:** prebuilt C++-linked modules (e.g.
  `cockatiel_tts_rs` via sherpa-onnx) need `libstdc++.so.6`/`libgcc_s.so.1` in
  the module child's environment. When running the node from a NixOS systemd
  unit, set `LD_LIBRARY_PATH` (e.g. from the flake dev shell/`gcc` wrapper) or
  build the module with an appropriate rpath; a bare SSH shell may not have it.
- **Remote module TLS:** modules connect to the engine's module WSS port and
  pin the engine certificate (`COCKATIEL_TLS_CERT`, injected by the node from
  its own `tls_cert` config or, in listen-only mode, from the captured
  `engine-cert.pem`). The shared client verifies the pinned cert using SNI
  `localhost` while dialing the configured IP, so remote modules work without
  adding IP SANs to the engine cert.
- **Manual starts:** a control-surface `module_start` for a placed module marks
  it manually running so profile reconcile does not immediately stop it.

## iroh QUIC transport (optional)

Default transport is direct WSS (`COCKATIEL_TRANSPORT=wss`). To tunnel the same
NodeEnvelope WSS/TLS/mTLS session over iroh QUIC:

Engine (when `COCKATIEL_NODE_TOKEN` is set):

| Env | Default | Meaning |
|---|---|---|
| `COCKATIEL_IROH_ENABLE` | unset (off) | `1`/`true` starts the engine iroh endpoint + accept loop; persists ticket (`iroh_engine_ticket`) and key (`iroh_engine_key`, 0600) next to config.json |
| `COCKATIEL_IROH_ENGINE_KEY` | `<config_dir>/iroh_engine_key` | engine endpoint secret key path |
| `COCKATIEL_IROH_ENGINE_ID_FILE` (or `_TICKET_FILE`) | `<config_dir>/iroh_engine_ticket` | endpoint id/ticket JSON output |
| `COCKATIEL_IROH_BIND` | iroh default | optional engine UDP bind socket |
| `COCKATIEL_IROH_RELAY_BIND` | unset | bind an **embedded** iroh-relay HTTPS socket in the engine process (engine built with `iroh-relay`, default); manual TLS from engine cert/key or `COCKATIEL_IROH_RELAY_TLS_CERT`/`_KEY`; HTTP helper `COCKATIEL_IROH_RELAY_HTTP_BIND` |
| `COCKATIEL_IROH_RELAY_URL` | embedded relay URL or unset | use an operator-hosted relay instead (no n0 relays) |
| `COCKATIEL_IROH_RELAY_CA` | engine TLS root | pinned custom root for a self-signed relay cert |
| `COCKATIEL_IROH_RELAY_ALLOW_ENDPOINTS` | empty | comma-separated endpoint ids for embedded relay allowlist |

Relay is never n0/shared: `presets::Minimal` is used with n0 DNS disabled and
`RelayMode::Disabled` when no custom relay is configured, or `RelayMode::Custom`
when `COCKATIEL_IROH_RELAY_URL` / embedded relay is set.

Node:

| Env | Meaning |
|---|---|
| `COCKATIEL_TRANSPORT=iroh` (or `COCKATIEL_IROH=1`) | use iroh instead of direct WSS |
| `COCKATIEL_IROH_ENGINE_TICKET` (or `_ENGINE_ID_FILE`) | engine ticket JSON path (copy/mount from engine host) |
| `COCKATIEL_IROH_ENGINE_ID` + `COCKATIEL_IROH_ENGINE_ADDRS` | alternatively endpoint id string + comma-separated direct `ip:port` addresses |
| `COCKATIEL_IROH_RELAY_URL` / `COCKATIEL_IROH_RELAY_CA` | optional custom relay URL and pinned CA PEM (also read from engine ticket when present) |
| `COCKATIEL_IROH_NODE_KEY` | persisted node iroh secret key (default `<data_dir>/iroh_node_key`, 0600) |

The node opens one QUIC bidirectional stream to the engine; bytes are forwarded
to the engine's loopback node-link WSS listener, so pinned engine TLS, mTLS
fingerprint allowlist, token auth, epoch fencing and leases apply unchanged.

## First-run fingerprint

```sh
# On the node host (after first run or with any config env set):
cockatiel-node --fingerprint
# sha256:abcd...   -> paste into the engine .env:
# COCKATIEL_NODE_FINGERPRINTS=sha256:abcd...
```

When `COCKATIEL_NODE_FINGERPRINTS` is unset/empty the node listener falls back to
the shared token only; when set, a client certificate with an allowlisted
fingerprint is mandatory (token still required if configured).

## NixOS service

`deploy/nixos/cockatiel-node.nix` installs a systemd unit that runs the
release `cockatiel-node` as `vulbyte` with the runtime libraries prebuilt TTS
needs (libstdc++/libgcc, plus ALSA/OpenSSL/zlib/ffmpeg). Copy
`deploy/cockatiel-node.env.example` to `/etc/cockatiel/node.env` (0600), fill
in engine host/port/token/cert and module paths, import the module from
`/etc/nixos/configuration.nix`, and run `nixos-rebuild switch`. The unit
restarts automatically and survives reboot; the node regenerates nothing
except its per-boot id, keeping `node_id`, its TLS identity and iroh key under
`COCKATIEL_NODE_DATA_DIR`.
