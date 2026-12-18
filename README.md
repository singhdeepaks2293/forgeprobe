# ForgeProbe v0.3

Lightweight network monitoring in Rust. One binary, SQLite, API-first.
Formerly developed as NetForge Monitor; renamed to ForgeProbe before
public release due to a name collision with an existing product.
(Name search check only, not trademark clearance.)

Clean-room design inspired by Zabbix / Checkmk / Prometheus / Netdata /
Uptime Kuma — no code or templates copied from them.

**Read-only monitoring only:** no SNMP SET, no device configuration,
no SSH commands, no auto-remediation. HTTP checks are GET/HEAD only,
enforced in code and tests.

## Architecture
```mermaid
flowchart LR
  GUI["GUI (embedded, collapsible nav)"] --> API["REST API + OpenAPI + SSE"]
  CLI["check CLI / API clients"] --> API
  API --> AUTH["Auth: Argon2id, sessions+CSRF, scoped API keys, RBAC L1/L2/L3"]
  API --> SCHED["Scheduler lanes<br/>fast checks | SNMP walks<br/>bounded, jitter, backpressure"]
  SCHED --> CHECKS["Checks: SNMP v2c/v3, ICMP, TCP,<br/>HTTP/HTTPS GET/HEAD, DNS, TLS, heartbeat"]
  CHECKS --> DEV["Routers / switches / servers / services<br/>(read-only)"]
  API --> DB[("SQLite WAL<br/>config, metrics rollups,<br/>events, alerts")]
  SCHED --> DB
  DB --> ALERT["Alert state machine<br/>OK / PROBLEM / UNKNOWN<br/>+ ack / silence / maintenance"]
  ALERT --> NOTIF["Notifications: webhook, email,<br/>Slack, Teams, Telegram, Discord"]
  API --> STATUS["Public status pages<br/>(filtered projection)"]
  VAULT["Vault-lite AES-256-GCM<br/>secrets by ID only"] --> CHECKS
  API --> VAULT
```
One binary: `serve` (GUI+API) or `serve --no-ui` (API only). Default
bind 127.0.0.1; wider bind is explicit opt-in behind a TLS proxy.

## Run
```sh
cargo build --release
./target/release/forgeprobe serve                 # GUI+API 127.0.0.1:8420
./target/release/forgeprobe serve --no-ui         # API only, GUI 404
./target/release/forgeprobe serve --bind 0.0.0.0 --port 8420 --data-dir /var/lib/forgeprobe
./target/release/forgeprobe check --type tcp --target 127.0.0.1:22
./target/release/forgeprobe backup  --data-dir ./forgeprobe-data --out backup.db
./target/release/forgeprobe restore --data-dir ./forgeprobe-data --in backup.db
./target/release/forgeprobe rotate-key --data-dir ./forgeprobe-data
```
First run prints a setup token; open the GUI and create the admin.
No default credentials. Or set `FORGEPROBE_ADMIN_USER` +
`FORGEPROBE_ADMIN_PASSWORD` (first run only), `FORGEPROBE_SETUP_TOKEN`,
`FORGEPROBE_MASTER_KEY` (base64/hex 32 bytes; else `master.key` 0600
in the data dir — back it up separately, lost key = secrets gone).

Non-loopback bind: put a TLS reverse proxy in front (built-in TLS is
deferred). Default bind is 127.0.0.1.

## What works in v0.3
- 15 GUI sections: Dashboard, Devices, Interfaces, Checks, Topology
  (manual edges), Alerts, Events/Logs, Discovery, Templates,
  Notifications, Maintenance, Status Pages, Users/Roles, API Keys,
  API Docs (+Settings, +Receivers trap/syslog under Configure).
  Collapsible nav, light/dark, role gating.
- Full REST API for every GUI action, OpenAPI at `/api/openapi.json`,
  SSE `/api/events/stream`, Prometheus `/metrics` (authenticated).
- Checks: ICMP (unprivileged ping socket — needs
  `net.ipv4.ping_group_range` or `cap_net_raw`), TCP, HTTP/HTTPS
  GET/HEAD (keyword/JSON/status, TLS verify default, redirect/SSRF
  revalidation), DNS, TLS expiry, push heartbeat, SNMP.
- SNMP **v2c** (per-device opt-in; community is plaintext on wire) and
  **v3 USM authPriv** (RFC 3412/3414/3826/7860, own implementation in
  `src/snmp3.rs`): sysDescr/sysUpTime, interface table with ifXTable
  HC counters, wrap/reset handling, admin-down suppression, GETBULK +
  GETNEXT fallback, bounded walks, engine discovery + boots/time sync
  + one resync retry, persisted engine cache per device.
  - Auth: `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `none`
  - Priv: `des`, `aes128`, `aes192`, `aes256`, `none`, plus
    `aes192-blumenthal` / `aes256-blumenthal`. Plain `aes192`/`aes256`
    use the Reeder key extension (Cisco / net-snmp default); the
    `-blumenthal` names use the draft-blumenthal extension. They are
    different wire keys — pick the one your device uses.
  - Security levels: noAuthNoPriv, authNoPriv, authPriv.
  - Secret model: device `secret_id` points to a vault secret whose
    value is JSON `{"auth_password":"...","priv_password":"..."}`
    (priv optional, defaults to auth password). Passwords are never
    returned, logged, put in events, or exported.
  - Interop evidence: `tests/interop_pysnmp.py` (byte-level, 6 combos
    + discovery Report) and `tests/interop_live_pysnmp.py` (live UDP
    pysnmp agent: discovery, GET, GETBULK walk, interfaces) pass;
    Wireshark/tshark decrypts our SHA1+AES128 packet with
    "Authentication: OK" (see `CAPTURE-LOG.md`). Still **not tested
    against a real switch** — nothing is device-verified yet.
- Discovery default-deny: Admin CIDR allowlist + dry-run + confirm,
  caps, TCP connect-only, SNMP GET sysDescr/sysUpTime only, audit,
  cancel, import.
- **Trap + syslog receiver (v0.3, experimental / lab only, default
  OFF):** SNMP trap UDP v1 (RFC 3584 generic mapping) / v2c / v3
  authPriv (trap: sender authoritative engine; INFORM: receiver
  authoritative, discovery Report, dedup, response only after
  auth+allowlist+queue accept, ack=queued not persisted), syslog
  UDP+TCP RFC 3164/5424/6587. Allowlist default-deny (empty accepts
  nothing), per-source token bucket, bounded queue, batched WAL
  writes, stage counters received/accepted/queued/persisted/dropped/
  rejected. Event != alert: alert key (rule, device, instance),
  lifecycle persisted, ack != recovery. Ordered first-match rules
  (alert/clear/discard/event, hit counters), generic pack
  linkDown/linkUp/coldStart/authenticationFailure seeded. GUI
  Receivers settings + Rules + Events kind filter; API
  `/api/receivers`, `/api/event-rules` (+trap/syslog aliases),
  `/api/event-alerts`, RBAC + OpenAPI. BER hardening caps + fuzz
  corpus no-panic tests, linear regex compile-on-save, retention/
  indexes/truncated flag, bind failure = degraded (never crash),
  disable closes sockets, notification dedup before enqueue.
  Ports default 162/514 (privileged: use `cap_net_bind_service` or
  high ports 1620/5514 + redirect; never run whole app as root).
  v2c community / syslog are plaintext on wire. **Not
  hardware-verified**; flood gate measured scaled in E2E (see
  CAPTURE-LOG.md), full 5k msg/s x 60s soak not yet run.
- Alert state machine OK/PROBLEM/UNKNOWN + ack/silence/maintenance
  overlays, no-data != OK, hysteresis, dependency DAG, notification
  dedup/retry/backoff/rate-cap/dead-letter (webhook, Slack, Teams,
  Telegram, Discord, email SMTP+STARTTLS).
- Metrics rollups raw/1m/5m/1h/1d with retention + cardinality cap,
  range query API. Vault-lite AES-256-GCM secrets by ID, never
  returned. JSON import/export (secret IDs only).
- Auth: Argon2id, setup token, sessions (HttpOnly/SameSite + CSRF),
  scoped/expiring/revocable API keys, RBAC Admin/Operator/Viewer +
  L1 (Viewer+ack) / L2 (Operator) / L3 (Admin), login rate limit.

## Honest limits / deferred (labelled in GUI, not faked)
Docker + SSH-banner checks, YAML bulk import, WebSocket (SSE only),
multi-stage escalation, advanced SLA, LLDP/CDP,
NetFlow, agent, Prometheus scrape/remote_write, full PromQL, ML/AI,
HA/multi-tenancy, TOTP/SSO, Windows/macOS agent, WMI/IPMI/vSphere.
500 devices / 5,000 checks is a **design target, not a claim** until
the 24h soak gate passes. See `docs/LIMITS.md`, `docs/SEMANTICS.md`.

## Device-verified matrix
| Profile | Source | Device-verified |
|---|---|---|
| Standard MIBs (IF-MIB, ifXTable, HOST-RESOURCES, ENTITY-SENSOR) | RFC 2863/2790/3433 | No — not yet tested on real hardware |
| Cisco IOS (`profiles/cisco-ios.yaml`) | Vendor MIB docs | No — docs-based only |
| MikroTik (`profiles/mikrotik.yaml`) | Vendor MIB docs | No — docs-based only |
Nothing is device-verified yet. A profile tested on one model/firmware
will never be advertised as verified for a whole vendor family.

## SNMPv3 against your switch (step by step)
1. On the switch, note the SNMPv3 user: username, auth protocol
   (e.g. SHA), auth password, priv protocol (e.g. AES128), priv
   password, and context name if any (usually empty).
2. In ForgeProbe GUI -> API Keys page -> Secrets: add a secret, kind
   `snmpv3`, value `{"auth_password":"<switch auth password>","priv_password":"<switch priv password>"}`.
   Copy the secret ID shown in the table.
3. Devices page -> Add device: Host = switch IP, SNMP = `v3 authPriv`,
   Secret ID = the ID from step 2, v3 Username = switch username,
   v3 Auth = `sha1` (for SHA) or matching protocol, v3 Priv =
   `aes128` (or matching), v3 Context = empty unless switch uses one.
4. Checks page -> add an `snmp` check for that device, then Run.
   OK shows sysDescr + interface count; Interfaces page fills in.
5. If UNKNOWN: read the message — unknown user / wrong digest /
   decryption error / unsupported security level each name the field
   to fix. Capture on the lab host with
   `tcpdump -i any udp port 161 -w snmpv3.pcap` and add the user in
   Wireshark (Preferences -> Protocols -> SNMP -> Users Table) to
   verify decryption; log it in `CAPTURE-LOG.md`.

CLI one-shot (passwords via environment variable names, never argv):
```sh
export NF_AUTH='...' NF_PRIV='...'
./target/release/forgeprobe check --type snmp --target 10.0.0.2 \
  --snmp-version v3 --username monitor --auth-protocol sha1 \
  --priv-protocol aes128 --auth-password-env NF_AUTH \
  --priv-password-env NF_PRIV
```

## Test
```sh
cargo test
bash tests/e2e.sh
pip install pysnmp pysnmpcrypto   # independent interop, optional
python3 tests/interop_pysnmp.py
python3 tests/interop_live_pysnmp.py
python3 tests/interop_trap_pysnmp.py   # v3 trap sender interop
```

## Contributors
See [CONTRIBUTORS.md](CONTRIBUTORS.md). Owner: Deepak Singh; Muse is a contributor.

## License
Apache-2.0 — see [LICENSE](LICENSE).
