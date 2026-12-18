# Clean-room design — SNMP trap + syslog receiver (v0.3)

Status: implemented v0.3 experimental/lab only, default OFF, not
hardware-verified. Actual modules: `src/receiver.rs` (config, BER/
syslog parsers, counters) + receiver manager/handlers in
`src/main.rs`, reusing `src/snmp3.rs`. Test traffic:
`tests/send_trap_syslog.py` (stdlib-only sender, hand-rolled BER).

## 1. Clean-room rules and allowed sources

ForgeProbe is Apache-2.0. Several reference products are GPL/AGPL, so
their source must never be read, copied, or paraphrased into this
codebase. This design is derived only from:

- IETF RFCs (public standards, freely implementable):
  - RFC 3411 — SNMP architecture (notification originator/receiver roles)
  - RFC 3412 — message processing and dispatching
  - RFC 3413 — SNMP applications (notification receiver application)
  - RFC 3414 — User-based Security Model (USM) for SNMPv3
  - RFC 3415 — View-based Access Control Model (VACM)
  - RFC 3416 — protocol operations (Trap-PDU, InformRequest-PDU)
  - RFC 3417 — transport mappings (UDP, notification port 162)
  - RFC 3418 — SNMP MIB (sysUpTime, snmpTrapOID, snmpTrapEnterprise)
  - RFC 3584 — coexistence of SNMPv1/v2/v3 (generic-trap mapping)
  - RFC 1157 — SNMPv1 (Trap-PDU format)
  - RFC 2863 — IF-MIB (linkUp/linkDown, ifIndex, ifOperStatus)
  - RFC 3164 — BSD syslog protocol (informational, de facto format)
  - RFC 5424 — syslog protocol (structured data)
  - RFC 5425 — syslog over TLS (deferred, see §9)
  - RFC 5426 — syslog over UDP
  - RFC 6587 — syslog over TCP (octet-counting / non-transparent framing)
- Public *behaviour* documentation of reference products (what the
  feature does from an operator's seat — manuals, docs sites), used
  only for the adopt/reject comparison in §10. No source code, no
  templates, no rule packs, no MIB files copied from them.
- Standard MIB object definitions by OID number as published in the
  RFCs above. We store OID strings and our own labels; we do not
  bundle vendor MIB files.

If a future contributor needs a behaviour that is only documented in
GPL/AGPL source, the answer is to design it from the RFC instead and
note the decision here.

## 2. Scope and invariants

In scope for v0.3:

- Receive SNMPv1 traps, SNMPv2c traps, SNMPv3 traps/informs (USM,
  reusing the v0.2 `src/snmp3.rs` crypto), syslog over UDP and TCP
  (RFC 3164 + RFC 5424).
- Normalise every accepted message into one event record, correlate
  it to a known device/interface where possible, feed the existing
  alert state machine (OK / PROBLEM / UNKNOWN, ack, silence,
  maintenance) and the Events/Logs GUI + API + SSE stream.
- Counters for everything dropped, with a reason. Silence is a bug:
  a receiver that quietly eats packets is worse than none.

Invariants that do not move:

- **Read-only monitoring.** The receiver never sends SNMP SET, never
  pushes config, never runs commands. The single outbound packet it
  may ever send is the protocol acknowledgement to an SNMP
  InformRequest (a Response-PDU echoing request-id and varbinds,
  RFC 3416 §4.2.7) — that is delivery confirmation, not device
  control. Traps and syslog get no reply at all (no amplification
  surface).
- **Default off, default deny.** Listeners are disabled until an
  admin enables them; sources are matched against an allowlist
  (device inventory and/or explicit CIDRs) before an event can raise
  an alert. Unknown sources land in an "unidentified" bucket with
  counters — they never auto-create devices (same rule as
  discovery).
- **Secrets by ID.** Trap communities and SNMPv3 users reference
  vault secrets; community strings are never stored in event rows,
  never logged, never returned by the API.
- **Honest labels.** Until verified against a real device, the GUI
  says "trap/syslog receiver: lab-verified only" exactly like SNMP
  polling does today.

Out of scope for v0.3: NetFlow/IPFIX/sFlow, syslog relay/forwarding
to other collectors, full-text log analytics, trap-to-ticket
automation, TLS syslog (RFC 5425, designed-for but deferred),
SNMPv3 inform with engine discovery *initiated by us* beyond the
Report exchange the sender starts.

## 3. Architecture

```mermaid
flowchart LR
  DEV["Devices / hosts"] -->|"UDP 162 traps"| TRAP["Trap listener<br/>BER parse, community/USM check"]
  DEV -->|"UDP 514 / TCP 514 syslog"| SYS["Syslog listener<br/>3164/5424 parse, 6587 framing"]
  TRAP --> Q["Bounded queue<br/>per-source rate limit"]
  SYS --> Q
  Q --> NORM["Normaliser<br/>device/interface correlation<br/>severity + fingerprint"]
  NORM --> DB[("SQLite<br/>events, alerts")]
  NORM --> ALERT["Alert state machine<br/>OK/PROBLEM/UNKNOWN"]
  ALERT --> NOTIF["Notifications<br/>(existing pipeline)"]
  DB --> API["REST API + SSE + GUI Events"]
  TRAP -.->|"Inform ack only"| DEV
```

Implemented modules: `src/receiver.rs` (config, hardened BER trap
decode, syslog 3164/5424/6587 parsers, counters, allowlist, token
bucket; pure functions over `&[u8]`, fuzz-corpus tested) + manager,
writer, rules/alerts and API/GUI wiring in `src/main.rs`/`src/ui.html`.

Threading: one receive loop per listener socket that does the
minimum — recv, stamp receive-time + source, try-send into a
bounded channel — and a worker that parses, correlates, and
batch-writes to SQLite. A slow DB or a flood must never block the
socket loop longer than one recv; when the queue is full we drop
and increment `dropped_queue_full` (UDP senders will not wait for
us anyway).

Ports: 162/514 are privileged (<1024). The binary must not demand
root: config allows any port, docs show the two honest options —
`setcap cap_net_bind_service=+ep` on the binary, or run on
1162/1514 behind a port redirect. Default config examples use
1162/1514 so a first run works unprivileged. Binding beyond
loopback is explicit opt-in, same as the HTTP bind rule.

## 4. SNMP trap receiver

### 4.1 Message handling

- Accept datagrams up to 64 KiB at the socket; parse at most the
  first 16 KiB and drop larger as `oversized` (real traps are
  small; RFC 3412 engines must handle 484-octet messages, devices
  rarely exceed a few KiB). Cap varbinds at 100, OID arcs at 128,
  single OCTET STRING at 4 KiB in storage (truncate + flag).
- BER decoder is strict where ambiguity is dangerous, tolerant
  where devices are sloppy:
  - Reject: indefinite-length form (0x80), length-of-length > 4,
    declared length beyond the datagram, trailing garbage after
    the outer SEQUENCE, unknown PDU tag, version not in {0, 1, 3}.
    Each is a distinct drop counter (the sender's `malformed`
    kinds map 1:1 onto these).
  - Tolerate: non-minimal INTEGER/OID encodings from old firmware
    (accept, normalise), missing ifIndex varbind on link traps
    (event still recorded, interface unknown).
- v1 Trap-PDU (tag 0xA4): enterprise OID, agent-addr, generic-trap
  0–6, specific-trap, time-stamp, varbinds (RFC 1157). Map generic
  traps to their v2 snmpTrapOID equivalents per RFC 3584 §3
  (2 → linkDown `1.3.6.1.6.3.1.1.5.3`, 3 → linkUp `...5.4`, etc.)
  so v1 and v2c events share one rule/correlation path; keep the
  original enterprise/specific values on the event row.
- v2c Trap-PDU (tag 0xA7): first varbinds sysUpTime.0
  (`1.3.6.1.2.1.1.3.0`) and snmpTrapOID.0
  (`1.3.6.1.6.3.1.1.4.1.0`) per RFC 3416 §4.2.6. A trap missing
  snmpTrapOID.0 is recorded as unidentified-type, not dropped —
  some agents send enterprise traps sloppily — but it cannot raise
  a PROBLEM by itself.
- InformRequest-PDU (tag 0xA6): same varbind rules; reply with
  Response-PDU (0xA2), same request-id and varbinds, error-status
  noError. Duplicate informs (same source + request-id within
  60 s) are acked again but stored once — that is the sender
  retrying because our first ack was lost, which is exactly what
  informs exist for.

### 4.2 Authentication and trust

- **v1/v2c community** is a plaintext shared string, not security.
  Treat it as a coarse filter: configured communities live in the
  vault, compared in constant time; unknown community → drop +
  counter, no response (responding would confirm the listener and
  invite guessing). Per-device community override is allowed;
  a trap from device A's IP with device B's community is dropped
  as `community_mismatch`, because on a shared LAN that means
  spoofing or misconfiguration and either way an operator should
  see the counter move.
- **v3 USM** (RFC 3414): for traps the *sender* is the
  authoritative engine, so the receiver validates auth/priv with
  the sender's engineID/boots/time from the message, using the
  configured user (username allowlist per device or global).
  Unknown user / bad digest / decryption failure → drop + counter
  with the same operator-facing wording as the polling path.
  Time-window checks apply to informs; for unacknowledged traps
  we accept-and-flag `stale_time` rather than drop, because a
  rebooted switch with reset boots still has a real linkDown to
  tell us about — but the flag is on the event so nobody mistakes
  it for a fully verified message. (This is a deliberate,
  documented deviation from strict window enforcement for
  unconfirmed notifications; informs stay strict.)
- **Source identity comes from the packet, not the payload.**
  agent-addr (v1) and any hostname varbind are hints only; the
  event's device is matched by source IP against inventory.
  UDP source spoofing is possible on a LAN — the docs must say so
  plainly and recommend source allowlists + v3 authPriv where it
  matters. We never claim a v1/v2c trap is "authenticated".

### 4.3 Correlation and alert semantics

- linkDown/linkUp correlate by (device, ifIndex) — ifIndex from
  the `ifIndex.<n>` varbind, cross-checked against the interface
  table the poller already maintains; ifDescr/ifName varbinds, when
  present, are display data and a secondary match key if ifIndex
  is absent. linkDown raises PROBLEM on that interface;
  linkUp resolves the matching open linkDown. A linkUp with no
  open linkDown is an informational event, not an error.
- Flap damping: N linkDown/linkUp transitions for one interface
  inside a window (default 5 in 5 min, configurable) collapse into
  one "flapping" PROBLEM and stop paging per-transition; the raw
  events are still stored. This mirrors what operators expect from
  every reference product without copying any one's rule syntax.
- coldStart/warmStart: informational + a hint to the poller to
  refresh sysUpTime/interfaces soon (counters may have reset).
  authenticationFailure: PROBLEM at warning severity — someone is
  probing the device or a community is wrong somewhere.
- Enterprise traps: stored, shown, searchable; they raise alerts
  only via operator-defined rules (match snmpTrapOID prefix +
  optional varbind condition → severity). No bundled vendor rule
  pack in v0.3 — rules are the operator's, stored in our schema.
- Dedup/fingerprint: hash of (device, trap OID, ifIndex,
  normalised varbind subset) — repeats inside a short window
  increment a repeat counter on the open event instead of creating
  rows. sysUpTime/request-id are excluded from the fingerprint.

## 5. Syslog receiver

### 5.1 Parsing

- Auto-detect per message: `<PRI>1 ` prefix → RFC 5424; otherwise
  RFC 3164. PRI must be 0–191 (facility 0–23, severity 0–7);
  invalid PRI → drop + counter, never guess.
- RFC 5424: strict header fields (TIMESTAMP, HOSTNAME, APP-NAME,
  PROCID, MSGID, structured data with `\"` `\\` `\]` unescaping,
  optional UTF-8 BOM before MSG). `-` NILVALUEs become NULLs.
  Bad structured data → keep the message, flag `sd_parse_error`,
  store raw SD text; losing the whole log line over one bad SD
  element helps nobody.
- RFC 3164: lenient by necessity — `Mmm dd hh:mm:ss` (day may be
  space-padded), hostname, `tag[pid]:` or `tag:`; anything that
  does not fit still stores as a raw message with severity from
  PRI and flag `parse_partial`. Year is absent in 3164: infer the
  most recent year that does not put the timestamp in the future
  beyond a small skew allowance, and record that we inferred it.
  Timezone is absent too: assume receiver-local, flag it.
- Both: receive-time (our clock) is always stored alongside the
  sender-claimed timestamp; ordering and retention use
  receive-time. Sender clocks lie; ours is the one we can defend.
- Length caps: accept up to 8 KiB per message (RFC 5426 requires
  receivers to handle at least 480 octets and recommends 2048;
  RFC 3164 says 1024 — real devices exceed both). Longer → store
  truncated at cap with flag, count `truncated`. Message text is
  stored as bytes-decoded-lossy UTF-8; the GUI escapes on render
  (log lines are attacker-controlled text — no raw HTML, ever).

### 5.2 Transport

- UDP (RFC 5426): one message per datagram. A datagram containing
  embedded newlines is one message with newlines, not several —
  splitting would invent events the sender did not send.
- TCP (RFC 6587): octet-counting framing is the supported
  default (`<len> SP <msg>`); LF (non-transparent) framing is
  accepted because half the world's senders only do that.
  Framing is detected per connection from the first byte
  (digit → octet-counting, `<` → LF) and fixed for that
  connection; mixing mid-stream is a protocol error → close +
  counter. Caps: max frame 64 KiB, per-connection idle timeout
  (default 300 s), max concurrent connections (default 256),
  per-source connection rate limit. A partial frame at close is
  counted and discarded, not stored as a message.
- TLS (RFC 5425) is deferred: the parser/framing layer is
  transport-agnostic so adding a TLS listener later does not
  change event handling. Until then the docs say plainly that
  syslog on the wire is unauthenticated and unencrypted.

### 5.3 Alert semantics

- Severity mapping default: emerg/alert/crit → PROBLEM (critical),
  err → PROBLEM, warning → PROBLEM (warning) only if a rule says
  so, notice/info/debug → stored event only. Raw severity alone
  paging people for every `err` line is how alert fatigue starts,
  so v0.3 ships with rules: match (device or source CIDR, app,
  severity ceiling, substring/regex on message) → severity +
  optional auto-resolve pattern (e.g. "link down" resolved by
  "link up" from the same source/app). Regexes are operator
  input: compile once, cap pattern length, run with a timeout /
  linear-time engine settings so a bad regex cannot wedge the
  worker.
- Hostname field never identifies the device (spoofable, often
  wrong); source IP does. Hostname is display/search data.

## 6. Storage

One `events` table for both protocols (they are the same thing to
an operator: "something told us X at time T"):

| Column | Notes |
|---|---|
| `id`, `received_at` | our clock, indexed |
| `source_ip`, `device_id` (nullable) | NULL = unidentified bucket |
| `protocol` | `snmpv1` / `snmpv2c` / `snmpv3` / `syslog-udp` / `syslog-tcp` |
| `kind` | trap OID or syslog app/msgid, normalised |
| `severity` | mapped severity, plus raw PRI/generic kept separately |
| `interface_id` (nullable) | correlated interface, if any |
| `summary`, `detail_json` | human line + varbinds/SD as JSON |
| `fingerprint`, `repeat_count`, `first_seen`, `last_seen` | dedup |
| `flags` | `stale_time`, `parse_partial`, `truncated`, … |
| `raw_hash` | SHA-256 of the datagram/frame; raw bytes themselves only in a capped ring (default off) for debugging, because raw traps can contain community strings — if enabled, v1/v2c raw storage is redacted at the community offset or refused. Default: hash only. |

Retention: configurable days + max rows, same rollup/retention
machinery as metrics; unidentified-source events get shorter
retention and a hard row cap so a spoof flood cannot fill the disk.
Indexes: `(received_at)`, `(device_id, received_at)`,
`(fingerprint, last_seen)`.

## 7. Flood and abuse handling

The sender's `--flood N --rate PPS` mode exists to prove this
section. Defences, in order of where a packet meets them:

1. Socket receive buffer sized up (SO_RCVBUF, best effort) so
   bursts land in the kernel, not on the floor — while accepting
   that UDP loss under true flood is counted, not hidden
   (compare sender count vs `received + dropped_*` counters).
2. Per-source token bucket (default generous, e.g. 1000 msg/s
   burst 2000, configurable per device): excess dropped +
   `dropped_rate_limit`. One broken device screaming linkDown
   must not starve everyone else.
3. Bounded parse queue (§3) with drop counter.
4. Parse budget: caps in §4.1/§5.1 bound CPU per message; no
   allocation proportional to a declared length before the bytes
   are proven present (the `bad-length` malformed kind is the
   regression test).
5. Storage caps (§6) bound disk; alert notification pipeline
   already has dedup/rate-cap/dead-letter, and trap-driven alerts
   go through it unchanged — a flood of distinct traps must not
   become a flood of pages.

Counters exposed in API + `/metrics`: received, accepted, and
dropped-by-reason per protocol; queue depth; per-source top
talkers. If it is not counted, it did not happen — that is the
debugging contract.

## 8. API / GUI surface

- `GET /api/events?device=&protocol=&severity=&since=&q=` —
  paged, RBAC Viewer+.
- `GET /api/events/unidentified` — unknown sources with counts and
  last-seen, plus one-click "assign to device / allowlist CIDR"
  (Admin) — assignment is an operator decision, never automatic.
- `GET/PUT /api/settings/receivers` — enable/disable, bind, ports,
  allowlists, rate limits, retention (Admin; changes audited).
- `GET/POST/PUT/DELETE /api/event-rules` — trap/syslog match →
  severity/auto-resolve rules (Operator+ to edit).
- SSE: new PROBLEM-grade events push on the existing
  `/api/events/stream`; informational events do not (stream stays
  signal, not syslog tail). A live tail view, if added, is a
  separate explicitly-opened stream with its own cap.
- GUI: Events/Logs section gains protocol/severity/device filters
  and the unidentified bucket; receiver settings live in Settings
  with the honest-label banner until device-verified.

## 9. Deferred, labelled as such

Syslog over TLS (RFC 5425) and mutual-TLS sender identity;
SNMPv3 trap users provisioned per-device in GUI beyond vault
reference; vendor trap rule packs; syslog forwarding/relay;
full-text search beyond substring/regex on retained rows;
multi-node receiver HA. Each appears in the GUI/README deferred
list, not silently absent.

## 10. Reference products — adopt / reject

Behaviour-level comparison from public documentation only (§1).
"Reference" describes what the product does for operators, not how
its code works.

| Product | What it does (public docs) | Adopt | Reject / do differently |
|---|---|---|---|
| Zabbix | SNMP traps via external `snmptrapd` + a receiver script writing to a trapper item (`snmptrap[...]`), regex extraction into items/triggers; log monitoring is agent/file based, no built-in syslog server | Trap → item/alert correlation; regex extraction as an operator rule | External daemon + script + file handoff as the architecture — ForgeProbe is one binary; receiver is in-process. No bundled trap templates copied |
| Checkmk | Event Console: built-in syslog (UDP/TCP) and SNMP trap reception, rule-based classification, counting/flap handling, archiving | One event console for both protocols; rule classification; repeat counting; flap damping | Their rule-pack content and Event Console internals (GPL) — our rules/schema are our own, smaller |
| Prometheus ecosystem | Core Prometheus polls; traps/syslog handled by separate exporters (e.g. snmp_notifier-style trap→Alertmanager bridges, syslog/grok exporters) | Honest separation: events are not metrics; alert routing/dedup discipline | Exporter-per-protocol sprawl for a single-binary product; we ingest natively but keep events out of the metrics rollup tables |
| Netdata | Per-second metrics agent; log/trap ingestion is not its core model (collectors/exporters around it) | Nothing structural for receivers; keep its lesson that the GUI must show drop/lag counters live | Treating high-cardinality log lines as metrics |
| Uptime Kuma | Uptime checks + push heartbeat; no SNMP trap or syslog receiver | Push-style "device tells us" UX expectation: unidentified senders must be visible and easy to adopt | — (nothing to adopt for protocol handling; absence confirms this is differentiator scope, not table stakes) |

Net design choice: Checkmk-shaped *operator model* (one event
console, rules, counting) with Zabbix-shaped *correlation*
(trap → monitored object → trigger), implemented from the RFCs in
one Rust binary, with Prometheus-style honesty about what events
are not.

## 11. Verification plan (before "done" is claimed)

1. Unit: BER decoder + syslog parsers against byte fixtures,
   including every `malformed` kind from the sender and truncated
   variants at every length of a valid trap (no panics, ever —
   parser is fuzzed with random bytes in CI).
2. Loopback E2E with `tests/send_trap_syslog.py`: v2c linkDown →
   PROBLEM on the right interface, linkUp → resolved; v1 generic
   mapping; syslog 3164/5424 over UDP and TCP (both framings);
   unknown community/source dropped + counted; flood run
   (e.g. 10k @ 1000 pps) with received+dropped accounting matching
   the sender count within UDP loss, and the GUI/API still
   responsive during it.
3. Independent decode: capture the sender's packets and decode
   with tshark/Wireshark (SNMP + syslog dissectors) and, for v3,
   pysnmp as an independent sender — our encoder agreeing with
   our decoder proves nothing alone.
4. Packet capture per standing rule: on the lab host (this VM
   cannot capture — see CAPTURE-LOG.md), `tcpdump -i any
   udp port 162 or port 514 -w traps.pcap`, documented in
   CAPTURE-LOG.md with symptom/evidence/root-cause/fix/verify.
5. Real device: one switch sending linkDown/linkUp + syslog to
   the lab receiver, GUI screenshots in the step-by-step guide.
   Until then: "lab-verified only", never "device-verified".
