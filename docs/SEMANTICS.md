# Stale / missing / clock / DST semantics (frozen v0.1)
- Base states OK, PROBLEM, UNKNOWN. ACKED, SILENCED, MAINTENANCE are
  orthogonal overlays; precedence for notification suppression:
  MAINTENANCE > SILENCED > ACKED > base. GUI shows base + all overlays.
- No-data != OK. If no result for max(3x interval, 180s) a check is
  UNKNOWN/stale; alert-on-no-data is per-check opt-in (default on for
  push heartbeat, off otherwise). Missing sample neither increments
  fail nor recover counter; it increments missed counter only.
- Hysteresis: PROBLEM after N consecutive failures, recovery after M
  consecutive successes. UNKNOWN breaks neither streak (counters held,
  streak timestamps recorded).
- Deadlines (ack/silence/maintenance/notification retry) persist as
  UTC epoch seconds. Durations in-process use monotonic clock.
- Wall-clock jump: if |jump| > 60s detected, scheduler re-anchors due
  times to now+interval (no catch-up burst), timers fire once if their
  UTC deadline passed, event clock_jump recorded. No duplicate
  notification: dedup key includes alert id + transition seq.
- Maintenance windows store local time + IANA timezone name + UTC
  computed start/end. DST gap: start shifts forward to first valid
  instant; DST overlap: first occurrence. v0.1 computes UTC at create
  time using stored offset minutes if tz database unavailable in the
  binary; timezone name is retained and shown. (Honest limit.)
- Counter wrap/reset: 64-bit HC preferred; if counter decreases and
  sysUpTime also decreased or discontinuity flag, sample is a reset
  (rate UNKNOWN, not zero). 32-bit wrap assumed only if elapsed rate
  is physically plausible vs interface speed, else UNKNOWN.
- Unknown/stale/unsupported never stored or shown as healthy zero.

## SNMPv3 USM semantics
- Report PDU errors (unknown user, wrong digest, decryption error,
  unsupported security level) are UNKNOWN, never OK and not PROBLEM:
  they mean credential/config mismatch, not device down. No response /
  connection refused is PROBLEM. Local send permission errors are UNKNOWN.
- notInTimeWindow and unknownEngineIDs trigger one resync (adopt agent
  engineID/boots/time, re-derive localized keys) and one retry.
- EngineID/boots/time are cached per device in SQLite; cached engine
  time is projected forward by elapsed wall time. A rebooted device
  resyncs via the Report path above.
- Discovery SNMP (v2c or v3) is GET sysDescr/sysUpTime only, never walks.
- `aes192`/`aes256` = Reeder key extension (Cisco/net-snmp);
  `aes192-blumenthal`/`aes256-blumenthal` = Blumenthal extension.

## Trap/syslog receiver semantics (v0.3, experimental/lab)
- Event != alert. Events are immutable history; event alerts keyed
  (pair_group/rule, device, instance) e.g. linkUp ifIndex=2 clears
  only linkDown ifIndex=2. Ack/silence are overlays, never recovery.
  Rule edit/delete never erases history or retroactively reclassifies.
- Stage boundary: received -> allowlist/rate/auth/parse -> accepted
  -> queued (bounded) -> persisted (batched WAL). INFORM ack means
  queued, not durably persisted. Drops/rejects always counted by reason.
- Trap v3: sender authoritative engine, keys localized to sender
  engineID in packet, authPriv only. INFORM v3: receiver authoritative,
  discovery Report unknownEngineIDs, dedup (engine,user,request-id,source).
  Only outbound receiver packets are authenticated INFORM responses
  (plus discovery Report). No SET/config/SSH ever.
- Source IP is not cryptographic identity; v2c community and syslog
  are plaintext. Unknown sources only if explicitly allowed, never
  auto-create devices, unknown clear never clears a matched alert.
- received_at (UTC epoch) is canonical; sender timestamp stored raw.
