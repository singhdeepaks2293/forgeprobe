# ForgeProbe — agent notes
- Plan: ~/workspace/forgeprobe-plan-v2.md (3/3 AGREE). Local build
  only until owner says otherwise: no public repo, no production deploy.
- Read-only monitoring invariant: no SNMP SET, no config push, no SSH
  commands, HTTP checks GET/HEAD only. Never weaken this.
- Honest labels: deferred/unsupported must say so in GUI/API/README.
  SNMPv3 USM authPriv implemented v0.2 (src/snmp3.rs), interop-verified
  vs pysnmp + tshark decode (CAPTURE-LOG.md); not real-switch verified.
- Secrets: AES-256-GCM by ID, never returned/logged/exported.
- Discovery default-deny allowlist; never scan without it.
- Verify: cargo test + boot serve/--no-ui E2E before calling done.
  Packet capture + capture log for SNMP verification on real devices.
- GUI target: approved POC artifact forgeprobe-poc (15 sections).
