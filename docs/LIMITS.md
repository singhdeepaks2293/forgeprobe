# Frozen numeric defaults & maximums (v0.3)
| Item | Default | Min | Max |
|---|---|---|---|
| Bind | 127.0.0.1:8420 | - | explicit --bind only |
| Check interval | 60s | 5s (ICMP) / 20s others | 86400s |
| Check timeout | 5s | 1s | 30s, and < interval |
| Fail / recover threshold | 3 / 2 consecutive | 1 | 20 |
| Stale bound | max(3x interval, 180s) | - | 86400s |
| Fast / SNMP concurrency | 32 / 8 | 1 | 256 / 64 |
| Per-target concurrent checks | 2 | 1 | 8 |
| Scheduler queue | 4096, overrun skip+coalesce | - | hard cap |
| Discovery targets/job | - | 1 | 1024, allowlist required |
| Discovery pps / concurrency | 50 / 32 | 1 | 500 / 128 |
| SNMP walk rows / max-repetitions | 512 / 25 | 1 | 4096 / 50 |
| SNMP retries | 1 | 0 | 3 |
| HTTP redirects / body read | 5 / 1 MiB | 0 | 10 / 4 MiB |
| Metric series cardinality | 20000 series | - | hard cap, new series dropped+event |
| Retention raw/1m/5m/1h/1d | 7d/30d/90d/365d/730d | 1d | 730d |
| Metric query range / points | 7d / 2000 | - | 730d / 5000 |
| API page size | 100 | 1 | 500 |
| Login attempts | 5 per 5 min per user+IP, lock 15 min | - | - |
| Session / API key expiry | 12h / 90d | 1h / 1d | 7d / 365d |
| Heartbeat token rate / expiry | 60/min / 90d | - | 600/min / 365d |
| Status page rate | 120/min per IP+slug | - | - |
| Notification retry | 5 attempts, backoff 30s*2^n cap 30m | - | dead-letter after |
| Notification rate cap | 60/hour/channel | 1 | 600 |
| Ack / silence duration | 1h / 1h | 5m | 7d |
| Devices / checks design target | 500 / 5000 (NOT a claim until 24h soak) | - | - |
| SNMPv3 username / context | - | 1 char | 32 / 64 chars |
| SNMPv3 auth/priv password | - | 8 chars (USM) | - |
| SNMPv3 msgMaxSize advertised | 65507 | - | - |
| SNMPv3 resync retries | 1 (notInTimeWindow/unknownEngineID) | 0 | 1 |
| Receiver trap/syslog | OFF, ports 162/514 | high ports 1620/5514 unprivileged | allowlist empty = accept nothing |
| Receiver rate / queue | 1000/s/source, queue 4096 | 1 / 16 | 100000 / 65536, drop+counter when full |
| Receiver packet / varbinds / string / OID arcs | 64KiB / 64 / 8KiB / 128 | - | hard caps, parse_failed counter |
| Receiver retention matched / unknown / rows | 30d / 7d / 500k | 1d / 1d / 1000 | truncated_history flag when capped |
| Event rules | generic pack 4 seeded | - | 200 rules, regex 512 chars compile-on-save |
| INFORM dedup | 120s TTL, ack=queued | - | duplicate acked again, no second event |
