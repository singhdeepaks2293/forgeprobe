# Capture log — SNMPv3 USM verification

Standing rule: test protocols from the wire, document symptom / evidence /
root-cause reasoning / fix / verification capture.

## 2026-12-18 — SNMPv3 authPriv implementation (v0.2)

### Symptom / goal
v0.1 returned explicit `UNKNOWN: unsupported` for SNMPv3. Owner's
production switch uses SNMPv3 authPriv (SHA/AES typical), and reference
products (Zabbix/Checkmk/…) interoperate with real devices — our
replication must interoperate too, not only pass own-code mock tests.

### Capture attempt in this VM (honest limitation)
```
$ tcpdump -i lo -n udp port 11611 -c 2 -w /tmp/live.pcap
tcpdump: lo: You don't have permission to perform this capture on that device
(socket: Operation not permitted)
$ python3 -c 'socket.socket(AF_PACKET, SOCK_RAW, ...)'
PermissionError: [Errno 1] Operation not permitted
```
Live packet capture is impossible in this VM. Also note UDP quirks here:
unconnected `sendto` and send on a bound socket return EPERM, while
connected UDP send/recv on loopback works. Verification therefore used
(1) a synthesized pcap of our exact request bytes decoded by tshark with
USM credentials, and (2) live UDP exchange with an independent pysnmp
agent. A real capture on the lab host against the real switch is still
owed before calling this device-verified:
`tcpdump -i any udp port 161 -w snmpv3.pcap`, decrypt in Wireshark via
Preferences → Protocols → SNMP → Users Table.

### Evidence 1 — tshark independent decode (fixture pcap)
Fixture: `tests/fixtures/snmpv3-sha1-aes128-getbulk.pcap`
(our SHA1+AES128 GetBulk ifTable request, test user `monitor`,
engineID `80001f888001020304`, boots 3, time 12345).
```
$ tshark -r tests/fixtures/snmpv3-sha1-aes128-getbulk.pcap \
    -o 'uat:snmp_users:"","monitor","SHA1","<test auth pw>","AES","<test priv pw>"' -V
    msgFlags: 07  (Reportable, Encrypted, Authenticated)
    msgSecurityModel: USM (3)
    msgAuthoritativeEngineBoots: 3
    msgAuthoritativeEngineTime: 12345
    msgUserName: monitor
    msgAuthenticationParameters: 1ebad7111e0d9b86507641de
        [Authentication: OK]
    msgPrivacyParameters: 1122334455667789
            Decrypted ScopedPDU: 3029...a51a... (getBulkRequest)
                        request-id: 4242, max-repetitions: 25
                        variable-bindings: 1.3.6.1.2.1.2.2.1 (ifTable)
```
Wireshark verified our HMAC and decrypted our AES-CFB scopedPDU.

### Evidence 2 — pysnmp byte-level interop (`tests/interop_pysnmp.py`)
Independent stack (pysnmp 7.1.37 + pysnmpcrypto), both directions:
our request authenticated+decrypted by pysnmp agent; pysnmp Response
verified+decrypted by our parser; discovery probe → pysnmp Report
unknownEngineIDs → our parser reads engineID/boots/time.
Result: PASS discovery + sha1/aes128, sha256/aes256 (Reeder),
md5/des, sha512/aes256-blumenthal, sha224/aes192,
sha384/aes192-blumenthal.

### Evidence 3 — pysnmp live UDP agent (`tests/interop_live_pysnmp.py`)
Real UDP loopback, pysnmp agent serving sysDescr/sysUpTime/ifTable/
ifXTable. ForgeProbe performed engine discovery (Report), authPriv GET,
GETBULK walks; interfaces Gi0/1, Gi0/2 populated via API; engineID
cached in SQLite; second run needed no discovery.
Result: PASS sha256+aes256, sha1+aes128, md5+des (CLI) and full API
walk sha256+aes256.

### Root-cause notes during bring-up
- First live attempt: discovery Report reached us and the authPriv GET
  reached the agent, but the agent's reply send hit VM EPERM on the
  bound socket. Fix in the test agent only: reply from a fresh socket
  bound to the agent port + connect. No product code change.
- pysnmp initially answered notInTimeWindow when agent boots/time did
  not match the packet — confirming auth was checked and time window
  enforced by the independent stack.

### What remains unverified
- Real switch (owner's SHA/AES device): not yet tested.
- Real packet capture on lab host: owed (command above).
- net-snmp snmpd interop: not installed in VM; pysnmp + tshark used
  as the independent stacks instead.
- AES192/256 against Cisco hardware specifically: Reeder extension
  verified vs pysnmp's Cisco-OID implementation, not vs hardware.

## 2026-12-18 — Trap + syslog receiver (v0.3, experimental/lab)

### Symptom / goal
Lab GUI showed no trap events: v0.2 had polling only, no UDP 162
listener. Owner asked traps/syslog first (GUI fix pack later).
Plan v2 SHA 434e24e7, 3/3 AGREE. Receiver must interoperate with
independent senders, not only own-code mocks.

### Capture attempt in this VM (honest limitation)
```
$ tcpdump -i lo -n udp port 11620 -c 1 -w /tmp/live.pcap
tcpdump: lo: You don't have permission to perform this capture on that device
(socket: Operation not permitted)
$ python3 -c 'socket.socket(socket.AF_PACKET,socket.SOCK_RAW)'
PermissionError: [Errno 1] Operation not permitted
```
Live capture impossible in VM (tshark 4.2.2 / tcpdump 4.99.4 installed,
permission denied). Lab-host capture still owed before any
hardware-verified claim:
`tcpdump -i any -n 'udp port 162 or udp port 514 or tcp port 514' -w receiver.pcap`
then Wireshark SNMP Users Table for v3 authPriv decrypt check.

### Evidence 1 — tshark decode fixture pcap
Fixture `tests/fixtures/trap-syslog-v03.pcap` (synthesized exact sender
bytes: v2c linkDown, v2c INFORM linkUp, v1 generic linkDown, syslog
3164 LOCAL0.ERR):
```
$ tshark -r tests/fixtures/trap-syslog-v03.pcap \
    -d udp.port==11620,snmp -d udp.port==15514,syslog
1 SNMP snmpV2-trap sysUpTime snmpTrapOID ifIndex.2 ifOperStatus.2
2 SNMP informRequest sysUpTime snmpTrapOID ifIndex.2 ifOperStatus.2
3 SNMP trap iso.3.6.1.4.1.99999 ifIndex.3 ifOperStatus.3
4 Syslog LOCAL0.ERR: Dec 18 12:24:43 core-sw link: link down eth0
```

### Evidence 2 — independent pysnmp v3 trap sender
`tests/interop_trap_pysnmp.py` (pysnmp 7.1.38 + pysnmpcrypto):
authPriv SHA1+AES128 linkDown trap accepted, sender-engine
localization, generic rule PROBLEM ifIndex=4, wrong-password trap
rejected+counted, password absent from events. VM unconnected UDP
sendto EPERM shim: forward via connected socket, inject response.
Gap: pysnmp hlapi INFORM discovery — our Report unknownEngineIDs
(receiver authoritative engine, echoed msgID/request-id, Counter32)
is returned but pysnmp still reports UnknownEngineID and never sends
authPriv INFORM; v3 INFORM ack interop NOT proven. v2c INFORM
dedup/ack covered in E2E.

### Evidence 3 — E2E sender + flood (scaled)
`tests/e2e.sh` + `tests/send_trap_syslog.py`: v2c/v1 traps, wrong
community, malformed, syslog UDP 3164 + TCP octet/LF 5424, instance
pairing linkUp if2 clears only if2, ack != recovery, lifecycle,
INFORM duplicate dedup, disable closes socket. Flood scaled:
1000 syslog UDP at requested 5000/s, health during flood measured
in E2E output (<0.1s in runs). Full gate 5000 msg/s x 60s HTTP
p99<200ms RSS plateau NOT run — scaled only, documented hardware
gate still owed on lab host.

### Root-cause notes during bring-up
- INFORM authoritative engine: trap sender authoritative, INFORM
  receiver authoritative (RFC 3414). Added persisted receiver
  engineID/boots, discovery Report, authPriv-only v3 receiver,
  context-name check.
- Response source port: reply from receiver socket primary,
  connected ephemeral fallback where unconnected sendto restricted.
  Destination always authenticated source only (no reflector).

### What remains unverified
- Real switch/firewall trap+syslog, net-snmp snmptrap sender.
- v3 INFORM ack vs independent sender (pysnmp gap above).
- Lab packet capture UDP 162/514 + Wireshark v3 decrypt.
- Full flood gate 5k/s x 60s p99/RSS on documented hardware.

## 2026-12-18 lab v0.3 trap+syslog (192.168.1.18, high ports)
Symptom: syslog accepted 3/3, trap auth_failed 4/4, no trap events.
Capture: /tmp/forgeprobe-v03-trap-syslog.pcap 12 pkts + resend 3 pkts
(linkDown/linkUp UDP1620, syslog UDP5514), 0 dropped — packets reached
receiver, so wire/sender fine; rejection was auth matching.
Root cause: several devices share host 127.0.0.1; match_device returned
first (secret-less drone), never the localhost v2c/public device.
Fix c11532a: prefer SNMP-configured device with secret on shared IP.
Verification capture /tmp/forgeprobe-v03-fix.pcap: 3 pkts, 0 dropped
(trap1620 x2, syslog5514 x1). GUI: trap accepted/persisted 2/2
auth_failed 0, syslog 1/1, linkDown alert -> linkUp clear ifIndex=1,
event alert OK. Sender simulated (tests/send_trap_syslog.py), not
real switch/firewall — hardware trap/syslog still unverified.
