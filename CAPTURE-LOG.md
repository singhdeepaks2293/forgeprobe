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
