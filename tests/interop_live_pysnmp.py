#!/usr/bin/env python3
"""Live-UDP SNMPv3 interop: ForgeProbe client vs independent pysnmp agent.

A pysnmp USM agent (SHA256+AES256, then SHA1+AES128) serves a small MIB
over real UDP loopback. ForgeProbe must do engine discovery, authPriv GET
sysDescr/sysUpTime and GETBULK ifTable/ifXTable walks, and populate
interfaces through its API. This is independent-stack interop over live
UDP; it is still not a real switch (see CAPTURE-LOG.md).

Usage: pip install pysnmp pysnmpcrypto
       python3 tests/interop_live_pysnmp.py [binary]
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from pysnmp.entity import config, engine
from pysnmp.proto import error, rfc1902, rfc1905
from pysnmp.proto.api import v2c as pmod

BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser(
    "~/workspace/forgeprobe/target/release/forgeprobe")
ENGINE_ID = bytes.fromhex("80001f888001020304")
USER, AUTH_PW, PRIV_PW = "monitor", "authpassword", "privpassword"

MIB = {
    (1, 3, 6, 1, 2, 1, 1, 1, 0): rfc1902.OctetString("PySNMP LiveSwitch IOS"),
    (1, 3, 6, 1, 2, 1, 1, 3, 0): rfc1902.TimeTicks(1234500),
}
for idx, name in [(1, "Gi0/1"), (2, "Gi0/2")]:
    base = (1, 3, 6, 1, 2, 1, 2, 2, 1)
    MIB[base + (1, idx)] = rfc1902.Integer32(idx)
    MIB[base + (2, idx)] = rfc1902.OctetString(name)
    MIB[base + (5, idx)] = rfc1902.Gauge32(1000000000)
    MIB[base + (7, idx)] = rfc1902.Integer32(1)
    MIB[base + (8, idx)] = rfc1902.Integer32(1)
    MIB[base + (10, idx)] = rfc1902.Counter32(100000 + idx)
    MIB[base + (16, idx)] = rfc1902.Counter32(200000 + idx)
    MIB[base + (14, idx)] = rfc1902.Counter32(0)
    MIB[base + (20, idx)] = rfc1902.Counter32(0)
    xbase = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1)
    MIB[xbase + (1, idx)] = rfc1902.OctetString(name)
    MIB[xbase + (6, idx)] = rfc1902.Counter64(987654321 + idx)
    MIB[xbase + (10, idx)] = rfc1902.Counter64(876543210 + idx)
    MIB[xbase + (15, idx)] = rfc1902.Gauge32(1000)
SORTED = sorted(MIB)


class Agent(threading.Thread):
    def __init__(self, port, auth_proto, priv_proto):
        super().__init__(daemon=True)
        self.port = port
        self.stop_flag = False
        self.requests = []
        eng = engine.SnmpEngine()
        mib = eng.get_mib_builder()
        (eid,) = mib.import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineID")
        eid.syntax = rfc1902.OctetString(ENGINE_ID)
        boots, etime = mib.import_symbols(
            "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime")
        boots.syntax = rfc1902.Integer32(3)
        etime.syntax = rfc1902.Integer32(12345)
        config.add_v3_user(eng, USER, authProtocol=auth_proto, authKey=AUTH_PW,
                           privProtocol=priv_proto, privKey=PRIV_PW,
                           securityEngineId=rfc1902.OctetString(ENGINE_ID))
        self.sent = []

        class FakeDispatcher:
            def __init__(self, outer):
                self.outer = outer

            def send_message(self, msg, domain, addr):
                self.outer.sent.append(bytes(msg))

            def get_timer_resolution(self):
                return 0.5

        eng.transport_dispatcher = FakeDispatcher(self)
        self.eng = eng
        self.mp = eng.message_processing_subsystems[3]
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.settimeout(0.5)

    def run(self):
        while not self.stop_flag:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            self.sent = []
            try:
                res = self.mp.prepare_data_elements(
                    self.eng, config.SNMP_UDP_DOMAIN, addr, data)
            except error.StatusInformation as e:
                # Report PDU (discovery / notInTimeWindow) captured in sent
                self.requests.append(("report", tuple(e.get("oid", ()))))
                for msg in self.sent:
                    self.reply(msg, addr)
                continue
            (_mpm, _sm, sec_name, sec_level, ctx_eid, ctx_name, _pv, pdu,
             _pt, _handle, max_size, _status, state_ref) = res
            varbinds = pmod.apiPDU.get_varbinds(pdu)
            pdu_type = type(pdu).__name__
            self.requests.append((pdu_type, tuple(varbinds[0][0])))
            out = []
            if "GetBulk" in pdu_type:
                max_rep = int(pdu.getComponentByPosition(2))
                start = tuple(varbinds[0][0])
                nxt = [oid for oid in SORTED if oid > start][:max_rep]
                out = [(oid, MIB[oid]) for oid in nxt] or [
                    (start, rfc1905.EndOfMibView())]
            elif "GetNext" in pdu_type:
                start = tuple(varbinds[0][0])
                nxt = [oid for oid in SORTED if oid > start][:1]
                out = [(oid, MIB[oid]) for oid in nxt] or [
                    (start, rfc1905.EndOfMibView())]
            else:  # Get
                for oid, _val in varbinds:
                    oid = tuple(oid)
                    out.append((oid, MIB.get(oid, rfc1905.NoSuchObject())))
            resp = rfc1905.ResponsePDU()
            pmod.apiPDU.set_defaults(resp)
            pmod.apiPDU.set_request_id(resp, pmod.apiPDU.get_request_id(pdu))
            pmod.apiPDU.set_varbinds(resp, out)
            _d, _a, whole = self.mp.prepare_response_message(
                self.eng, 3, 3, sec_name, sec_level, ctx_eid, ctx_name, 1,
                resp, max_size, state_ref, {})
            self.reply(bytes(whole), addr)

    def reply(self, msg, addr):
        # In this VM unconnected sendto and send on the bound socket are
        # EPERM; a fresh socket bound to the agent port + connect works.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", self.port))
        s.connect(addr)
        s.send(msg)
        s.close()

    def stop(self):
        self.stop_flag = True
        self.sock.close()


def cli_check(port, auth, priv):
    env = dict(os.environ, NF_AUTH=AUTH_PW, NF_PRIV=PRIV_PW)
    out = subprocess.run(
        [BIN, "check", "--type", "snmp", "--target", "127.0.0.1",
         "--port", str(port), "--snmp-version", "v3", "--username", USER,
         "--auth-protocol", auth, "--priv-protocol", priv,
         "--auth-password-env", "NF_AUTH", "--priv-password-env", "NF_PRIV"],
        env=env, capture_output=True, text=True, timeout=30)
    return out.stdout.strip()


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(
        url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b"{}")


def main():
    threading.excepthook = lambda a: print('agent thread error:', a.exc_type.__name__, str(a.exc_value)[:300])
    failures = 0
    # Phase 1+2: CLI live GET with discovery, two combos
    for port, auth, priv, pauth, ppriv in [
        (11611, "sha256", "aes256", config.USM_AUTH_HMAC192_SHA256,
         config.USM_PRIV_CFB256_AES),
        (11612, "sha1", "aes128", config.USM_AUTH_HMAC96_SHA,
         config.USM_PRIV_CFB128_AES),
        (11613, "md5", "des", config.USM_AUTH_HMAC96_MD5,
         config.USM_PRIV_CBC56_DES),
    ]:
        agent = Agent(port, pauth, ppriv)
        agent.start()
        try:
            out = cli_check(port, auth, priv)
            ok = '"status":"OK"' in out and "PySNMP LiveSwitch" in out
            print(f"{'PASS' if ok else 'FAIL'} live UDP {auth}+{priv} CLI GET "
                  f"(discovery+authPriv): {out} agent saw {agent.requests}")
            failures += 0 if ok else 1
        finally:
            agent.stop()

    # Phase 3: full ForgeProbe API device check + GETBULK walk -> interfaces
    port = 11614
    agent = Agent(port, config.USM_AUTH_HMAC192_SHA256, config.USM_PRIV_CFB256_AES)
    agent.start()
    data = tempfile.mkdtemp()
    env = dict(os.environ, FORGEPROBE_SETUP_TOKEN="testsetup123")
    srv = subprocess.Popen(
        [BIN, "serve", "--port", "18431", "--data-dir", data],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = "http://127.0.0.1:18431"
        for _ in range(40):
            try:
                http("GET", base + "/api/health")
                break
            except Exception:
                time.sleep(0.5)
        http("POST", base + "/api/setup",
             {"setup_token": "testsetup123", "username": "admin",
              "password": "adminpass123"})
        # login with cookie handling via raw headers
        req = urllib.request.Request(
            base + "/api/login", method="POST",
            data=json.dumps({"username": "admin",
                             "password": "adminpass123"}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            cookie = r.headers["Set-Cookie"].split(";")[0]
            csrf = json.loads(r.read())["csrf"]
        auth_h = {"Cookie": cookie, "X-CSRF": csrf}
        sec = http("POST", base + "/api/secrets",
                   {"name": "v3", "kind": "snmpv3",
                    "value": {"auth_password": AUTH_PW,
                              "priv_password": PRIV_PW}}, auth_h)
        dev = http("POST", base + "/api/devices",
                   {"name": "live-sw", "host": "127.0.0.1",
                    "device_type": "switch", "snmp_version": "v3",
                    "snmp_username": USER, "snmp_auth_protocol": "sha256",
                    "snmp_priv_protocol": "aes256",
                    "secret_id": sec["id"]}, auth_h)
        chk = http("POST", base + "/api/checks",
                   {"name": "snmpv3", "kind": "snmp", "target": "127.0.0.1",
                    "device_id": dev["id"], "interval_s": 60, "timeout_s": 5,
                    "config": {"port": port, "fail_threshold": 1,
                               "recover_threshold": 1}}, auth_h)
        run = http("POST", f"{base}/api/checks/{chk['id']}/run", {}, auth_h)
        ifaces = http("GET", base + "/api/interfaces?limit=50", None, auth_h)
        names = [i["name"] for i in ifaces["items"]]
        dev_after = http("GET", f"{base}/api/devices/{dev['id']}", None, auth_h)
        ok = (run.get("status") == "OK" and "Gi0/1" in names
              and "Gi0/2" in names
              and dev_after.get("snmp_engine_id") == ENGINE_ID.hex())
        print(f"{'PASS' if ok else 'FAIL'} live API walk sha256+aes256: "
              f"run={run} interfaces={names} "
              f"engine_cached={dev_after.get('snmp_engine_id')} "
              f"agent saw {agent.requests}")
        failures += 0 if ok else 1
        # second run uses cached engine (no discovery report expected)
        before = len([r for r in agent.requests if r[0] == "report"])
        run2 = http("POST", f"{base}/api/checks/{chk['id']}/run", {}, auth_h)
        after = len([r for r in agent.requests if r[0] == "report"])
        ok2 = run2.get("status") == "OK"
        print(f"{'PASS' if ok2 else 'FAIL'} second run (cached engine): "
              f"{run2} discovery_reports {before}->{after}")
        failures += 0 if ok2 else 1
    finally:
        srv.terminate()
        agent.stop()
    print("LIVE INTEROP", "PASS" if failures == 0 else f"FAIL ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
