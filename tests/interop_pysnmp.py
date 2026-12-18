#!/usr/bin/env python3
"""Independent SNMPv3 interop verification against pysnmp (not our code).

UDP sockets are blocked in the build VM (sendto -> EPERM), so messages are
exchanged in-memory at the byte level with a real pysnmp agent engine:
  1. our discovery probe  -> pysnmp must answer Report unknownEngineIDs
  2. our authPriv GetBulk -> pysnmp agent must authenticate + decrypt it
  3. pysnmp authPriv Response (sysDescr/sysUpTime/ifTable rows)
                           -> our parser must verify + decrypt it
This proves wire-format/crypto interoperability with an independent stack.
It does NOT prove live UDP transport or a real switch; that remains lab work.

Usage: pip install pysnmp pysnmpcrypto; python3 tests/interop_pysnmp.py [binary]
"""
import os
import subprocess
import sys

from pysnmp.entity import config, engine
from pysnmp.proto import error, rfc1902, rfc1905
from pysnmp.proto.api import v2c as pmod

BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser(
    "~/workspace/forgeprobe/target/release/forgeprobe")
ENGINE_ID = bytes.fromhex("80001f888001020304")
BOOTS, ETIME = 3, 12345
USER, AUTH_PW, PRIV_PW = "monitor", "authpassword", "privpassword"

COMBOS = [
    # (our auth, our priv, pysnmp auth, pysnmp priv)
    ("sha1", "aes128", config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB128_AES),
    ("sha256", "aes256", config.USM_AUTH_HMAC192_SHA256, config.USM_PRIV_CFB256_AES),
    ("md5", "des", config.USM_AUTH_HMAC96_MD5, config.USM_PRIV_CBC56_DES),
    ("sha512", "aes256-blumenthal", config.USM_AUTH_HMAC384_SHA512,
     config.USM_PRIV_CFB256_AES_BLUMENTHAL),
    ("sha224", "aes192", config.USM_AUTH_HMAC128_SHA224, config.USM_PRIV_CFB192_AES),
    ("sha384", "aes192-blumenthal", config.USM_AUTH_HMAC256_SHA384,
     config.USM_PRIV_CFB192_AES_BLUMENTHAL),
]


def run_ours(args):
    env = dict(os.environ, NF_AUTH=AUTH_PW, NF_PRIV=PRIV_PW)
    out = subprocess.run([BIN, "check", "--type", "snmp", "--target", "127.0.0.1",
                          "--snmp-version", "v3", "--username", USER,
                          "--auth-password-env", "NF_AUTH",
                          "--priv-password-env", "NF_PRIV"] + args,
                         env=env, capture_output=True, text=True)
    return out


def make_agent(auth_proto, priv_proto):
    eng = engine.SnmpEngine()
    mib = eng.get_mib_builder()
    (eid,) = mib.import_symbols("__SNMP-FRAMEWORK-MIB", "snmpEngineID")
    eid.syntax = rfc1902.OctetString(ENGINE_ID)
    boots, etime = mib.import_symbols(
        "__SNMP-FRAMEWORK-MIB", "snmpEngineBoots", "snmpEngineTime")
    boots.syntax = rfc1902.Integer32(BOOTS)
    etime.syntax = rfc1902.Integer32(ETIME)
    config.add_v3_user(eng, USER, authProtocol=auth_proto, authKey=AUTH_PW,
                       privProtocol=priv_proto, privKey=PRIV_PW,
                       securityEngineId=rfc1902.OctetString(ENGINE_ID))
    sent = []

    class FakeDispatcher:
        def send_message(self, msg, domain, addr):
            sent.append(bytes(msg))

        def get_timer_resolution(self):
            return 0.5

    eng.transport_dispatcher = FakeDispatcher()
    return eng, sent


def main():
    failures = 0
    # 1. discovery probe -> pysnmp Report unknownEngineIDs, parsed by us
    out = run_ours(["--auth-protocol", "sha1", "--priv-protocol", "aes128",
                    "--discovery-probe"])
    probe = bytes.fromhex(out.stdout.strip().splitlines()[0])
    eng, sent = make_agent(config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB128_AES)
    mp = eng.message_processing_subsystems[3]
    try:
        mp.prepare_data_elements(eng, config.SNMP_UDP_DOMAIN,
                                 ("127.0.0.1", 50000), probe)
        print("FAIL discovery: pysnmp accepted empty-engineID probe")
        failures += 1
    except error.StatusInformation as e:
        oid = tuple(e.get("oid", ()))
        if oid[:10] == (1, 3, 6, 1, 6, 3, 15, 1, 1, 4) and sent:
            # our parser must read engineID/boots/time from pysnmp's Report
            out = run_ours(["--auth-protocol", "sha1", "--priv-protocol", "aes128",
                            "--parse-response-hex", sent[0].hex()])
            ok = "pdu=0xa8" in out.stdout and ENGINE_ID.hex() in out.stdout
            print(f"{'PASS' if ok else 'FAIL'} discovery: pysnmp Report "
                  f"unknownEngineIDs -> our parser: {out.stdout.strip()}")
            failures += 0 if ok else 1
        else:
            print(f"FAIL discovery: unexpected pysnmp status oid={oid} sent={len(sent)}")
            failures += 1

    for auth, priv, pauth, ppriv in COMBOS:
        # 2. our GetBulk ifTable -> pysnmp agent authenticates + decrypts
        out = run_ours(["--auth-protocol", auth, "--priv-protocol", priv,
                        "--engine-id", ENGINE_ID.hex(),
                        "--engine-boots", str(BOOTS), "--engine-time", str(ETIME),
                        "--dump-request-hex"])
        packet = bytes.fromhex(out.stdout.strip().splitlines()[0])
        eng, sent = make_agent(pauth, ppriv)
        mp = eng.message_processing_subsystems[3]
        try:
            res = mp.prepare_data_elements(eng, config.SNMP_UDP_DOMAIN,
                                           ("127.0.0.1", 50000), packet)
        except error.StatusInformation as e:
            print(f"FAIL {auth}+{priv}: pysnmp rejected our request: "
                  f"{e.get('errorIndication')} oid={e.get('oid')}")
            failures += 1
            continue
        (_mpm, _sm, sec_name, sec_level, ctx_eid, ctx_name, _pv, pdu,
         _pt, _handle, max_size, _status, state_ref) = res
        varbinds = pmod.apiPDU.get_varbinds(pdu)
        oid_ok = tuple(varbinds[0][0]) == (1, 3, 6, 1, 2, 1, 2, 2, 1)
        # 3. pysnmp Response -> our parser verifies + decrypts
        resp_pdu = rfc1905.ResponsePDU()
        pmod.apiPDU.set_defaults(resp_pdu)
        pmod.apiPDU.set_varbinds(resp_pdu, [
            ((1, 3, 6, 1, 2, 1, 1, 1, 0), rfc1902.OctetString("PySNMP FakeSwitch")),
            ((1, 3, 6, 1, 2, 1, 1, 3, 0), rfc1902.TimeTicks(1234500)),
            ((1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1), rfc1902.OctetString("Gi0/1")),
            ((1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 1), rfc1902.Counter64(987654321)),
        ])
        _domain, _addr, whole = mp.prepare_response_message(
            eng, 3, 3, sec_name, sec_level, ctx_eid, ctx_name, 1,
            resp_pdu, max_size, state_ref, {})
        out = run_ours(["--auth-protocol", auth, "--priv-protocol", priv,
                        "--parse-response-hex", bytes(whole).hex()])
        resp_ok = "PySNMP FakeSwitch" in out.stdout and '"status":"OK"' in out.stdout
        ok = oid_ok and sec_level == 3 and resp_ok
        print(f"{'PASS' if ok else 'FAIL'} {auth}+{priv}: pysnmp decrypted our "
              f"GetBulk (level={sec_level}, oid_ok={oid_ok}); "
              f"our parser on pysnmp response: {out.stdout.strip()}")
        failures += 0 if ok else 1

    print("INTEROP", "PASS" if failures == 0 else f"FAIL ({failures})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
