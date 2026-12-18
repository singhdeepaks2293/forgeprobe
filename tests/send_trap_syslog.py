#!/usr/bin/env python3
"""ForgeProbe v0.3 test sender: SNMP traps + syslog, stdlib only.

Hand-rolled BER encoding (no pysnmp / pyasn1 needed) so this runs
anywhere python3 does. It only *sends* test notifications to a
receiver under test; it is not part of the ForgeProbe binary and it
never talks to a real device unless you point --host at one.

Examples (receiver on loopback, unprivileged ports):

    # SNMPv2c linkDown / linkUp trap, ifIndex 7, community "public"
    python3 tests/send_trap_syslog.py trap-v2c --port 1162 \\
        --community public --trap linkDown --if-index 7
    python3 tests/send_trap_syslog.py trap-v2c --port 1162 \\
        --community public --trap linkUp   --if-index 7

    # SNMPv1 trap (generic-trap 2 = linkDown, 3 = linkUp)
    python3 tests/send_trap_syslog.py trap-v1 --port 1162 \\
        --community public --generic 2 --if-index 7

    # Syslog over UDP, RFC 3164 (BSD) and RFC 5424 formats
    python3 tests/send_trap_syslog.py syslog-udp --port 1514 \\
        --format 3164 --severity warning --message "link down Gi0/1"
    python3 tests/send_trap_syslog.py syslog-udp --port 1514 \\
        --format 5424 --severity err --message "link down Gi0/1"

    # Syslog over TCP, RFC 6587 octet-counting and LF framing
    python3 tests/send_trap_syslog.py syslog-tcp --port 1514 \\
        --format 5424 --framing octet --message "link down Gi0/1"
    python3 tests/send_trap_syslog.py syslog-tcp --port 1514 \\
        --format 3164 --framing lf    --message "link down Gi0/1"

    # Malformed BER (receiver must drop + count, never crash)
    python3 tests/send_trap_syslog.py malformed --port 1162 \\
        --kind truncated

    # Flood / rate test: 1000 traps at 200 pkt/s
    python3 tests/send_trap_syslog.py trap-v2c --port 1162 \\
        --flood 1000 --rate 200

    # Build only, print hex, send nothing (capture-fixture making)
    python3 tests/send_trap_syslog.py trap-v2c --dry-run --hex

Wire formats follow RFC 3416 (SNMPv2 PDU), RFC 1157 (SNMPv1 trap),
RFC 3584 (v1/v2 coexistence, generic trap mapping), RFC 3164,
RFC 5424, RFC 5426 (syslog/UDP) and RFC 6587 (syslog/TCP framing).
"""

import argparse
import os
import socket
import sys
import time
from datetime import datetime

# ---------------------------------------------------------------- BER
# Minimal ASN.1 BER encoder for the SNMP subset we need.
# Tags used: SEQUENCE 0x30, INTEGER 0x02, OCTET STRING 0x04,
# NULL 0x05, OID 0x06, IpAddress 0x40, TimeTicks 0x43,
# SNMPv1 Trap-PDU 0xA4, SNMPv2-Trap-PDU 0xA7.

TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30
TAG_IPADDRESS = 0x40
TAG_TIMETICKS = 0x43
TAG_TRAP_V1 = 0xA4
TAG_TRAP_V2 = 0xA7
TAG_INFORM_V2 = 0xA6


def encode_length(length):
    """BER definite length: short form < 128, else long form."""
    if length < 0:
        raise ValueError("negative length")
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + encode_length(len(value)) + value


def encode_integer(value):
    """Signed INTEGER, minimal two's-complement."""
    if value == 0:
        raw = b"\x00"
    else:
        nbytes = 1
        while True:
            try:
                raw = value.to_bytes(nbytes, "big", signed=True)
                break
            except OverflowError:
                nbytes += 1
    return tlv(TAG_INTEGER, raw)


def encode_unsigned(tag, value):
    """Unsigned application type (TimeTicks): leading 0x00 if top bit set."""
    if value < 0:
        raise ValueError("unsigned value must be >= 0")
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(tag, raw)


def parse_oid(text):
    try:
        arcs = tuple(int(a) for a in text.strip().strip(".").split("."))
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad OID: {text!r}")
    if len(arcs) < 2 or arcs[0] not in (0, 1, 2) or any(a < 0 for a in arcs):
        raise argparse.ArgumentTypeError(f"bad OID: {text!r}")
    if arcs[0] < 2 and arcs[1] > 39:
        raise argparse.ArgumentTypeError(f"bad OID (2nd arc > 39): {text!r}")
    return arcs


def oid_to_str(arcs):
    return ".".join(str(a) for a in arcs)


def encode_oid(arcs):
    if isinstance(arcs, str):
        arcs = parse_oid(arcs)
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        # base-128, most significant group first, continuation bit set
        groups = [arc & 0x7F]
        arc >>= 7
        while arc:
            groups.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(groups))
    return tlv(TAG_OID, bytes(out))


def encode_octet_string(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return tlv(TAG_OCTET_STRING, value)


def encode_sequence(*parts):
    return tlv(TAG_SEQUENCE, b"".join(parts))


def varbind(oid, encoded_value):
    return encode_sequence(encode_oid(oid), encoded_value)


# ------------------------------------------------------------- SNMP traps

OID_SYS_UPTIME_0 = "1.3.6.1.2.1.1.3.0"        # sysUpTime.0 (RFC 3418)
OID_SNMP_TRAP_OID_0 = "1.3.6.1.6.3.1.1.4.1.0"  # snmpTrapOID.0 (RFC 3418)
OID_LINK_DOWN = "1.3.6.1.6.3.1.1.5.3"          # linkDown (IF-MIB, RFC 2863)
OID_LINK_UP = "1.3.6.1.6.3.1.1.5.4"            # linkUp
OID_COLD_START = "1.3.6.1.6.3.1.1.5.1"
OID_WARM_START = "1.3.6.1.6.3.1.1.5.2"
OID_AUTH_FAILURE = "1.3.6.1.6.3.1.1.5.5"

TRAP_OIDS = {
    "coldStart": OID_COLD_START,
    "warmStart": OID_WARM_START,
    "linkDown": OID_LINK_DOWN,
    "linkUp": OID_LINK_UP,
    "authenticationFailure": OID_AUTH_FAILURE,
}
# RFC 3584 generic-trap numbers for the same events.
GENERIC_TRAPS = {
    "coldStart": 0,
    "warmStart": 1,
    "linkDown": 2,
    "linkUp": 3,
    "authenticationFailure": 4,
    "egpNeighborLoss": 5,
    "enterpriseSpecific": 6,
}


def oid_if_index(if_index):
    return f"1.3.6.1.2.1.2.2.1.1.{if_index}"     # ifIndex.<n> (IF-MIB)


def oid_if_descr(if_index):
    return f"1.3.6.1.2.1.2.2.1.2.{if_index}"     # ifDescr.<n>


def oid_if_oper_status(if_index):
    return f"1.3.6.1.2.1.2.2.1.8.{if_index}"     # ifOperStatus.<n>


def default_uptime_ticks():
    return int(time.monotonic() * 100) & 0xFFFFFFFF


def build_snmpv2c_trap(community="public", trap="linkDown", if_index=1,
                       uptime_ticks=None, request_id=1, trap_oid=None,
                       if_descr=None, inform=False):
    """SNMPv2c Trap-PDU (RFC 3416 section 4.2.6).

    Message ::= SEQUENCE { version INTEGER(1), community OCTET STRING,
                           data [7] Trap-PDU }
    First two varbinds are mandatory: sysUpTime.0, snmpTrapOID.0.
    """
    if uptime_ticks is None:
        uptime_ticks = default_uptime_ticks()
    if trap_oid is None:
        trap_oid = TRAP_OIDS[trap]
    binds = [
        varbind(OID_SYS_UPTIME_0,
                encode_unsigned(TAG_TIMETICKS, uptime_ticks & 0xFFFFFFFF)),
        varbind(OID_SNMP_TRAP_OID_0, encode_oid(trap_oid)),
    ]
    if if_index is not None:
        binds.append(varbind(oid_if_index(if_index),
                             encode_integer(if_index)))
        # ifOperStatus: 1=up, 2=down (RFC 2863) -- mirrors the trap.
        oper = 1 if trap == "linkUp" else 2
        binds.append(varbind(oid_if_oper_status(if_index),
                             encode_integer(oper)))
    if if_descr:
        binds.append(varbind(oid_if_descr(if_index or 0),
                             encode_octet_string(if_descr)))
    pdu = tlv(TAG_INFORM_V2 if inform else TAG_TRAP_V2, b"".join([
        encode_integer(request_id),
        encode_integer(0),          # error-status: noError
        encode_integer(0),          # error-index
        encode_sequence(*binds),    # variable-bindings
    ]))
    return encode_sequence(
        encode_integer(1),          # version: v2c == 1
        encode_octet_string(community),
        pdu,
    )


def build_snmpv1_trap(community="public", enterprise="1.3.6.1.4.1.99999",
                      agent_addr="127.0.0.1", generic=2, specific=0,
                      uptime_ticks=None, if_index=1, if_descr=None):
    """SNMPv1 Trap-PDU (RFC 1157 section 4.1.6, tag [4]).

    Trap-PDU ::= [4] { enterprise OID, agent-addr IpAddress,
                       generic-trap INTEGER, specific-trap INTEGER,
                       time-stamp TimeTicks, variable-bindings }
    Note: no request-id / error fields, unlike v2.
    """
    if uptime_ticks is None:
        uptime_ticks = default_uptime_ticks()
    binds = []
    if if_index is not None:
        binds.append(varbind(oid_if_index(if_index),
                             encode_integer(if_index)))
        oper = 1 if generic == GENERIC_TRAPS["linkUp"] else 2
        binds.append(varbind(oid_if_oper_status(if_index),
                             encode_integer(oper)))
    if if_descr:
        binds.append(varbind(oid_if_descr(if_index or 0),
                             encode_octet_string(if_descr)))
    try:
        addr = socket.inet_aton(agent_addr)
    except OSError:
        raise ValueError(f"bad agent IPv4 address: {agent_addr!r}")
    pdu = tlv(TAG_TRAP_V1, b"".join([
        encode_oid(enterprise),
        tlv(TAG_IPADDRESS, addr),
        encode_integer(generic),
        encode_integer(specific),
        encode_unsigned(TAG_TIMETICKS, uptime_ticks & 0xFFFFFFFF),
        encode_sequence(*binds),
    ]))
    return encode_sequence(
        encode_integer(0),          # version: v1 == 0
        encode_octet_string(community),
        pdu,
    )


def build_malformed(kind, community="public"):
    """Deliberately broken packets. Receiver must drop + count them."""
    good = build_snmpv2c_trap(community=community)
    if kind == "truncated":
        # Outer SEQUENCE declares the full length; body is cut short.
        return good[: len(good) // 2]
    if kind == "bad-length":
        # Outer length claims ~4 GiB that will never arrive.
        return b"\x30\x84\xff\xff\xff\xff" + good[2:]
    if kind == "indefinite-length":
        # BER indefinite form (0x80) is not legal in SNMP messages.
        return b"\x30\x80" + good[2:] + b"\x00\x00"
    if kind == "bad-tag":
        # Valid envelope, unknown PDU tag 0xFF instead of 0xA7.
        idx = good.rfind(b"\xa7")
        return good[:idx] + b"\xff" + good[idx + 1:]
    if kind == "garbage":
        return b"\xde\xad\xbe\xef this is not snmp at all"
    if kind == "empty":
        return b""
    raise ValueError(f"unknown malformed kind: {kind}")


# ---------------------------------------------------------------- syslog

FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4,
    "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9,
    "authpriv": 10, "ftp": 11, "ntp": 12, "audit": 13, "alert": 14,
    "clock": 15,
    **{f"local{i}": 16 + i for i in range(8)},
}
SEVERITIES = {
    "emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4,
    "notice": 5, "info": 6, "debug": 7,
}


def _facility(value):
    if value.lower() in FACILITIES:
        return FACILITIES[value.lower()]
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad facility: {value!r}")
    if not 0 <= n <= 23:
        raise argparse.ArgumentTypeError("facility must be 0-23")
    return n


def _severity(value):
    if value.lower() in SEVERITIES:
        return SEVERITIES[value.lower()]
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"bad severity: {value!r}")
    if not 0 <= n <= 7:
        raise argparse.ArgumentTypeError("severity must be 0-7")
    return n


def _clean_field(value, fallback):
    value = (value or "").strip().replace(" ", "-")
    return value or fallback


def build_syslog_3164(facility=1, severity=6, hostname=None, app=None,
                      message="test message", pid=None, timestamp=None):
    """RFC 3164: <PRI>Mmm dd hh:mm:ss hostname tag[pid]: message

    Day is space-padded to width 2 ("Jan  5"), no year, no timezone.
    """
    pri = facility * 8 + severity
    if timestamp is None:
        now = datetime.now()
        timestamp = (f"{now:%b} {now.day:2d} "
                     f"{now:%H:%M:%S}")
    host = _clean_field(hostname or socket.gethostname(), "localhost")
    tag = _clean_field(app, "forgeprobe-test")
    if pid is None:
        pid = os.getpid()
    text = f"<{pri}>{timestamp} {host} {tag}[{pid}]: {message}"
    return text.encode("utf-8")


def build_syslog_5424(facility=1, severity=6, hostname=None, app=None,
                      message="test message", pid=None, msgid="TEST",
                      structured_data="-", timestamp=None):
    """RFC 5424: <PRI>1 TIMESTAMP HOSTNAME APP PROCID MSGID SD MSG"""
    pri = facility * 8 + severity
    if timestamp is None:
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    host = _clean_field(hostname or socket.gethostname(), "-")
    app = _clean_field(app, "forgeprobe-test")
    if pid is None:
        pid = os.getpid()
    sd = structured_data or "-"
    text = (f"<{pri}>1 {timestamp} {host} {app} {pid} "
            f"{_clean_field(msgid, '-')} {sd} {message}")
    return text.encode("utf-8")


def build_syslog(fmt, **kwargs):
    if fmt == "3164":
        kwargs.pop("msgid", None)
        kwargs.pop("structured_data", None)
        return build_syslog_3164(**kwargs)
    return build_syslog_5424(**kwargs)


def frame_syslog_tcp(message_bytes, framing):
    """RFC 6587 framing.

    octet: "<decimal-length> SP <message>" (preferred, unambiguous).
    lf:    message + LF (non-transparent; message must not contain LF).
    """
    if framing == "octet":
        return str(len(message_bytes)).encode("ascii") + b" " + message_bytes
    if framing == "lf":
        return message_bytes.rstrip(b"\r\n") + b"\n"
    raise ValueError(f"unknown framing: {framing}")


# ---------------------------------------------------------------- sending

def _pace(index, rate, start):
    """Sleep so packet `index` leaves at start + index/rate."""
    if rate and rate > 0 and index > 0:
        delay = (start + index / rate) - time.monotonic()
        if delay > 0:
            time.sleep(delay)


def send_udp(host, port, make_payload, count=1, rate=0):
    """Send `count` datagrams. make_payload(i) -> bytes.

    Uses a connected socket: one peer, plain send(). (Also the form
    that works in restricted VMs where unconnected sendto is denied.)
    """
    total = 0
    start = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((host, port))
        for i in range(count):
            _pace(i, rate, start)
            payload = make_payload(i)
            sock.send(payload)
            total += len(payload)
    return total, time.monotonic() - start


def send_tcp(host, port, make_payload, count=1, rate=0):
    """Send `count` framed messages over one TCP connection."""
    total = 0
    start = time.monotonic()
    with socket.create_connection((host, port), timeout=10) as sock:
        for i in range(count):
            _pace(i, rate, start)
            payload = make_payload(i)
            sock.sendall(payload)
            total += len(payload)
    return total, time.monotonic() - start


# -------------------------------------------------------------------- CLI

def _common(p, default_port):
    p.add_argument("--host", default="127.0.0.1",
                   help="receiver host/IP (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=default_port,
                   help=f"receiver port (default {default_port}; "
                        "162/514 need root or CAP_NET_BIND_SERVICE "
                        "on the receiver side)")
    p.add_argument("--flood", type=int, default=1, metavar="N",
                   help="send N packets/messages in total (default 1)")
    p.add_argument("--rate", type=float, default=0, metavar="PPS",
                   help="pace sends at PPS packets/sec "
                        "(default 0 = as fast as possible)")
    p.add_argument("--hex", action="store_true",
                   help="print hex of the first packet")
    p.add_argument("--dry-run", action="store_true",
                   help="build and print, send nothing")


def _syslog_args(p):
    p.add_argument("--format", choices=["3164", "5424"], default="5424",
                   help="syslog format: 3164 = BSD, 5424 = modern "
                        "(default 5424)")
    p.add_argument("--facility", type=_facility, default=1,
                   metavar="NAME|N",
                   help="facility name (user, daemon, local0..7, ...) "
                        "or 0-23 (default user)")
    p.add_argument("--severity", type=_severity, default=6,
                   metavar="NAME|N",
                   help="severity name (emerg..debug) or 0-7 "
                        "(default info)")
    p.add_argument("--hostname", default=None,
                   help="HOSTNAME field (default: this host)")
    p.add_argument("--app", default="forgeprobe-test",
                   help="app/tag name (default forgeprobe-test)")
    p.add_argument("--message", default="test message from send_trap_syslog",
                   help="message text")
    p.add_argument("--msgid", default="TEST",
                   help="RFC 5424 MSGID (default TEST)")
    p.add_argument("--sd", default="-", metavar="STRUCTURED-DATA",
                   help="RFC 5424 structured data, e.g. "
                        "'[exampleSDID@32473 iut=\"3\"]' (default -)")
    p.add_argument("--seq", action="store_true",
                   help="append ' seq=<i>' to each message (flood tests)")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="send_trap_syslog.py",
        description="Send SNMP traps / syslog test traffic to a "
                    "ForgeProbe receiver. Stdlib only, hand-rolled BER.",
        epilog="Examples:\n"
               "  %(prog)s trap-v2c --port 1162 --trap linkDown --if-index 7\n"
               "  %(prog)s trap-v1  --port 1162 --generic 3 --if-index 7\n"
               "  %(prog)s syslog-udp --port 1514 --format 3164 "
               "--severity warning -m 'link down'\n"
               "  %(prog)s syslog-tcp --port 1514 --framing octet\n"
               "  %(prog)s malformed --port 1162 --kind bad-length\n"
               "  %(prog)s trap-v2c --port 1162 --flood 1000 --rate 200\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("trap-v2c", help="SNMPv2c trap (UDP)")
    _common(p, 162)
    p.add_argument("--community", default="public",
                   help="community string (default public; plaintext "
                        "on the wire, test use only)")
    p.add_argument("--trap", choices=sorted(TRAP_OIDS), default="linkDown",
                   help="trap type (default linkDown)")
    p.add_argument("--trap-oid", type=parse_oid, default=None,
                   metavar="OID",
                   help="override snmpTrapOID.0 value (enterprise trap)")
    p.add_argument("--if-index", type=int, default=1,
                   help="ifIndex varbind value (default 1; -1 = omit)")
    p.add_argument("--if-descr", default=None,
                   help="also send ifDescr varbind with this value")
    p.add_argument("--uptime", type=int, default=None, metavar="TICKS",
                   help="sysUpTime.0 in centiseconds "
                        "(default: monotonic clock)")
    p.add_argument("--inform", action="store_true",
                   help="send InformRequest-PDU (0xA6) instead of Trap-PDU")
    p.add_argument("--request-id", type=int, default=1,
                   help="request-id of first packet; increments in "
                        "flood mode (default 1)")

    p = sub.add_parser("trap-v1", help="SNMPv1 trap (UDP)")
    _common(p, 162)
    p.add_argument("--community", default="public",
                   help="community string (default public)")
    p.add_argument("--enterprise", type=parse_oid,
                   default=parse_oid("1.3.6.1.4.1.99999"), metavar="OID",
                   help="enterprise OID (default 1.3.6.1.4.1.99999, "
                        "a made-up test enterprise)")
    p.add_argument("--agent-addr", default="127.0.0.1",
                   help="agent-addr IpAddress field (default 127.0.0.1)")
    p.add_argument("--generic", type=int, default=2, choices=range(7),
                   metavar="0-6",
                   help="generic-trap: 0 coldStart 1 warmStart "
                        "2 linkDown 3 linkUp 4 authFailure "
                        "5 egpNeighborLoss 6 enterpriseSpecific "
                        "(default 2)")
    p.add_argument("--specific", type=int, default=0,
                   help="specific-trap code (default 0)")
    p.add_argument("--if-index", type=int, default=1,
                   help="ifIndex varbind value (default 1; -1 = omit)")
    p.add_argument("--if-descr", default=None,
                   help="also send ifDescr varbind with this value")
    p.add_argument("--uptime", type=int, default=None, metavar="TICKS",
                   help="time-stamp in centiseconds "
                        "(default: monotonic clock)")

    p = sub.add_parser("syslog-udp", help="syslog over UDP (RFC 5426)")
    _common(p, 514)
    _syslog_args(p)
    p.add_argument("-m", dest="message_short", default=None,
                   help="short form of --message")

    p = sub.add_parser("syslog-tcp", help="syslog over TCP (RFC 6587)")
    _common(p, 514)
    _syslog_args(p)
    p.add_argument("-m", dest="message_short", default=None,
                   help="short form of --message")
    p.add_argument("--framing", choices=["octet", "lf"], default="octet",
                   help="octet = RFC 6587 octet-counting (default), "
                        "lf = LF-terminated non-transparent framing")

    p = sub.add_parser("malformed",
                       help="malformed BER packet (UDP, trap port)")
    _common(p, 162)
    p.add_argument("--community", default="public",
                   help="community inside the (broken) packet")
    p.add_argument("--kind",
                   choices=["truncated", "bad-length",
                            "indefinite-length", "bad-tag",
                            "garbage", "empty"],
                   default="truncated",
                   help="how to break it (default truncated)")
    return parser


def make_payload_factory(args):
    """Return (transport, factory) where factory(i) builds packet i."""
    if args.cmd == "trap-v2c":
        trap_oid = oid_to_str(args.trap_oid) if args.trap_oid else None
        return "udp", lambda i: build_snmpv2c_trap(
            community=args.community, trap=args.trap,
            if_index=None if args.if_index < 0 else args.if_index,
            uptime_ticks=args.uptime,
            request_id=args.request_id + i,
            trap_oid=trap_oid, if_descr=args.if_descr, inform=args.inform)
    if args.cmd == "trap-v1":
        return "udp", lambda i: build_snmpv1_trap(
            community=args.community,
            enterprise=oid_to_str(args.enterprise),
            agent_addr=args.agent_addr, generic=args.generic,
            specific=args.specific, uptime_ticks=args.uptime,
            if_index=None if args.if_index < 0 else args.if_index,
            if_descr=args.if_descr)
    if args.cmd in ("syslog-udp", "syslog-tcp"):
        message = args.message_short or args.message

        def factory(i):
            text = message + (f" seq={i}" if args.seq else "")
            raw = build_syslog(
                args.format, facility=args.facility,
                severity=args.severity, hostname=args.hostname,
                app=args.app, message=text, msgid=args.msgid,
                structured_data=args.sd)
            if args.cmd == "syslog-tcp":
                return frame_syslog_tcp(raw, args.framing)
            return raw

        return ("udp" if args.cmd == "syslog-udp" else "tcp"), factory
    if args.cmd == "malformed":
        return "udp", lambda i: build_malformed(args.kind, args.community)
    raise AssertionError(args.cmd)


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.flood < 1:
        print("error: --flood must be >= 1", file=sys.stderr)
        return 2
    if args.rate < 0:
        print("error: --rate must be >= 0", file=sys.stderr)
        return 2
    transport, factory = make_payload_factory(args)
    first = factory(0)
    if args.hex or args.dry_run:
        print(f"{args.cmd}: {len(first)} bytes: {first.hex()}")
        try:
            print(f"  as text: {first.decode('utf-8')!r}")
        except UnicodeDecodeError:
            pass
    if args.dry_run:
        print("dry-run: nothing sent")
        return 0
    sender = send_udp if transport == "udp" else send_tcp
    try:
        total, elapsed = sender(args.host, args.port, factory,
                                count=args.flood, rate=args.rate)
    except OSError as exc:
        print(f"error: send to {args.host}:{args.port}/{transport} "
              f"failed: {exc}", file=sys.stderr)
        return 1
    rate = args.flood / elapsed if elapsed > 0 else float("inf")
    print(f"sent {args.flood} packet(s) to "
          f"{args.host}:{args.port}/{transport}, {total} bytes, "
          f"{elapsed:.3f}s ({rate:.1f} pkt/s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
