// SPDX-License-Identifier: Apache-2.0
//! Trap + syslog receiver parsing (v0.3, experimental/lab only).
//! Clean-room from RFC 3411-3418, 3584, 3164, 5424, 6587. See CLEANROOM.md.
//! Read-only invariant: the only outbound packet ever built by the
//! receiver is an authenticated, allowlisted SNMP INFORM response.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub const MAX_PACKET: usize = 65535;
pub const MAX_VARBINDS: usize = 64;
pub const MAX_STRING: usize = 8192;
pub const MAX_OID_ARCS: usize = 128;
pub const MAX_DEPTH: usize = 8;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiverConfig {
    #[serde(default)]
    pub trap_enabled: bool,
    #[serde(default = "def_bind")]
    pub trap_bind: String,
    #[serde(default = "def_trap_port")]
    pub trap_port: u16,
    #[serde(default)]
    pub syslog_enabled: bool,
    #[serde(default = "def_bind")]
    pub syslog_bind: String,
    #[serde(default = "def_syslog_port")]
    pub syslog_udp_port: u16,
    #[serde(default = "def_syslog_port")]
    pub syslog_tcp_port: u16,
    /// CIDR allowlist shared by both receivers. Empty = accept nothing.
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub allow_unknown_sources: bool,
    #[serde(default = "def_rate")]
    pub rate_per_sec: u32,
    #[serde(default = "def_queue")]
    pub queue_capacity: usize,
    #[serde(default = "def_retention")]
    pub retention_days: i64,
    #[serde(default = "def_unknown_retention")]
    pub unknown_retention_days: i64,
    #[serde(default = "def_max_events")]
    pub max_events: i64,
}
fn def_bind() -> String { "0.0.0.0".into() }
fn def_trap_port() -> u16 { 162 }
fn def_syslog_port() -> u16 { 514 }
fn def_rate() -> u32 { 200 }
fn def_queue() -> usize { 4096 }
fn def_retention() -> i64 { 30 }
fn def_unknown_retention() -> i64 { 7 }
fn def_max_events() -> i64 { 500_000 }
impl Default for ReceiverConfig {
    fn default() -> Self {
        ReceiverConfig {
            trap_enabled: false, trap_bind: def_bind(), trap_port: def_trap_port(),
            syslog_enabled: false, syslog_bind: def_bind(),
            syslog_udp_port: def_syslog_port(), syslog_tcp_port: def_syslog_port(),
            allowlist: vec![], allow_unknown_sources: false,
            rate_per_sec: def_rate(), queue_capacity: def_queue(),
            retention_days: def_retention(), unknown_retention_days: def_unknown_retention(),
            max_events: def_max_events(),
        }
    }
}
impl ReceiverConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, bind) in [("trap_bind", &self.trap_bind), ("syslog_bind", &self.syslog_bind)] {
            bind.parse::<IpAddr>().map_err(|_| format!("{name} must be an IP address (IPv4 or IPv6)"))?;
        }
        if self.trap_port == 0 || self.syslog_udp_port == 0 || self.syslog_tcp_port == 0 {
            return Err("receiver ports must be 1-65535 (unprivileged example: trap 1620, syslog 5514)".into());
        }
        for c in &self.allowlist {
            parse_cidr(c).ok_or_else(|| format!("bad allowlist CIDR {c}"))?;
        }
        if self.rate_per_sec == 0 || self.rate_per_sec > 100_000 {
            return Err("rate_per_sec must be 1-100000".into());
        }
        if !(64..=65536).contains(&self.queue_capacity) {
            return Err("queue_capacity must be 64-65536".into());
        }
        if !(1..=3650).contains(&self.retention_days) || !(1..=3650).contains(&self.unknown_retention_days) {
            return Err("retention days must be 1-3650".into());
        }
        if !(1000..=10_000_000).contains(&self.max_events) {
            return Err("max_events must be 1000-10000000".into());
        }
        Ok(())
    }
}

/// CIDR parse for IPv4 and IPv6. Returns (network bits as u128, prefix).
pub fn parse_cidr(s: &str) -> Option<(u128, u32, bool)> {
    let (ip_s, prefix_s) = s.trim().split_once('/')?;
    let ip: IpAddr = ip_s.parse().ok()?;
    let prefix: u32 = prefix_s.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 { return None; }
            let bits = u32::from(v4) as u128;
            let mask = if prefix == 0 { 0 } else { (u32::MAX << (32 - prefix)) as u128 };
            Some((bits & mask, prefix, false))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 { return None; }
            let bits = u128::from(v6);
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            Some((bits & mask, prefix, true))
        }
    }
}
pub fn allowlisted(allowlist: &[String], ip: IpAddr) -> bool {
    // Empty allowlist = accept nothing (default-deny).
    allowlist.iter().any(|c| match parse_cidr(c) {
        Some((net, prefix, is6)) => match (ip, is6) {
            (IpAddr::V4(v4), false) => {
                let mask = if prefix == 0 { 0 } else { (u32::MAX << (32 - prefix)) as u128 };
                (u32::from(v4) as u128 & mask) == net
            }
            (IpAddr::V6(v6), true) => {
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                (u128::from(v6) & mask) == net
            }
            _ => false,
        },
        None => false,
    })
}

#[derive(Default)]
pub struct StageCounters {
    pub received: AtomicU64,
    pub accepted: AtomicU64,
    pub queued: AtomicU64,
    pub persisted: AtomicU64,
    pub dropped: AtomicU64,
    pub rejected: AtomicU64,
    pub parse_failed: AtomicU64,
    pub auth_failed: AtomicU64,
    pub rate_limited: AtomicU64,
    pub not_allowlisted: AtomicU64,
    pub duplicate: AtomicU64,
    pub discarded_by_rule: AtomicU64,
    pub notify_suppressed: AtomicU64,
    pub last_received: AtomicU64,
}
impl StageCounters {
    pub fn inc(&self, f: &AtomicU64) { f.fetch_add(1, Ordering::Relaxed); }
    pub fn json(&self) -> Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        json!({"received":g(&self.received),"accepted":g(&self.accepted),"queued":g(&self.queued),
            "persisted":g(&self.persisted),"dropped":g(&self.dropped),"rejected":g(&self.rejected),
            "parse_failed":g(&self.parse_failed),"auth_failed":g(&self.auth_failed),
            "rate_limited":g(&self.rate_limited),"not_allowlisted":g(&self.not_allowlisted),
            "duplicate":g(&self.duplicate),"discarded_by_rule":g(&self.discarded_by_rule),
            "notify_suppressed":g(&self.notify_suppressed),"last_received":g(&self.last_received)})
    }
}
#[derive(Default)]
pub struct Counters {
    pub trap: StageCounters,
    pub syslog: StageCounters,
}

/// Per-source token bucket. Bounded map: cleared when oversized.
pub struct TokenBuckets {
    map: HashMap<IpAddr, (f64, Instant)>,
    rate: f64,
}
impl TokenBuckets {
    pub fn new(rate_per_sec: u32) -> Self {
        TokenBuckets { map: HashMap::new(), rate: rate_per_sec.max(1) as f64 }
    }
    pub fn allow(&mut self, ip: IpAddr) -> bool {
        if self.map.len() > 10000 { self.map.clear(); }
        let now = Instant::now();
        let e = self.map.entry(ip).or_insert((self.rate, now));
        let elapsed = now.duration_since(e.1).as_secs_f64();
        e.0 = (e.0 + elapsed * self.rate).min(self.rate);
        e.1 = now;
        if e.0 >= 1.0 { e.0 -= 1.0; true } else { false }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedEvent {
    pub kind: String, // trap | syslog
    pub source_ip: String,
    pub device_id: Option<String>,
    pub message: String,
    pub data: Value,
    pub trap_oid: String,
    pub instance_key: String,
    pub severity: Option<i64>,
    pub received_at: i64,
}

// ---------- hardened BER ----------
#[derive(Clone, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub total: usize,
}
pub fn read_tlv<'a>(b: &'a [u8], offset: usize, depth: usize) -> Result<Tlv<'a>, String> {
    if depth > MAX_DEPTH { return Err("ber nesting too deep".into()); }
    let tag = *b.get(offset).ok_or("ber truncated tag")?;
    // Reject multi-byte tags and constructed indefinite forms we do not need.
    if tag & 0x1f == 0x1f { return Err("ber multi-byte tag unsupported".into()); }
    let first_len = *b.get(offset + 1).ok_or("ber truncated length")?;
    let (len, header) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let n = (first_len & 0x7f) as usize;
        if n == 0 { return Err("ber indefinite length rejected".into()); }
        if n > 3 { return Err("ber length-of-length too large".into()); }
        let mut len: usize = 0;
        for i in 0..n {
            let byte = *b.get(offset + 2 + i).ok_or("ber truncated long length")?;
            len = (len << 8) | byte as usize;
        }
        // Non-minimal long form for small lengths is tolerated by many
        // agents; length itself is always bounds-checked below.
        (len, 2 + n)
    };
    if len > MAX_PACKET { return Err("ber length exceeds packet cap".into()); }
    let start = offset + header;
    let end = start.checked_add(len).ok_or("ber length overflow")?;
    if end > b.len() { return Err("ber length beyond packet".into()); }
    Ok(Tlv { tag, content: &b[start..end], total: header + len })
}
fn ber_int_content(content: &[u8]) -> Result<i64, String> {
    if content.is_empty() || content.len() > 8 { return Err("ber int size".into()); }
    let mut v: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in content { v = (v << 8) | x as i64; }
    Ok(v)
}
fn ber_uint_content(content: &[u8]) -> Result<u64, String> {
    if content.is_empty() || content.len() > 9 { return Err("ber uint size".into()); }
    let mut v: u64 = 0;
    for &x in content { v = (v << 8) | x as u64; }
    Ok(v)
}
pub fn oid_decode_hardened(content: &[u8]) -> Result<Vec<u32>, String> {
    if content.is_empty() || content.len() > 512 { return Err("oid size".into()); }
    let first = content[0] as u32;
    let mut out = vec![(first / 40).min(2), if first >= 80 { first - 80 } else { first % 40 }];
    let mut cur: u64 = 0;
    let mut in_arc = false;
    for &byte in &content[1..] {
        in_arc = true;
        cur = (cur << 7) | (byte & 0x7f) as u64;
        if cur > u32::MAX as u64 { return Err("oid arc overflow".into()); }
        if byte & 0x80 == 0 {
            out.push(cur as u32);
            if out.len() > MAX_OID_ARCS { return Err("oid too many arcs".into()); }
            cur = 0;
            in_arc = false;
        }
    }
    if in_arc { return Err("oid truncated arc".into()); }
    Ok(out)
}
pub fn oid_string(oid: &[u32]) -> String {
    oid.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")
}
#[derive(Clone, Debug)]
pub struct Varbind {
    pub oid: Vec<u32>,
    pub value: Value,
    pub value_type: String,
}
fn parse_value(tlv: &Tlv) -> Result<Value, String> {
    Ok(match tlv.tag {
        0x02 => json!(ber_int_content(tlv.content)?),
        0x41 | 0x42 | 0x43 | 0x46 => json!(ber_uint_content(tlv.content)?),
        0x04 => {
            if tlv.content.len() > MAX_STRING { return Err("octet string too large".into()); }
            json!(sanitize(&String::from_utf8_lossy(tlv.content)))
        }
        0x06 => json!(oid_string(&oid_decode_hardened(tlv.content)?)),
        0x40 => {
            if tlv.content.len() == 4 {
                json!(format!("{}.{}.{}.{}", tlv.content[0], tlv.content[1], tlv.content[2], tlv.content[3]))
            } else { json!(hex::encode(tlv.content)) }
        }
        0x05 | 0x80 | 0x81 | 0x82 => Value::Null,
        t => json!({"tag": t, "hex": hex::encode(&tlv.content[..tlv.content.len().min(256)])}),
    })
}
fn value_type(tag: u8) -> &'static str {
    match tag {
        0x02 => "integer", 0x04 => "octet_string", 0x05 => "null", 0x06 => "oid",
        0x40 => "ip_address", 0x41 => "counter32", 0x42 => "gauge32",
        0x43 => "timeticks", 0x46 => "counter64", 0x80 => "no_such_object",
        0x81 => "no_such_instance", 0x82 => "end_of_mib_view", _ => "other",
    }
}
pub fn parse_varbind_list(content: &[u8], depth: usize) -> Result<Vec<Varbind>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < content.len() {
        if out.len() >= MAX_VARBINDS { return Err("too many varbinds".into()); }
        let vb = read_tlv(content, i, depth)?;
        if vb.tag != 0x30 { return Err("varbind not sequence".into()); }
        let oid_tlv = read_tlv(vb.content, 0, depth + 1)?;
        if oid_tlv.tag != 0x06 { return Err("varbind oid missing".into()); }
        let oid = oid_decode_hardened(oid_tlv.content)?;
        let val_tlv = read_tlv(vb.content, oid_tlv.total, depth + 1)?;
        if oid_tlv.total + val_tlv.total != vb.content.len() {
            return Err("varbind trailing bytes".into());
        }
        out.push(Varbind { oid, value: parse_value(&val_tlv)?, value_type: value_type(val_tlv.tag).into() });
        i += vb.total;
    }
    Ok(out)
}
pub fn varbinds_json(vbs: &[Varbind]) -> Value {
    Value::Array(vbs.iter().map(|v| json!({
        "oid": oid_string(&v.oid), "type": v.value_type, "value": v.value
    })).collect())
}
pub fn instance_key(vbs: &[Varbind]) -> String {
    // ifIndex varbind wins; else last arc of an ifTable/ifXTable varbind.
    for vb in vbs {
        if vb.oid.len() == 11 && vb.oid[..10] == [1,3,6,1,2,1,2,2,1,1] {
            return format!("ifIndex={}", vb.oid[10]);
        }
    }
    for vb in vbs {
        let if_table = [1,3,6,1,2,1,2,2,1];
        let ifx_table = [1,3,6,1,2,1,31,1,1,1];
        if (vb.oid.len() > if_table.len() && vb.oid[..if_table.len()] == if_table)
            || (vb.oid.len() > ifx_table.len() && vb.oid[..ifx_table.len()] == ifx_table) {
            return format!("ifIndex={}", vb.oid[vb.oid.len() - 1]);
        }
    }
    String::new()
}
pub fn generic_trap_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.3.6.1.6.3.1.1.5.1" => "coldStart",
        "1.3.6.1.6.3.1.1.5.2" => "warmStart",
        "1.3.6.1.6.3.1.1.5.3" => "linkDown",
        "1.3.6.1.6.3.1.1.5.4" => "linkUp",
        "1.3.6.1.6.3.1.1.5.5" => "authenticationFailure",
        "1.3.6.1.6.3.1.1.5.6" => "egpNeighborLoss",
        _ => return None,
    })
}

#[derive(Debug)]
pub struct TrapPacket {
    pub version: i64, // 0=v1, 1=v2c
    pub community: String,
    pub pdu_tag: u8,
    pub request_id: i64,
    pub trap_oid: String,
    pub uptime: Option<u64>,
    pub varbinds: Vec<Varbind>,
    pub enterprise: String,
    pub agent_addr: String,
    pub generic: Option<i64>,
    pub specific: Option<i64>,
}

/// Parse SNMPv1/v2c trap or INFORM. Community is returned for auth
/// comparison only and must never be stored in events/logs.
pub fn parse_trap_v1_v2c(b: &[u8]) -> Result<TrapPacket, String> {
    if b.len() > MAX_PACKET { return Err("packet too large".into()); }
    let outer = read_tlv(b, 0, 0)?;
    if outer.tag != 0x30 { return Err("message not sequence".into()); }
    if outer.total != b.len() { return Err("trailing bytes after message".into()); }
    let c = outer.content;
    let ver = read_tlv(c, 0, 1)?;
    if ver.tag != 0x02 { return Err("version missing".into()); }
    let version = ber_int_content(ver.content)?;
    if version != 0 && version != 1 { return Err(format!("unsupported snmp version field {version}")); }
    let comm = read_tlv(c, ver.total, 1)?;
    if comm.tag != 0x04 || comm.content.len() > 256 { return Err("community malformed".into()); }
    let community = String::from_utf8_lossy(comm.content).to_string();
    let pdu_off = ver.total + comm.total;
    let pdu = read_tlv(c, pdu_off, 1)?;
    if pdu_off + pdu.total != c.len() { return Err("trailing bytes in message".into()); }
    let pc = pdu.content;
    if version == 0 {
        if pdu.tag != 0xa4 { return Err(format!("v1 pdu {:#x} is not trap", pdu.tag)); }
        let ent = read_tlv(pc, 0, 2)?;
        if ent.tag != 0x06 { return Err("v1 enterprise missing".into()); }
        let enterprise_oid = oid_decode_hardened(ent.content)?;
        let mut i = ent.total;
        let agent = read_tlv(pc, i, 2)?; i += agent.total;
        let agent_addr = if agent.tag == 0x40 && agent.content.len() == 4 {
            format!("{}.{}.{}.{}", agent.content[0], agent.content[1], agent.content[2], agent.content[3])
        } else { return Err("v1 agent-addr malformed".into()); };
        let generic_t = read_tlv(pc, i, 2)?; i += generic_t.total;
        let generic = ber_int_content(generic_t.content)?;
        let specific_t = read_tlv(pc, i, 2)?; i += specific_t.total;
        let specific = ber_int_content(specific_t.content)?;
        let ts_t = read_tlv(pc, i, 2)?; i += ts_t.total;
        let uptime = ber_uint_content(ts_t.content)?;
        let vb_list = read_tlv(pc, i, 2)?;
        if vb_list.tag != 0x30 { return Err("v1 varbind list missing".into()); }
        let mut varbinds = parse_varbind_list(vb_list.content, 3)?;
        // RFC 3584 coexistence mapping to v2 notification form.
        let trap_oid_vec: Vec<u32> = match generic {
            0..=5 => vec![1,3,6,1,6,3,1,1,5,(generic + 1) as u32],
            6 => {
                let mut o = enterprise_oid.clone();
                o.push(0);
                o.push(specific.max(0) as u32);
                o
            }
            _ => return Err(format!("v1 generic trap {generic} out of range")),
        };
        let trap_oid = oid_string(&trap_oid_vec);
        let mut mapped = vec![
            Varbind { oid: vec![1,3,6,1,2,1,1,3,0], value: json!(uptime), value_type: "timeticks".into() },
            Varbind { oid: vec![1,3,6,1,6,3,1,1,4,1,0], value: json!(trap_oid), value_type: "oid".into() },
        ];
        if generic == 6 {
            mapped.push(Varbind { oid: vec![1,3,6,1,6,3,1,1,4,3,0],
                value: json!(oid_string(&enterprise_oid)), value_type: "oid".into() });
        }
        mapped.append(&mut varbinds);
        return Ok(TrapPacket {
            version, community, pdu_tag: pdu.tag, request_id: 0,
            trap_oid, uptime: Some(uptime), varbinds: mapped,
            enterprise: oid_string(&enterprise_oid), agent_addr,
            generic: Some(generic), specific: Some(specific),
        });
    }
    // v2c trap (0xa7) or INFORM (0xa6)
    if pdu.tag != 0xa7 && pdu.tag != 0xa6 {
        return Err(format!("v2c pdu {:#x} is not trap/inform", pdu.tag));
    }
    let mut i = 0usize;
    let req = read_tlv(pc, i, 2)?; i += req.total;
    let request_id = ber_int_content(req.content)?;
    for _ in 0..2 {
        let f = read_tlv(pc, i, 2)?; i += f.total;
        let _ = ber_int_content(f.content)?;
    }
    let vb_list = read_tlv(pc, i, 2)?;
    if vb_list.tag != 0x30 { return Err("varbind list missing".into()); }
    let varbinds = parse_varbind_list(vb_list.content, 3)?;
    let mut trap_oid = String::new();
    let mut uptime = None;
    for vb in &varbinds {
        if vb.oid == [1,3,6,1,6,3,1,1,4,1,0] {
            trap_oid = vb.value.as_str().unwrap_or("").to_string();
        }
        if vb.oid == [1,3,6,1,2,1,1,3,0] {
            uptime = vb.value.as_u64();
        }
    }
    if trap_oid.is_empty() { return Err("snmpTrapOID.0 varbind missing".into()); }
    Ok(TrapPacket {
        version, community, pdu_tag: pdu.tag, request_id, trap_oid, uptime,
        varbinds, enterprise: String::new(), agent_addr: String::new(),
        generic: None, specific: None,
    })
}

/// Peek SNMP version field without full parse (for v3 dispatch).
pub fn peek_version(b: &[u8]) -> Option<i64> {
    let outer = read_tlv(b, 0, 0).ok()?;
    if outer.tag != 0x30 { return None; }
    let ver = read_tlv(outer.content, 0, 1).ok()?;
    ber_int_content(ver.content).ok()
}
/// Peek v3 username + engineID + flags for credential lookup.
/// Values are untrusted until parse_message verifies auth/decrypt.
pub fn peek_v3(b: &[u8]) -> Option<(String, Vec<u8>, u8)> {
    let (u, e, f, _m) = peek_v3_full(b)?;
    Some((u, e, f))
}
pub fn peek_v3_full(b: &[u8]) -> Option<(String, Vec<u8>, u8, i64)> {
    let outer = read_tlv(b, 0, 0).ok()?;
    let c = outer.content;
    let ver = read_tlv(c, 0, 1).ok()?;
    let global = read_tlv(c, ver.total, 1).ok()?;
    let gc = global.content;
    let mut i = 0usize;
    let msg_id_t = read_tlv(gc, i, 2).ok()?;
    let msg_id = ber_int_content(msg_id_t.content).ok()?;
    i += msg_id_t.total;
    i += read_tlv(gc, i, 2).ok()?.total;
    let flags_t = read_tlv(gc, i, 2).ok()?;
    let flags = *flags_t.content.first()?;
    let sec = read_tlv(c, ver.total + global.total, 1).ok()?;
    if sec.tag != 0x04 { return None; }
    let sec_seq = read_tlv(sec.content, 0, 2).ok()?;
    let sc = sec_seq.content;
    let engine = read_tlv(sc, 0, 3).ok()?;
    let mut j = engine.total;
    for _ in 0..2 { j += read_tlv(sc, j, 3).ok()?.total; }
    let user = read_tlv(sc, j, 3).ok()?;
    if user.content.len() > 64 || engine.content.len() > 64 { return None; }
    Some((String::from_utf8_lossy(user.content).to_string(), engine.content.to_vec(), flags, msg_id))
}

// ---------- syslog ----------
pub fn sanitize(s: &str) -> String {
    // Strip ANSI escapes + control chars (log injection), cap length.
    let mut out = String::with_capacity(s.len().min(MAX_STRING));
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) { break; }
                }
            }
            continue;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' { out.push(' '); continue; }
        if (ch as u32) < 0x20 || ch as u32 == 0x7f { continue; }
        out.push(ch);
        if out.len() >= MAX_STRING { break; }
    }
    out.trim().to_string()
}

#[derive(Debug, Clone)]
pub struct SyslogParsed {
    pub facility: Option<i64>,
    pub severity: Option<i64>,
    pub hostname: String,
    pub app: String,
    pub message: String,
    pub sender_ts: String,
    pub parse_failed: bool,
    pub format: String,
}
pub fn parse_syslog(raw: &[u8]) -> SyslogParsed {
    let text = sanitize(&String::from_utf8_lossy(&raw[..raw.len().min(MAX_PACKET)]));
    let mut rest = text.as_str();
    let mut facility = None;
    let mut severity = None;
    if rest.starts_with('<') {
        if let Some(end) = rest.find('>') {
            if end <= 5 {
                if let Ok(pri) = rest[1..end].parse::<i64>() {
                    if (0..=191).contains(&pri) {
                        facility = Some(pri / 8);
                        severity = Some(pri % 8);
                        rest = &rest[end + 1..];
                    }
                }
            }
        }
    }
    // RFC 5424: VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG
    if let Some(after_ver) = rest.strip_prefix("1 ") {
        let parts: Vec<&str> = after_ver.splitn(7, ' ').collect();
        if parts.len() >= 6 {
            let mut msg = String::new();
            let tail = parts[5..].join(" ");
            // structured data: "-" or [..][..] then space + message
            if let Some(stripped) = tail.strip_prefix("- ") {
                msg = stripped.to_string();
            } else if tail.starts_with('[') {
                let mut depth = 0i32;
                let mut idx = None;
                for (i, ch) in tail.char_indices() {
                    match ch {
                        '[' => depth += 1,
                        ']' => { depth -= 1; if depth == 0 { idx = Some(i); } }
                        ' ' if depth == 0 => { idx = Some(i); break; }
                        _ => {}
                    }
                    if i > 4096 { break; }
                }
                if let Some(i) = idx {
                    msg = tail[i..].trim_start_matches([' ', ']']).to_string();
                }
            }
            if msg.is_empty() && parts.len() == 7 { msg = parts[6].to_string(); }
            return SyslogParsed {
                facility, severity,
                hostname: nil_dash(parts[1]), app: nil_dash(parts[2]),
                message: sanitize(&msg), sender_ts: parts[0].to_string(),
                parse_failed: false, format: "rfc5424".into(),
            };
        }
    }
    // RFC 3164: Mmm dd hh:mm:ss HOST APP[pid]: MSG
    let months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
    let bytes = rest.as_bytes();
    if rest.len() > 16 && rest.is_char_boundary(3) && rest.is_char_boundary(15) && rest.is_char_boundary(16)
        && months.contains(&&rest[..3]) && bytes.get(3) == Some(&b' ') {
        let after_ts = &rest[16..];
        if let Some((host, remainder)) = after_ts.split_once(' ') {
            let (app, msg) = match remainder.split_once(": ") {
                Some((a, m)) => (a.split('[').next().unwrap_or(a).to_string(), m.to_string()),
                None => (String::new(), remainder.to_string()),
            };
            return SyslogParsed {
                facility, severity, hostname: host.to_string(), app,
                message: sanitize(&msg), sender_ts: rest[..15].to_string(),
                parse_failed: false, format: "rfc3164".into(),
            };
        }
    }
    // Malformed: store raw sanitized, flag it, never drop silently.
    SyslogParsed {
        facility, severity, hostname: String::new(), app: String::new(),
        message: text, sender_ts: String::new(), parse_failed: true,
        format: "raw".into(),
    }
}
fn nil_dash(s: &str) -> String {
    if s == "-" { String::new() } else { s.to_string() }
}

/// RFC 6587 framing state machine for one TCP connection buffer.
/// Supports octet-counting and LF-delimited frames in one stream.
/// Returns (complete frames, bytes consumed, error).
pub fn extract_frames(buf: &[u8]) -> (Vec<Vec<u8>>, usize, Option<String>) {
    let mut frames = Vec::new();
    let mut i = 0usize;
    loop {
        if i >= buf.len() { break; }
        // Octet-counting: DIGITS SP frame
        if buf[i].is_ascii_digit() {
            let mut j = i;
            while j < buf.len() && buf[j].is_ascii_digit() && j - i <= 6 { j += 1; }
            if j < buf.len() && buf[j] == b' ' && j > i {
                let len: usize = match std::str::from_utf8(&buf[i..j]).unwrap_or("").parse() {
                    Ok(n) => n,
                    Err(_) => return (frames, i, Some("bad octet count".into())),
                };
                if len == 0 || len > MAX_PACKET {
                    return (frames, i, Some("frame size out of bounds".into()));
                }
                if buf.len() < j + 1 + len { break; } // incomplete, wait
                frames.push(buf[j + 1..j + 1 + len].to_vec());
                i = j + 1 + len;
                continue;
            }
            if j >= buf.len() { break; } // maybe header still arriving
            // digit-start but not octet framing: fall through to LF
        }
        match buf[i..].iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let frame = &buf[i..i + pos];
                let frame = if frame.last() == Some(&b'\r') { &frame[..frame.len() - 1] } else { frame };
                if frame.len() > MAX_PACKET {
                    return (frames, i, Some("frame too large".into()));
                }
                if !frame.is_empty() { frames.push(frame.to_vec()); }
                i += pos + 1;
            }
            None => {
                if buf.len() - i > MAX_PACKET {
                    return (frames, i, Some("unterminated frame too large".into()));
                }
                break;
            }
        }
    }
    (frames, i, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if content.len() < 128 { o.push(content.len() as u8); }
        else if content.len() < 256 { o.extend([0x81, content.len() as u8]); }
        else { o.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]); }
        o.extend_from_slice(content);
        o
    }
    fn int(v: i64) -> Vec<u8> { tlv(0x02, &[v as u8]) }
    fn oid_b(oid: &[u32]) -> Vec<u8> {
        let mut c = vec![(oid[0] * 40 + oid[1]) as u8];
        for &a in &oid[2..] {
            if a == 0 { c.push(0); continue; }
            let mut tmp = vec![];
            let mut x = a;
            while x > 0 { tmp.push((x & 0x7f) as u8); x >>= 7; }
            tmp.reverse();
            for i in 0..tmp.len() - 1 { tmp[i] |= 0x80; }
            c.extend(tmp);
        }
        tlv(0x06, &c)
    }
    fn vb(oid: &[u32], val: Vec<u8>) -> Vec<u8> { tlv(0x30, &[oid_b(oid), val].concat()) }
    pub fn v2c_trap(community: &str, trap_oid: &[u32], if_index: u32, pdu: u8) -> Vec<u8> {
        let vbs = [
            vb(&[1,3,6,1,2,1,1,3,0], tlv(0x43, &[0, 1, 0, 0])),
            vb(&[1,3,6,1,6,3,1,1,4,1,0], oid_b(trap_oid)),
            vb(&[1,3,6,1,2,1,2,2,1,1,if_index], int(if_index as i64)),
        ].concat();
        let pdu_content = [int(77), int(0), int(0), tlv(0x30, &vbs)].concat();
        let msg = [int(1), tlv(0x04, community.as_bytes()), tlv(pdu, &pdu_content)].concat();
        tlv(0x30, &msg)
    }
    #[test]
    fn v2c_linkdown_parse_instance() {
        let pkt = v2c_trap("public", &[1,3,6,1,6,3,1,1,5,3], 2, 0xa7);
        let t = parse_trap_v1_v2c(&pkt).unwrap();
        assert_eq!(t.trap_oid, "1.3.6.1.6.3.1.1.5.3");
        assert_eq!(generic_trap_name(&t.trap_oid), Some("linkDown"));
        assert_eq!(instance_key(&t.varbinds), "ifIndex=2");
        assert_eq!(t.community, "public");
    }
    #[test]
    fn v1_rfc3584_mapping() {
        let vbs = vb(&[1,3,6,1,2,1,2,2,1,1,5], int(5));
        let pdu_content = [
            oid_b(&[1,3,6,1,4,1,9]), tlv(0x40, &[10,0,0,1]),
            int(2), int(0), tlv(0x43, &[0, 2, 0, 0]), tlv(0x30, &vbs),
        ].concat();
        let msg = [int(0), tlv(0x04, b"public"), tlv(0xa4, &pdu_content)].concat();
        let pkt = tlv(0x30, &msg);
        let t = parse_trap_v1_v2c(&pkt).unwrap();
        assert_eq!(t.trap_oid, "1.3.6.1.6.3.1.1.5.3"); // generic 2 -> linkDown
        assert_eq!(t.agent_addr, "10.0.0.1");
        assert_eq!(instance_key(&t.varbinds), "ifIndex=5");
        // enterprise specific
        let pdu2 = [
            oid_b(&[1,3,6,1,4,1,9]), tlv(0x40, &[10,0,0,1]),
            int(6), int(42), tlv(0x43, &[0, 2, 0, 0]), tlv(0x30, &vbs),
        ].concat();
        let pkt2 = tlv(0x30, &[int(0), tlv(0x04, b"public"), tlv(0xa4, &pdu2)].concat());
        assert_eq!(parse_trap_v1_v2c(&pkt2).unwrap().trap_oid, "1.3.6.1.4.1.9.0.42");
    }
    #[test]
    fn ber_hardening_no_panic_fuzz_corpus() {
        // Deterministic pseudo-random + mutated valid packets: never panic.
        let valid = v2c_trap("public", &[1,3,6,1,6,3,1,1,5,3], 1, 0xa7);
        let mut seed: u64 = 0x12345678;
        let mut next = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        for i in 0..4000 {
            let mut pkt = valid.clone();
            match i % 4 {
                0 => { let n = (next() as usize) % (pkt.len() + 1); pkt.truncate(n); }
                1 => { for _ in 0..8 { let p = (next() as usize) % pkt.len(); pkt[p] = next() as u8; } }
                2 => { pkt = (0..(next() % 200)).map(|_| next() as u8).collect(); }
                _ => { let p = (next() as usize) % pkt.len(); pkt[p] = 0xff; pkt.insert(p, 0x82); }
            }
            let _ = parse_trap_v1_v2c(&pkt);
            let _ = peek_version(&pkt);
            let _ = peek_v3(&pkt);
            let _ = parse_syslog(&pkt);
            let _ = extract_frames(&pkt);
        }
        // Specific hostile lengths
        assert!(parse_trap_v1_v2c(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(parse_trap_v1_v2c(&[0x30, 0x80, 0x02, 0x01, 0x01]).is_err()); // indefinite
        assert!(read_tlv(&[0x04, 0x82, 0xff, 0xff, 1], 0, 0).is_err());
    }
    #[test]
    fn syslog_parse_formats() {
        let a = parse_syslog(b"<134>Oct 11 22:14:15 router1 sshd[123]: Accepted password");
        assert_eq!((a.facility, a.severity), (Some(16), Some(6)));
        assert_eq!(a.hostname, "router1");
        assert_eq!(a.app, "sshd");
        assert!(!a.parse_failed);
        let b = parse_syslog(b"<165>1 2026-12-18T10:00:00Z fw1 panos 1 ID47 [exampleSDID@32473 iut=\"3\"] link down eth1");
        assert_eq!(b.format, "rfc5424");
        assert_eq!(b.app, "panos");
        assert!(b.message.contains("link down"));
        let c = parse_syslog(b"garbage \x1b[31mred\x1b[0m\ninjected");
        assert!(c.parse_failed);
        assert!(!c.message.contains('\x1b') && !c.message.contains('\n'));
    }
    #[test]
    fn rfc6587_framing() {
        let (f, used, err) = extract_frames(b"5 hello5 worl");
        assert_eq!(f.len(), 1);
        assert_eq!(used, 7);
        assert!(err.is_none());
        let (f, _, _) = extract_frames(b"<13>line one\n<13>line two\r\npartial");
        assert_eq!(f.len(), 2);
        let (_, _, err) = extract_frames(b"999999 x");
        assert!(err.is_some());
    }
    #[test]
    fn allowlist_default_deny() {
        assert!(!allowlisted(&[], "127.0.0.1".parse().unwrap()));
        assert!(allowlisted(&["127.0.0.0/8".into()], "127.0.0.1".parse().unwrap()));
        assert!(!allowlisted(&["10.0.0.0/8".into()], "127.0.0.1".parse().unwrap()));
        assert!(allowlisted(&["::1/128".into()], "::1".parse().unwrap()));
        assert!(!allowlisted(&["::1/128".into()], "127.0.0.1".parse().unwrap()));
    }
    #[test]
    fn token_bucket_caps() {
        let mut tb = TokenBuckets::new(3);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(tb.allow(ip) && tb.allow(ip) && tb.allow(ip));
        assert!(!tb.allow(ip));
    }
}
