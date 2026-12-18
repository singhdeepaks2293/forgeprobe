// SPDX-License-Identifier: Apache-2.0
//! ForgeProbe v0.3 — lightweight network monitoring, one binary.
//! Read-only monitoring only: no SNMP SET, no device config, no SSH commands.
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    path::{Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{broadcast, Semaphore};

const VERSION: &str = "0.3.0";
mod receiver;
mod snmp3;
const UI_HTML: &str = include_str!("ui.html");

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}
fn rand_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}
fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
fn new_id(prefix: &str) -> String {
    format!("{}_{}", prefix, &rand_hex(8))
}
fn clamp(v: i64, lo: i64, hi: i64) -> i64 {
    v.max(lo).min(hi)
}

// ---------- roles / permissions ----------
#[derive(Clone, Debug, PartialEq)]
enum Role {
    Admin,
    Operator,
    Viewer,
    L1,
    L2,
    L3,
}
impl Role {
    fn parse(s: &str) -> Option<Role> {
        Some(match s.to_ascii_lowercase().as_str() {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            "viewer" => Role::Viewer,
            "l1" => Role::L1,
            "l2" => Role::L2,
            "l3" => Role::L3,
            _ => return None,
        })
    }
    fn name(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
            Role::L1 => "l1",
            Role::L2 => "l2",
            Role::L3 => "l3",
        }
    }
    /// action: read | write | ack | admin
    fn can(&self, action: &str) -> bool {
        match action {
            "read" => true,
            "ack" => matches!(self, Role::Admin | Role::Operator | Role::L1 | Role::L2 | Role::L3),
            "write" => matches!(self, Role::Admin | Role::Operator | Role::L2 | Role::L3),
            "admin" => matches!(self, Role::Admin | Role::L3),
            _ => false,
        }
    }
}

#[derive(Clone)]
struct AuthUser {
    id: String,
    username: String,
    role: Role,
    via: String, // session | apikey
    scopes: Vec<String>,
}
impl AuthUser {
    fn can(&self, action: &str) -> bool {
        if self.via == "apikey" && !self.scopes.is_empty() {
            // scopes: read, write, ack, admin (admin implies all)
            if self.scopes.iter().any(|s| s == "admin") {
                return self.role.can(action);
            }
            if !self.scopes.iter().any(|s| s == action) {
                return false;
            }
        }
        self.role.can(action)
    }
}

// ---------- DB ----------
struct App {
    db: Mutex<Connection>,
    data_dir: PathBuf,
    key: Mutex<[u8; 32]>,
    key_version: Mutex<i64>,
    no_ui: bool,
    events_tx: broadcast::Sender<String>,
    running: Mutex<HashSet<String>>,
    target_locks: Mutex<HashMap<String, Arc<Semaphore>>>,
    fast_sem: Arc<Semaphore>,
    snmp_sem: Arc<Semaphore>,
    sched_heartbeat: Mutex<i64>,
    login_attempts: Mutex<HashMap<String, Vec<i64>>>,
    rate: Mutex<HashMap<String, Vec<i64>>>,
    discovery_cancel: Mutex<HashSet<String>>,
    setup_token_hash: Mutex<Option<String>>,
    receiver: Mutex<ReceiverRuntime>,
    started: i64,
}
type Shared = Arc<App>;

fn open_db(dir: &FsPath) -> Connection {
    std::fs::create_dir_all(dir).unwrap();
    let conn = Connection::open(dir.join("forgeprobe.db")).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
         PRAGMA busy_timeout=5000;",
    )
    .unwrap();
    migrate(&conn);
    conn
}

fn migrate(conn: &Connection) {
    // Versioned migrations; v1 = initial schema.
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap_or(0);
    if v < 1 {
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE, pass_hash TEXT, role TEXT, created INTEGER, disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT, csrf TEXT, expires INTEGER, created INTEGER);
CREATE TABLE IF NOT EXISTS api_keys(id TEXT PRIMARY KEY, name TEXT, key_hash TEXT, prefix TEXT, role TEXT, scopes TEXT, expires INTEGER, revoked INTEGER DEFAULT 0, created INTEGER, last_used INTEGER);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, name TEXT, host TEXT, device_type TEXT, type_confidence REAL, site TEXT, groups_json TEXT, tags_json TEXT, snmp_version TEXT, snmp_optin INTEGER DEFAULT 0, secret_id TEXT, notes TEXT, created INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS checks(id TEXT PRIMARY KEY, device_id TEXT, name TEXT, kind TEXT, target TEXT, interval_s INTEGER, timeout_s INTEGER, enabled INTEGER DEFAULT 1, config_json TEXT, depends_on TEXT, next_run INTEGER DEFAULT 0, last_run INTEGER, last_status TEXT, last_value REAL, last_message TEXT, created INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY AUTOINCREMENT, check_id TEXT, ts INTEGER, status TEXT, value REAL, message TEXT, latency_ms REAL);
CREATE INDEX IF NOT EXISTS idx_results_check_ts ON results(check_id, ts);
CREATE TABLE IF NOT EXISTS metrics(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, device_id TEXT, check_id TEXT, metric TEXT, value REAL);
CREATE INDEX IF NOT EXISTS idx_metrics ON metrics(check_id, metric, ts);
CREATE TABLE IF NOT EXISTS rollups(bucket INTEGER, period INTEGER, check_id TEXT, metric TEXT, avg_v REAL, min_v REAL, max_v REAL, cnt INTEGER, PRIMARY KEY(bucket, period, check_id, metric));
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, check_id TEXT UNIQUE, state TEXT DEFAULT 'UNKNOWN', fail_count INTEGER DEFAULT 0, recover_count INTEGER DEFAULT 0, missed_count INTEGER DEFAULT 0, since INTEGER, ack_until INTEGER, ack_by TEXT, silence_until INTEGER, suppressed INTEGER DEFAULT 0, transition_seq INTEGER DEFAULT 0, updated INTEGER);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT, source TEXT, message TEXT, correlation_id TEXT, data_json TEXT);
CREATE TABLE IF NOT EXISTS secrets(id TEXT PRIMARY KEY, name TEXT, kind TEXT, ciphertext TEXT, key_version INTEGER, created INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS entities(kind TEXT, id TEXT, name TEXT, data_json TEXT, created INTEGER, updated INTEGER, PRIMARY KEY(kind, id));
CREATE TABLE IF NOT EXISTS interfaces(device_id TEXT, if_index INTEGER, name TEXT, admin_status TEXT, oper_status TEXT, speed_bps REAL, in_octets REAL, out_octets REAL, in_errors REAL, out_errors REAL, in_discards REAL, out_discards REAL, in_bps REAL, out_bps REAL, updated INTEGER, PRIMARY KEY(device_id, if_index));
CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, channel_id TEXT, alert_id TEXT, dedup_key TEXT, status TEXT, attempts INTEGER DEFAULT 0, next_attempt INTEGER, last_error TEXT, payload_json TEXT, created INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS heartbeats(check_id TEXT PRIMARY KEY, token_hash TEXT, expires INTEGER, last_seen INTEGER, rate_count INTEGER DEFAULT 0, rate_window INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS idempotency(key TEXT PRIMARY KEY, response_json TEXT, created INTEGER);
PRAGMA user_version=1;
"#,
        )
        .unwrap();
    }
    if v < 2 {
        // v2: SNMPv3 device fields + persisted engine cache (additive).
        for col in [
            "snmp_username TEXT DEFAULT ''",
            "snmp_auth_protocol TEXT DEFAULT ''",
            "snmp_priv_protocol TEXT DEFAULT ''",
            "snmp_context TEXT DEFAULT ''",
            "snmp_engine_id TEXT DEFAULT ''",
            "snmp_engine_boots INTEGER DEFAULT 0",
            "snmp_engine_time INTEGER DEFAULT 0",
            "snmp_engine_learned INTEGER DEFAULT 0",
        ] {
            let _ = conn.execute(&format!("ALTER TABLE devices ADD COLUMN {col}"), []);
        }
        let _ = conn.execute_batch("PRAGMA user_version=2;");
    }
    if v < 3 {
        // v3: trap/syslog receiver. Event != alert separate objects.
        let _ = conn.execute_batch(r#"
CREATE TABLE IF NOT EXISTS event_rules(id TEXT PRIMARY KEY, name TEXT, kind TEXT, priority INTEGER DEFAULT 100,
  enabled INTEGER DEFAULT 1, action TEXT DEFAULT 'alert', oid_prefix TEXT DEFAULT '',
  severity_max INTEGER, pattern TEXT DEFAULT '', pair_group TEXT DEFAULT '',
  hit_count INTEGER DEFAULT 0, created INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS event_alerts(id TEXT PRIMARY KEY, rule_id TEXT, pair_key TEXT,
  device_id TEXT, device_key TEXT, instance_key TEXT DEFAULT '', state TEXT DEFAULT 'OK',
  since INTEGER, ack_until INTEGER, ack_by TEXT, silence_until INTEGER,
  last_event_seq INTEGER, event_count INTEGER DEFAULT 0, transition_seq INTEGER DEFAULT 0,
  message TEXT, created INTEGER, updated INTEGER,
  UNIQUE(pair_key, device_key, instance_key));
CREATE TABLE IF NOT EXISTS alert_lifecycle(id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT,
  ts INTEGER, from_state TEXT, to_state TEXT, event_seq INTEGER, actor TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS idx_event_alerts_state ON event_alerts(state, since);
CREATE INDEX IF NOT EXISTS idx_lifecycle_alert ON alert_lifecycle(alert_id, ts);
"#);
        for col in ["device_id TEXT", "source_ip TEXT DEFAULT ''", "truncated INTEGER DEFAULT 0"] {
            let _ = conn.execute(&format!("ALTER TABLE events ADD COLUMN {col}"), []);
        }
        let _ = conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_events_kind_ts ON events(kind, ts);
             CREATE INDEX IF NOT EXISTS idx_events_device_ts ON events(device_id, ts);
             PRAGMA user_version=3;");
        // Generic trap pack (own authored rules, Checkmk-EC-inspired behaviour).
        let t = now();
        for (id, name, pri, action, oid, pair) in [
            ("rule_generic_linkdown", "Generic linkDown", 10, "alert", "1.3.6.1.6.3.1.1.5.3", "generic-link"),
            ("rule_generic_linkup", "Generic linkUp clear", 11, "clear", "1.3.6.1.6.3.1.1.5.4", "generic-link"),
            ("rule_generic_coldstart", "Generic coldStart", 20, "alert", "1.3.6.1.6.3.1.1.5.1", "generic-coldstart"),
            ("rule_generic_authfailure", "Generic authenticationFailure", 30, "alert", "1.3.6.1.6.3.1.1.5.5", "generic-authfailure"),
        ] {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO event_rules(id,name,kind,priority,enabled,action,oid_prefix,severity_max,pattern,pair_group,hit_count,created,updated)
                 VALUES(?1,?2,'trap',?3,1,?4,?5,NULL,'',?6,0,?7,?7)",
                params![id, name, pri, action, oid, pair, t]);
        }
    }
}

fn setting_get(conn: &Connection, k: &str) -> Option<String> {
    conn.query_row("SELECT v FROM settings WHERE k=?1", params![k], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}
fn setting_set(conn: &Connection, k: &str, v: &str) {
    let _ = conn.execute(
        "INSERT INTO settings(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=?2",
        params![k, v],
    );
}

fn log_event(app: &Shared, kind: &str, source: &str, message: &str, data: Value) {
    let corr = new_id("corr");
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO events(ts,kind,source,message,correlation_id,data_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![now(), kind, source, message, corr, data.to_string()],
        );
    }
    let _ = app.events_tx.send(
        json!({"kind":kind,"source":source,"message":message,"ts":now()}).to_string(),
    );
    eprintln!(
        "{}",
        json!({"ts":now(),"level":"info","kind":kind,"source":source,"msg":message})
    );
}

// ---------- vault-lite ----------
fn load_or_create_key(dir: &FsPath) -> [u8; 32] {
    if let Ok(v) = std::env::var("FORGEPROBE_MASTER_KEY") {
        if let Ok(b) = B64.decode(v.trim()) {
            if b.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&b);
                return k;
            }
        }
        if v.len() == 64 {
            if let Ok(b) = hex::decode(&v) {
                let mut k = [0u8; 32];
                k.copy_from_slice(&b);
                return k;
            }
        }
        eprintln!("FORGEPROBE_MASTER_KEY set but invalid (need base64/hex 32 bytes); falling back to key file");
    }
    let path = dir.join("master.key");
    if let Ok(s) = std::fs::read_to_string(&path) {
        if let Ok(b) = B64.decode(s.trim()) {
            if b.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&b);
                return k;
            }
        }
    }
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    std::fs::write(&path, B64.encode(k)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    k
}
fn encrypt_secret(key: &[u8; 32], plaintext: &str) -> String {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes()).unwrap();
    format!("{}:{}", B64.encode(nonce), B64.encode(ct))
}
fn decrypt_secret(key: &[u8; 32], stored: &str) -> Option<String> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    let (n, c) = stored.split_once(':')?;
    let nonce = B64.decode(n).ok()?;
    let ct = B64.decode(c).ok()?;
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let pt = cipher.decrypt(Nonce::from_slice(&nonce), ct.as_ref()).ok()?;
    String::from_utf8(pt).ok()
}
fn get_secret(app: &Shared, id: &str) -> Option<String> {
    let ct: Option<String> = {
        let conn = app.db.lock().unwrap();
        conn.query_row("SELECT ciphertext FROM secrets WHERE id=?1", params![id], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    };
    let key = *app.key.lock().unwrap();
    ct.and_then(|c| decrypt_secret(&key, &c))
}

// ---------- check execution ----------
#[derive(Clone, Debug)]
struct CheckOutcome {
    status: String, // OK PROBLEM UNKNOWN
    value: Option<f64>,
    message: String,
    latency_ms: Option<f64>,
    metrics: Vec<(String, f64)>,
}
impl CheckOutcome {
    fn ok(v: f64, msg: String, lat: f64) -> Self {
        Self { status: "OK".into(), value: Some(v), message: msg, latency_ms: Some(lat), metrics: vec![("value".into(), v), ("latency_ms".into(), lat)] }
    }
    fn problem(msg: String, lat: Option<f64>) -> Self {
        Self { status: "PROBLEM".into(), value: Some(0.0), message: msg, latency_ms: lat, metrics: vec![("value".into(), 0.0)] }
    }
    fn unknown(msg: String) -> Self {
        Self { status: "UNKNOWN".into(), value: None, message: msg, latency_ms: None, metrics: vec![] }
    }
}

fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    (h, port)
        .to_socket_addrs()
        .map(|i| i.collect::<Vec<_>>())
        .map_err(|e| format!("dns resolve {host}: {e}"))
        .and_then(|v| if v.is_empty() { Err(format!("dns resolve {host}: no addresses")) } else { Ok(v) })
}
fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn tcp_check(host: &str, port: u16, timeout: Duration) -> CheckOutcome {
    let start = Instant::now();
    let addrs = match resolve_host(host, port) { Ok(a) => a, Err(e) => return CheckOutcome::problem(e, None) };
    for a in &addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(_) => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                return CheckOutcome::ok(1.0, format!("tcp {a} open"), ms);
            }
            Err(e) => {
                if a == addrs.last().unwrap() {
                    return CheckOutcome::problem(format!("tcp connect {a}: {e}"), Some(start.elapsed().as_secs_f64() * 1000.0));
                }
            }
        }
    }
    CheckOutcome::problem("tcp: no address".into(), None)
}

fn dns_check(host: &str, cfg: &Value) -> CheckOutcome {
    let start = Instant::now();
    let want = cfg.get("record_type").and_then(|v| v.as_str()).unwrap_or("A").to_ascii_uppercase();
    match resolve_host(host, 53) {
        Ok(addrs) => {
            let filtered: Vec<_> = addrs.iter().filter(|a| match want.as_str() {
                "AAAA" => a.is_ipv6(),
                "A" => a.is_ipv4(),
                _ => true,
            }).collect();
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            if filtered.is_empty() {
                CheckOutcome::problem(format!("dns {host}: no {want} record"), Some(ms))
            } else {
                let mut o = CheckOutcome::ok(filtered.len() as f64, format!("dns {host} {want}: {}", filtered[0].ip()), ms);
                o.metrics.push(("answers".into(), filtered.len() as f64));
                o
            }
        }
        Err(e) => CheckOutcome::problem(e, Some(start.elapsed().as_secs_f64() * 1000.0)),
    }
}

// Minimal DER walk to X.509 validity notAfter (epoch seconds).
fn der_len(b: &[u8], mut i: usize) -> Option<(usize, usize)> {
    let first = *b.get(i)?; i += 1;
    if first & 0x80 == 0 { return Some((first as usize, i)); }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 { return None; }
    let mut len = 0usize;
    for _ in 0..n { len = (len << 8) | *b.get(i)? as usize; i += 1; }
    Some((len, i))
}
fn der_tlv(b: &[u8], i: usize) -> Option<(u8, usize, usize, usize)> {
    // returns (tag, header_len, content_start, total_len)
    let tag = *b.get(i)?;
    let (len, cs) = der_len(b, i + 1)?;
    Some((tag, cs - i, cs, (cs - i) + len))
}
fn parse_asn1_time(tag: u8, s: &str) -> Option<i64> {
    // UTCTime YYMMDDHHMMSSZ (0x17) / GeneralizedTime YYYYMMDDHHMMSSZ (0x18)
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let (y, rest) = if tag == 0x17 {
        if digits.len() < 12 { return None; }
        let yy: i64 = digits[0..2].parse().ok()?;
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
    } else {
        if digits.len() < 14 { return None; }
        (digits[0..4].parse::<i64>().ok()?, &digits[4..])
    };
    let mo: i64 = rest[0..2].parse().ok()?;
    let d: i64 = rest[2..4].parse().ok()?;
    let h: i64 = rest[4..6].parse().ok()?;
    let mi: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    // days from civil (Howard Hinnant)
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + sec)
}
fn cert_not_after(der: &[u8]) -> Option<i64> {
    // Certificate SEQ -> tbsCertificate SEQ -> [0] version?, serial, sigAlg,
    // issuer, validity SEQ { notBefore, notAfter }
    let (_, _, cs, _) = der_tlv(der, 0)?;
    let (_, _, tbs, _) = der_tlv(der, cs)?;
    let mut i = tbs;
    let (tag, _, _, total) = der_tlv(der, i)?;
    if tag == 0xa0 { i += total; } // version explicit
    for _ in 0..3 { let (_, _, _, t) = der_tlv(der, i)?; i += t; } // serial, alg, issuer
    let (_, _, validity, _) = der_tlv(der, i)?;
    let (_, _, _, t1) = der_tlv(der, validity)?; // notBefore
    let j = validity + t1;
    let (tag2, _, cs2, total2) = der_tlv(der, j)?;
    let content = std::str::from_utf8(&der[cs2..j + total2]).ok()?;
    parse_asn1_time(tag2, content)
}

#[derive(Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(&self, _e: &rustls::pki_types::CertificateDer<'_>, _i: &[rustls::pki_types::CertificateDer<'_>], _s: &rustls::pki_types::ServerName<'_>, _o: &[u8], _t: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _m: &[u8], _c: &rustls::pki_types::CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _m: &[u8], _c: &rustls::pki_types::CertificateDer<'_>, _d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn tls_connect(addr: SocketAddr, sni: &str, insecure: bool, timeout: Duration) -> Result<(rustls::StreamOwned<rustls::ClientConnection, TcpStream>, Option<i64>), String> {
    let sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("tcp {addr}: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let provider = rustls::crypto::ring::default_provider();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let config = if insecure {
        builder.dangerous().with_custom_certificate_verifier(Arc::new(InsecureVerifier)).with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_string()).map_err(|e| format!("sni: {e}"))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    stream.conn.complete_io(&mut stream.sock).map_err(|e| format!("tls handshake: {e}"))?;
    let not_after = stream.conn.peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|c| cert_not_after(c.as_ref()));
    Ok((stream, not_after))
}

fn tls_check(host: &str, port: u16, cfg: &Value, timeout: Duration) -> CheckOutcome {
    let start = Instant::now();
    let insecure = cfg.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false);
    let warn_days = cfg.get("warn_days").and_then(|v| v.as_f64()).unwrap_or(14.0);
    let addrs = match resolve_host(host, port) { Ok(a) => a, Err(e) => return CheckOutcome::problem(e, None) };
    match tls_connect(addrs[0], host, insecure, timeout) {
        Ok((_, Some(not_after))) => {
            let days = (not_after - now()) as f64 / 86400.0;
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let mut o = if days < 0.0 {
                CheckOutcome::problem(format!("tls cert EXPIRED {:.1} days ago", -days), Some(ms))
            } else if days < warn_days {
                CheckOutcome::problem(format!("tls cert expires in {days:.1} days (< {warn_days})"), Some(ms))
            } else {
                CheckOutcome::ok(days, format!("tls cert valid {days:.1} more days{}", if insecure { " [insecure verify OFF]" } else { "" }), ms)
            };
            o.value = Some(days);
            o.metrics.push(("cert_days_left".into(), days));
            o
        }
        Ok((_, None)) => CheckOutcome::unknown("tls: could not parse peer certificate expiry".into()),
        Err(e) => CheckOutcome::problem(e, Some(start.elapsed().as_secs_f64() * 1000.0)),
    }
}

fn parse_url(url: &str) -> Result<(String, String, u16, String), String> {
    let (scheme, rest) = url.split_once("://").ok_or("url missing scheme")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" { return Err(format!("unsupported scheme {scheme}")); }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') { return Err("url credentials not allowed; use secret reference".into()); }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, p) = stripped.split_once(']').ok_or("bad ipv6 url")?;
        (h.to_string(), p.strip_prefix(':').and_then(|x| x.parse().ok()).unwrap_or(if scheme == "https" { 443 } else { 80 }))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse().map_err(|_| "bad port")?)
    } else {
        (authority.to_string(), if scheme == "https" { 443 } else { 80 })
    };
    Ok((scheme, host, port, path.to_string()))
}

/// HTTP check: GET/HEAD only, enforced here and at API validation.
fn http_check(url: &str, cfg: &Value, timeout: Duration) -> CheckOutcome {
    let method = cfg.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_ascii_uppercase();
    if method != "GET" && method != "HEAD" {
        return CheckOutcome::unknown(format!("http method {method} forbidden: checks are GET/HEAD only (read-only invariant)"));
    }
    let insecure = cfg.get("insecure").and_then(|v| v.as_bool()).unwrap_or(false);
    let allow_private_redirect = cfg.get("allow_private_redirect").and_then(|v| v.as_bool()).unwrap_or(false);
    let expected: Vec<i64> = cfg.get("expected_status").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_else(|| vec![200]);
    let start = Instant::now();
    let mut current = url.to_string();
    let mut first_host: Option<String> = None;
    for hop in 0..=5 {
        let (scheme, host, port, path) = match parse_url(&current) { Ok(x) => x, Err(e) => return CheckOutcome::problem(e, None) };
        if first_host.is_none() { first_host = Some(host.clone()); }
        let addrs = match resolve_host(&host, port) { Ok(a) => a, Err(e) => return CheckOutcome::problem(e, None) };
        // SSRF/redirect policy: a redirect to a different host resolving to
        // private space is blocked unless explicitly allowed. The originally
        // configured target is authorized by the operator who created it.
        if hop > 0 && Some(&host) != first_host.as_ref() && !allow_private_redirect
            && addrs.iter().any(|a| is_private_ip(&a.ip())) {
            return CheckOutcome::problem(format!("redirect to private address via {host} blocked (allow_private_redirect off)"), None);
        }
        let addr = addrs[0];
        let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ForgeProbe/0.2\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        let raw: Result<Vec<u8>, String> = (|| {
            let mut buf = Vec::new();
            if scheme == "https" {
                let (mut s, _) = tls_connect(addr, &host, insecure, timeout)?;
                s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => { buf.extend_from_slice(&chunk[..n]); if buf.len() > 1024 * 1024 { break; } }
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e.to_string()),
                    }
                }
            } else {
                let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("tcp {addr}: {e}"))?;
                s.set_read_timeout(Some(timeout)).ok();
                s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => { buf.extend_from_slice(&chunk[..n]); if buf.len() > 1024 * 1024 { break; } }
                        Err(e) => return Err(e.to_string()),
                    }
                }
            }
            Ok(buf)
        })();
        let raw = match raw { Ok(r) => r, Err(e) => return CheckOutcome::problem(e, Some(start.elapsed().as_secs_f64() * 1000.0)) };
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, body) = match text.split_once("\r\n\r\n") { Some(x) => x, None => return CheckOutcome::problem("http: malformed response".into(), None) };
        let status: i64 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if [301, 302, 303, 307, 308].contains(&status) {
            if hop == 5 { return CheckOutcome::problem("http: too many redirects".into(), None); }
            let loc = head.lines().find(|l| l.to_ascii_lowercase().starts_with("location:"))
                .map(|l| l[9..].trim().to_string());
            match loc {
                Some(l) if l.starts_with("http") => { current = l; continue; }
                Some(l) => { current = format!("{scheme}://{host}:{port}{}", if l.starts_with('/') { l } else { format!("/{l}") }); continue; }
                None => return CheckOutcome::problem("http redirect without Location".into(), None),
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        if !expected.contains(&status) {
            return CheckOutcome::problem(format!("http status {status}, expected {expected:?}"), Some(ms));
        }
        if let Some(kw) = cfg.get("keyword").and_then(|v| v.as_str()) {
            if !body.contains(kw) {
                return CheckOutcome::problem(format!("http keyword not found: {kw}"), Some(ms));
            }
        }
        if let Some(jp) = cfg.get("json_path").and_then(|v| v.as_str()) {
            let parsed: Result<Value, _> = serde_json::from_str(body.trim());
            match parsed {
                Ok(mut cur) => {
                    for part in jp.trim_start_matches("$.").split('.').filter(|s| !s.is_empty()) {
                        cur = cur.get(part).cloned().unwrap_or(Value::Null);
                    }
                    if cur.is_null() {
                        return CheckOutcome::problem(format!("http json_path {jp} not found"), Some(ms));
                    }
                    if let Some(want) = cfg.get("json_equals") {
                        if &cur != want {
                            return CheckOutcome::problem(format!("http json_path {jp} = {cur}, want {want}"), Some(ms));
                        }
                    }
                }
                Err(_) => return CheckOutcome::problem("http body is not JSON".into(), Some(ms)),
            }
        }
        let mut o = CheckOutcome::ok(status as f64, format!("http {status} {method} {url}{}", if insecure { " [insecure verify OFF]" } else { "" }), ms);
        o.metrics.push(("http_status".into(), status as f64));
        return o;
    }
    CheckOutcome::problem("http: redirect loop".into(), None)
}

fn icmp_check(host: &str, timeout: Duration) -> CheckOutcome {
    // Unprivileged ping socket (SOCK_DGRAM/IPPROTO_ICMP); needs
    // net.ipv4.ping_group_range to include our gid, else cap_net_raw.
    let start = Instant::now();
    let addrs = match resolve_host(host, 0) { Ok(a) => a, Err(e) => return CheckOutcome::problem(e, None) };
    let addr = addrs[0];
    let (domain, proto) = if addr.is_ipv6() {
        (socket2::Domain::IPV6, socket2::Protocol::ICMPV6)
    } else {
        (socket2::Domain::IPV4, socket2::Protocol::ICMPV4)
    };
    let sock = match socket2::Socket::new(domain, socket2::Type::DGRAM, Some(proto)) {
        Ok(s) => s,
        Err(e) => return CheckOutcome::unknown(format!("icmp socket unavailable ({e}); set net.ipv4.ping_group_range or cap_net_raw")),
    };
    sock.set_read_timeout(Some(timeout)).ok();
    let ident: u16 = (std::process::id() & 0xffff) as u16;
    let mut pkt = vec![if addr.is_ipv6() { 128u8 } else { 8u8 }, 0, 0, 0];
    pkt.extend_from_slice(&ident.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(b"forgeprobe");
    // checksum (IPv4; kernel computes for ping sockets, harmless to set)
    let mut sum: u32 = 0;
    for i in (0..pkt.len()).step_by(2) {
        let w = ((pkt[i] as u32) << 8) | (*pkt.get(i + 1).unwrap_or(&0) as u32);
        sum += w;
    }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    let csum = !(sum as u16);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    if let Err(e) = sock.send_to(&pkt, &socket2::SockAddr::from(addr)) {
        return CheckOutcome::unknown(format!("icmp send: {e}"));
    }
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 512];
    match sock.recv(&mut buf) {
        Ok(n) => {
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let _ = n;
            let mut o = CheckOutcome::ok(1.0, format!("icmp reply from {}", addr.ip()), ms);
            o.metrics.push(("rtt_ms".into(), ms));
            o
        }
        Err(e) => CheckOutcome::problem(format!("icmp no reply from {}: {e}", addr.ip()), Some(start.elapsed().as_secs_f64() * 1000.0)),
    }
}

// ---------- SNMP v2c (own BER) + v3 USM (src/snmp3.rs) ----------
fn ber_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 { out.push(len as u8); }
    else if len < 256 { out.push(0x81); out.push(len as u8); }
    else { out.push(0x82); out.push((len >> 8) as u8); out.push(len as u8); }
}
fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    ber_len(&mut o, content.len());
    o.extend_from_slice(content);
    o
}
fn ber_int(v: i64) -> Vec<u8> {
    let mut bytes = vec![];
    let mut x = v;
    loop {
        bytes.push((x & 0xff) as u8);
        x >>= 8;
        if (x == 0 && bytes.last().unwrap() & 0x80 == 0) || (x == -1 && bytes.last().unwrap() & 0x80 != 0) { break; }
    }
    bytes.reverse();
    ber_tlv(0x02, &bytes)
}
fn oid_encode(oid: &[u32]) -> Vec<u8> {
    let mut content = vec![(oid[0] * 40 + oid[1]) as u8];
    for &arc in &oid[2..] {
        if arc == 0 { content.push(0); continue; }
        let mut tmp = vec![];
        let mut a = arc;
        while a > 0 { tmp.push((a & 0x7f) as u8); a >>= 7; }
        tmp.reverse();
        for i in 0..tmp.len() - 1 { tmp[i] |= 0x80; }
        content.extend(tmp);
    }
    ber_tlv(0x06, &content)
}
fn oid_parse(s: &str) -> Option<Vec<u32>> {
    let parts: Result<Vec<u32>, _> = s.trim().trim_start_matches('.').split('.').map(|p| p.parse()).collect();
    let v = parts.ok()?;
    if v.len() < 2 { None } else { Some(v) }
}
fn oid_decode(content: &[u8]) -> Vec<u32> {
    if content.is_empty() { return vec![]; }
    let mut out = vec![(content[0] / 40) as u32, (content[0] % 40) as u32];
    let mut cur: u32 = 0;
    for &b in &content[1..] {
        cur = (cur << 7) | (b & 0x7f) as u32;
        if b & 0x80 == 0 { out.push(cur); cur = 0; }
    }
    out
}
#[derive(Debug, Clone)]
enum SnmpValue { Int(i64), Counter(u64), Str(String), Oid(Vec<u32>), Null, Other(u8) }
fn ber_read(b: &[u8], i: usize) -> Option<(u8, usize, usize)> {
    // (tag, content_start, total_len)
    let tag = *b.get(i)?;
    let (len, cs) = der_len(b, i + 1)?;
    if cs + len > b.len() { return None; }
    Some((tag, cs, (cs - i) + len))
}
fn snmp_parse_value(tag: u8, content: &[u8]) -> SnmpValue {
    match tag {
        0x02 => { let mut v: i64 = if content.first().map(|b| b & 0x80 != 0).unwrap_or(false) { -1 } else { 0 };
            for &b in content { v = (v << 8) | b as i64; } SnmpValue::Int(v) }
        0x41 | 0x42 | 0x43 | 0x46 => { let mut v: u64 = 0; for &b in content { v = (v << 8) | b as u64; } SnmpValue::Counter(v) }
        0x04 => SnmpValue::Str(String::from_utf8_lossy(content).to_string()),
        0x06 => SnmpValue::Oid(oid_decode(content)),
        0x05 | 0x80 | 0x81 | 0x82 => SnmpValue::Null,
        t => SnmpValue::Other(t),
    }
}
fn snmp_request(host: &str, port: u16, community: &str, pdu_tag: u8, oids: &[Vec<u32>], non_rep: i64, max_rep: i64, timeout: Duration) -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
    let addrs = resolve_host(host, port)?;
    let addr = addrs[0];
    let req_id: i64 = (now() % 1_000_000_000) + (rand::random::<u16>() as i64);
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = oid_encode(oid);
        vb.extend(ber_tlv(0x05, &[]));
        varbinds.extend(ber_tlv(0x30, &vb));
    }
    let mut pdu_content = Vec::new();
    pdu_content.extend(ber_int(req_id));
    pdu_content.extend(ber_int(non_rep)); // error-status / non-repeaters
    pdu_content.extend(ber_int(max_rep)); // error-index / max-repetitions
    pdu_content.extend(ber_tlv(0x30, &varbinds));
    let mut msg = Vec::new();
    msg.extend(ber_int(1)); // version v2c = 1
    msg.extend(ber_tlv(0x04, community.as_bytes()));
    msg.extend(ber_tlv(pdu_tag, &pdu_content));
    let packet = ber_tlv(0x30, &msg);
    let sock = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.connect(addr).map_err(|e| e.to_string())?;
    sock.send(&packet).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 65535];
    let n = sock.recv(&mut buf).map_err(|e| format!("snmp no response from {addr}: {e}"))?;
    parse_snmp_response(&buf[..n])
}
fn parse_snmp_response(b: &[u8]) -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
    // message SEQ -> version, community, response PDU (0xa2)
    let (_, cs, _) = ber_read(b, 0).ok_or("snmp malformed")?;
    let (_, _, t) = ber_read(b, cs).ok_or("snmp malformed version")?;
    let i2 = cs + t;
    let (_, _, t) = ber_read(b, i2).ok_or("snmp malformed community")?;
    let i3 = i2 + t;
    let (pdu, err_status, varbinds) = snmp3::parse_pdu(b, i3)?;
    if pdu != 0xa2 { return Err(format!("snmp unexpected pdu {pdu:#x}")); }
    if err_status != 0 { return Err(format!("snmp error-status {err_status}")); }
    Ok(varbinds)
}
fn snmp_get(host: &str, port: u16, community: &str, oids: &[Vec<u32>], timeout: Duration, retries: u32) -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
    let mut last = String::new();
    for _ in 0..=retries {
        match snmp_request(host, port, community, 0xa0, oids, 0, 0, timeout) {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(last)
}
fn snmp_walk(host: &str, port: u16, community: &str, base: &[u32], timeout: Duration, max_rows: usize) -> Result<Vec<(Vec<u32>, SnmpValue)>, String> {
    // GETBULK with GETNEXT fallback.
    let mut out = Vec::new();
    let mut cur = base.to_vec();
    loop {
        let resp = match snmp_request(host, port, community, 0xa5, std::slice::from_ref(&cur), 0, 25, timeout) {
            Ok(r) => r,
            Err(_) => snmp_request(host, port, community, 0xa1, std::slice::from_ref(&cur), 0, 0, timeout)?,
        };
        if resp.is_empty() { break; }
        let mut progressed = false;
        for (oid, val) in resp {
            if oid.len() > base.len() && oid[..base.len()] == *base && !matches!(val, SnmpValue::Null) {
                cur = oid.clone();
                out.push((oid, val));
                progressed = true;
                if out.len() >= max_rows { return Ok(out); }
            }
        }
        if !progressed { break; }
    }
    Ok(out)
}
fn counter_rate(prev: f64, cur: f64, elapsed_s: f64, bits: u32, speed_bps: f64, uptime_reset: bool) -> Option<f64> {
    if elapsed_s <= 0.0 || uptime_reset { return None; }
    let delta = if cur >= prev {
        cur - prev
    } else if bits == 32 {
        let wrapped = cur + (4294967296.0 - prev);
        // plausible only if rate <= 2x interface speed (or speed unknown)
        if speed_bps > 0.0 && wrapped * 8.0 / elapsed_s > speed_bps * 2.0 { return None; }
        wrapped
    } else {
        return None; // 64-bit decrease = reset/discontinuity
    };
    Some(delta * 8.0 / elapsed_s)
}

// ---------- HTTP helpers ----------
fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": {"code": status.as_u16(), "message": msg}}))).into_response()
}
fn ok_json(v: Value) -> Response {
    Json(v).into_response()
}
fn body_str(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}
fn body_i64(v: &Value, k: &str, d: i64) -> i64 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(d)
}

fn auth_user(app: &Shared, headers: &HeaderMap) -> Option<AuthUser> {
    // API key: Authorization: Bearer nf_... or X-API-Key
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(|s| s.to_string())
        .or_else(|| headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer ")).map(|s| s.to_string()));
    if let Some(k) = key {
        if k.starts_with("fp_") {
            let conn = app.db.lock().unwrap();
            let row = conn.query_row(
                "SELECT id, role, scopes, expires, revoked FROM api_keys WHERE key_hash=?1",
                params![sha256_hex(&k)],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)),
            ).optional().ok().flatten();
            if let Some((id, role, scopes, expires, revoked)) = row {
                if revoked == 0 && expires > now() {
                    let _ = conn.execute("UPDATE api_keys SET last_used=?1 WHERE id=?2", params![now(), id]);
                    return Some(AuthUser {
                        id, username: "api-key".into(),
                        role: Role::parse(&role).unwrap_or(Role::Viewer),
                        via: "apikey".into(),
                        scopes: scopes.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
                    });
                }
            }
            return None;
        }
    }
    // Session cookie
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let token = cookie.split(';').filter_map(|p| p.trim().strip_prefix("fp_session=")).next()?;
    let conn = app.db.lock().unwrap();
    let row = conn.query_row(
        "SELECT u.id, u.username, u.role, s.expires FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?1 AND u.disabled=0",
        params![sha256_hex(token)],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)),
    ).optional().ok().flatten()?;
    if row.3 <= now() { return None; }
    Some(AuthUser { id: row.0, username: row.1, role: Role::parse(&row.2).unwrap_or(Role::Viewer), via: "session".into(), scopes: vec![] })
}

fn require(app: &Shared, headers: &HeaderMap, action: &str) -> Result<AuthUser, Response> {
    let user = auth_user(app, headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "authentication required"))?;
    // CSRF: cookie-auth mutations need X-CSRF matching session csrf
    if user.via == "session" && action != "read" {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
        let token = cookie.split(';').filter_map(|p| p.trim().strip_prefix("fp_session=")).next().unwrap_or("");
        let csrf_expected: Option<String> = {
            let conn = app.db.lock().unwrap();
            conn.query_row("SELECT csrf FROM sessions WHERE token_hash=?1", params![sha256_hex(token)], |r| r.get(0))
                .optional().ok().flatten()
        };
        let csrf_given = headers.get("x-csrf").and_then(|v| v.to_str().ok()).unwrap_or("");
        if csrf_expected.as_deref() != Some(csrf_given) || csrf_given.is_empty() {
            return Err(err(StatusCode::FORBIDDEN, "CSRF token missing or invalid"));
        }
    }
    if !user.can(action) {
        return Err(err(StatusCode::FORBIDDEN, &format!("role {} cannot {action}", user.role.name())));
    }
    Ok(user)
}

fn rate_limit(app: &Shared, bucket: &str, limit: usize, window_s: i64) -> bool {
    let mut map = app.rate.lock().unwrap();
    let entry = map.entry(bucket.to_string()).or_default();
    let cutoff = now() - window_s;
    entry.retain(|t| *t > cutoff);
    if entry.len() >= limit { return false; }
    entry.push(now());
    true
}

fn hash_password(pw: &str) -> String {
    use argon2::{password_hash::{PasswordHasher, SaltString}, Argon2};
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>()).unwrap();
    Argon2::default().hash_password(pw.as_bytes(), &salt).unwrap().to_string()
}
fn verify_password(pw: &str, hash: &str) -> bool {
    use argon2::{password_hash::{PasswordHash, PasswordVerifier}, Argon2};
    PasswordHash::new(hash).map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok()).unwrap_or(false)
}

// ---------- generic entities (templates, notifications, maintenance,
// status_pages, topology_edges, dependencies are checks.depends_on) ----------
fn entity_list(app: &Shared, kind: &str) -> Vec<Value> {
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id,name,data_json,created,updated FROM entities WHERE kind=?1 ORDER BY created").unwrap();
    let rows = stmt.query_map(params![kind], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))
    }).unwrap();
    rows.filter_map(|r| r.ok()).map(|(id, name, data, c, u)| {
        let mut v: Value = serde_json::from_str(&data).unwrap_or(json!({}));
        v["id"] = json!(id); v["name"] = json!(name); v["created"] = json!(c); v["updated"] = json!(u);
        v
    }).collect()
}
fn entity_get(app: &Shared, kind: &str, id: &str) -> Option<Value> {
    entity_list(app, kind).into_iter().find(|v| v["id"] == id)
}
fn entity_put(app: &Shared, kind: &str, id: &str, name: &str, data: &Value) {
    let conn = app.db.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO entities(kind,id,name,data_json,created,updated) VALUES(?1,?2,?3,?4,?5,?5)
         ON CONFLICT(kind,id) DO UPDATE SET name=?3, data_json=?4, updated=?5",
        params![kind, id, name, data.to_string(), now()],
    );
}
fn entity_delete(app: &Shared, kind: &str, id: &str) -> bool {
    let conn = app.db.lock().unwrap();
    conn.execute("DELETE FROM entities WHERE kind=?1 AND id=?2", params![kind, id]).unwrap_or(0) > 0
}

// ---------- check runner / alerts / notifications ----------
#[derive(Clone)]
struct CheckRow {
    id: String, device_id: String, name: String, kind: String, target: String,
    interval_s: i64, timeout_s: i64, config: Value, depends_on: String,
}
fn load_check(app: &Shared, id: &str) -> Option<CheckRow> {
    let conn = app.db.lock().unwrap();
    conn.query_row(
        "SELECT id,device_id,name,kind,target,interval_s,timeout_s,config_json,depends_on FROM checks WHERE id=?1",
        params![id],
        |r| Ok(CheckRow {
            id: r.get(0)?, device_id: r.get(1)?, name: r.get(2)?, kind: r.get(3)?, target: r.get(4)?,
            interval_s: r.get(5)?, timeout_s: r.get(6)?,
            config: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or(json!({})),
            depends_on: r.get::<_, Option<String>>(8)?.unwrap_or_default(),
        }),
    ).optional().ok().flatten()
}

fn run_check_blocking(app: &Shared, chk: &CheckRow) -> CheckOutcome {
    let timeout = Duration::from_secs(clamp(chk.timeout_s, 1, 30) as u64);
    let cfg = &chk.config;
    match chk.kind.as_str() {
        "tcp" => {
            let (host, port) = split_host_port(&chk.target, 80);
            tcp_check(&host, port, timeout)
        }
        "icmp" => icmp_check(&chk.target, timeout),
        "dns" => dns_check(&chk.target, cfg),
        "http" => http_check(&chk.target, cfg, timeout),
        "tls" => {
            let (host, port) = split_host_port(&chk.target, 443);
            tls_check(&host, port, cfg, timeout)
        }
        "push" => {
            let conn = app.db.lock().unwrap();
            let last: Option<i64> = conn.query_row("SELECT last_seen FROM heartbeats WHERE check_id=?1", params![chk.id], |r| r.get(0))
                .optional().ok().flatten().flatten();
            match last {
                Some(t) if now() - t <= chk.interval_s * 2 => CheckOutcome::ok(1.0, format!("heartbeat {}s ago", now() - t), 0.0),
                Some(t) => CheckOutcome::problem(format!("heartbeat stale: {}s ago (limit {}s)", now() - t, chk.interval_s * 2), None),
                None => CheckOutcome::unknown("heartbeat never received".into()),
            }
        }
        "snmp" => snmp_check(app, chk, timeout),
        "docker" | "ssh_banner" => CheckOutcome::unknown(format!("{} check deferred to v0.2 (labelled, not faked)", chk.kind)),
        other => CheckOutcome::unknown(format!("unknown check kind {other}")),
    }
}
fn split_host_port(target: &str, default_port: u16) -> (String, u16) {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((h, p)) = rest.split_once(']') {
            return (h.to_string(), p.strip_prefix(':').and_then(|x| x.parse().ok()).unwrap_or(default_port));
        }
    }
    if t.matches(':').count() == 1 {
        if let Some((h, p)) = t.rsplit_once(':') {
            if let Ok(port) = p.parse() { return (h.to_string(), port); }
        }
    }
    (t.to_string(), default_port)
}


// ---------- SNMP transport (v2c/v3 share PDU/varbind logic) ----------
enum SnmpTransport {
    V2c { host: String, port: u16, community: String },
    V3 { host: String, port: u16, session: Box<snmp3::V3Session> },
}
impl SnmpTransport {
    fn get(&mut self, oids: &[Vec<u32>], timeout: Duration, retries: u32)
        -> Result<Vec<(Vec<u32>, SnmpValue)>, String>
    {
        match self {
            SnmpTransport::V2c { host, port, community } =>
                snmp_get(host, *port, community, oids, timeout, retries),
            SnmpTransport::V3 { host, port, session } =>
                session.get(host, *port, oids, timeout, retries)
                    .map_err(|e| e.message()),
        }
    }
    fn walk(&mut self, base: &[u32], timeout: Duration, max_rows: usize)
        -> Result<Vec<(Vec<u32>, SnmpValue)>, String>
    {
        match self {
            SnmpTransport::V2c { host, port, community } =>
                snmp_walk(host, *port, community, base, timeout, max_rows),
            SnmpTransport::V3 { host, port, session } =>
                session.walk(host, *port, base, timeout, max_rows)
                    .map_err(|e| e.message()),
        }
    }
    fn engine_state(&self) -> Option<snmp3::EngineState> {
        match self {
            SnmpTransport::V3 { session, .. } if session.engine.known() =>
                Some(session.engine.clone()),
            _ => None,
        }
    }
}

/// Secret value model: JSON {"community": "..."} for v2c, or
/// {"auth_password": "...", "priv_password": "..."} for v3
/// (priv_password optional; defaults to auth_password). A raw
/// non-JSON secret is the community (v2c) / auth password (v3).
fn secret_field(secret: &str, field: &str) -> Option<String> {
    serde_json::from_str::<Value>(secret).ok()
        .and_then(|v| v.get(field).and_then(|c| c.as_str()).map(|c| c.to_string()))
}
fn community_from_secret(secret: &str) -> String {
    if let Some(c) = secret_field(secret, "community") { return c; }
    // JSON v3 secret (auth_password/priv_password) is never a community.
    if secret_field(secret, "auth_password").is_some()
        || secret_field(secret, "priv_password").is_some() {
        return String::new();
    }
    secret.to_string()
}
fn v3_config_from_secret(
    username: &str, auth_name: &str, priv_name: &str, context: &str, secret: Option<&str>,
) -> Result<snmp3::V3Config, String> {
    let auth = snmp3::AuthProto::parse(auth_name)
        .ok_or_else(|| format!("bad snmp_auth_protocol {auth_name} (md5|sha1|sha224|sha256|sha384|sha512|none)"))?;
    let priv_proto = snmp3::PrivProto::parse(priv_name)
        .ok_or_else(|| format!("bad snmp_priv_protocol {priv_name} (des|aes128|aes192|aes256|aes192-blumenthal|aes256-blumenthal|none)"))?;
    let (auth_password, priv_password) = match secret {
        Some(s) => (
            secret_field(s, "auth_password").unwrap_or_else(|| {
                if secret_field(s, "community").is_some() { String::new() } else { s.to_string() }
            }),
            secret_field(s, "priv_password").unwrap_or_default(),
        ),
        None => (String::new(), String::new()),
    };
    let cfg = snmp3::V3Config {
        username: username.to_string(),
        auth,
        auth_password,
        priv_proto,
        priv_password,
        context_name: context.to_string(),
    };
    cfg.validate()?;
    Ok(cfg)
}

fn snmp_check(app: &Shared, chk: &CheckRow, timeout: Duration) -> CheckOutcome {
    // Device row carries version/opt-in/secret + v3 fields + engine cache
    #[allow(clippy::type_complexity)]
    let dev: Option<(String, String, i64, String, String, String, String, String, String, i64, i64, i64)> = {
        let conn = app.db.lock().unwrap();
        conn.query_row(
            "SELECT host, snmp_version, snmp_optin, secret_id, snmp_username, snmp_auth_protocol,
                    snmp_priv_protocol, snmp_context, snmp_engine_id, snmp_engine_boots,
                    snmp_engine_time, snmp_engine_learned FROM devices WHERE id=?1",
            params![chk.device_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    r.get::<_, i64>(2)?, r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(8)?.unwrap_or_default(),
                    r.get::<_, Option<i64>>(9)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(10)?.unwrap_or(0),
                    r.get::<_, Option<i64>>(11)?.unwrap_or(0))))
            .optional().ok().flatten()
    };
    let (host, version, optin, secret_id, username, auth_name, priv_name, context,
         engine_hex, engine_boots, engine_time, engine_learned) = match dev {
        Some(d) => d,
        None => return CheckOutcome::unknown("snmp check has no device".into()),
    };
    let port = chk.config.get("port").and_then(|v| v.as_u64()).unwrap_or(161) as u16;
    let secret_value: Option<String> = if secret_id.is_empty() {
        None
    } else {
        match get_secret(app, &secret_id) {
            Some(s) => Some(s),
            None => return CheckOutcome::unknown("snmp secret cannot be decrypted (key mismatch?)".into()),
        }
    };
    let mut transport = if version == "v3" {
        let cfg = match v3_config_from_secret(&username, &auth_name, &priv_name, &context,
                                              secret_value.as_deref()) {
            Ok(c) => c,
            Err(e) => return CheckOutcome::unknown(e),
        };
        let engine = snmp3::EngineState {
            engine_id: hex::decode(&engine_hex).unwrap_or_default(),
            boots: engine_boots,
            time: engine_time,
            learned_unix: engine_learned,
        };
        SnmpTransport::V3 {
            host: host.clone(),
            port,
            session: Box::new(snmp3::V3Session::new(cfg, engine)),
        }
    } else {
        if optin == 0 {
            return CheckOutcome::unknown("SNMP v2c not enabled for this device (per-device opt-in required; v2c community is plaintext on wire)".into());
        }
        let community = secret_value.as_deref().map(community_from_secret)
            .unwrap_or_else(|| "public".to_string());
        SnmpTransport::V2c { host: host.clone(), port, community }
    };
    let save_engine = |app: &Shared, transport: &SnmpTransport| {
        if let Some(e) = transport.engine_state() {
            let conn = app.db.lock().unwrap();
            let _ = conn.execute(
                "UPDATE devices SET snmp_engine_id=?1, snmp_engine_boots=?2,
                        snmp_engine_time=?3, snmp_engine_learned=?4 WHERE id=?5",
                params![hex::encode(&e.engine_id), e.boots, e.time, e.learned_unix, chk.device_id]);
        }
    };
    let start = Instant::now();
    let sys_oids = vec![vec![1,3,6,1,2,1,1,1,0], vec![1,3,6,1,2,1,1,3,0]];
    let resp = match transport.get(&sys_oids, timeout, 1) {
        Ok(r) => r,
        Err(e) => {
            save_engine(app, &transport);
            // USM report/auth/decrypt/config errors are UNKNOWN (credential
            // or config issue), never OK and not device-down PROBLEM.
            if e.starts_with("snmpv3 report") || e.starts_with("snmpv3 authentication")
                || e.starts_with("snmpv3 decryption") || e.starts_with("snmpv3 malformed")
                || e.contains("Operation not permitted") || e.contains("Permission denied") {
                return CheckOutcome::unknown(e);
            }
            return CheckOutcome::problem(e, Some(start.elapsed().as_secs_f64() * 1000.0));
        }
    };
    save_engine(app, &transport);
    let mut descr = String::new();
    let mut uptime_ticks: f64 = 0.0;
    for (_, v) in &resp {
        match v {
            SnmpValue::Str(s) => descr = s.clone(),
            SnmpValue::Counter(c) => uptime_ticks = *c as f64,
            _ => {}
        }
    }
    // Interface table: ifDescr(2), ifAdminStatus(7), ifOperStatus(8),
    // ifHCInOctets(10 in ifXTable), ifHCOutOctets(16), ifInErrors, ifOutErrors...
    // ifXTable base 1.3.6.1.2.1.31.1.1.1 ; ifTable base 1.3.6.1.2.1.2.2.1
    let if_table = vec![1,3,6,1,2,1,2,2,1];
    let rows = transport.walk(&if_table, timeout, 512).unwrap_or_default();
    let ifx = vec![1,3,6,1,2,1,31,1,1,1];
    let xrows = transport.walk(&ifx, timeout, 512).unwrap_or_default();
    save_engine(app, &transport);
    let mut ifs: HashMap<i64, HashMap<String, SnmpValue>> = HashMap::new();
    for (oid, val) in rows.iter().chain(xrows.iter()) {
        // column = second last arc group: oid = base + [col, index]
        if oid.len() < 2 { continue; }
        let idx = *oid.last().unwrap() as i64;
        let col = oid[oid.len() - 2];
        let is_x = oid.len() > 10 && oid[..10] == [1,3,6,1,2,1,31,1,1,1];
        let key = if is_x {
            match col { 1 => "name_x", 6 => "hc_in", 10 => "hc_out", 15 => "speed_high", _ => continue }
        } else {
            match col { 2 => "name", 5 => "speed", 7 => "admin", 8 => "oper", 10 => "in_oct", 16 => "out_oct",
                        14 => "in_err", 20 => "out_err", 13 => "in_disc", 19 => "out_disc", _ => continue }
        };
        ifs.entry(idx).or_default().insert(key.to_string(), val.clone());
    }
    let ts = now();
    let mut metrics = vec![("value".to_string(), 1.0), ("snmp_uptime_s".to_string(), uptime_ticks / 100.0)];
    let mut down_ifaces = Vec::new();
    {
        let conn = app.db.lock().unwrap();
        for (idx, f) in &ifs {
            let get_num = |k: &str| -> f64 {
                match f.get(k) {
                    Some(SnmpValue::Counter(c)) => *c as f64,
                    Some(SnmpValue::Int(i)) => *i as f64,
                    _ => 0.0,
                }
            };
            let name = match f.get("name_x").or_else(|| f.get("name")) {
                Some(SnmpValue::Str(s)) => s.clone(),
                _ => format!("if{idx}"),
            };
            let admin = get_num("admin") as i64;
            let oper = get_num("oper") as i64;
            let speed = if get_num("speed_high") > 0.0 { get_num("speed_high") * 1_000_000.0 } else { get_num("speed") };
            let in_oct = if f.contains_key("hc_in") { get_num("hc_in") } else { get_num("in_oct") };
            let out_oct = if f.contains_key("hc_out") { get_num("hc_out") } else { get_num("out_oct") };
            let prev: Option<(f64, f64, i64)> = conn.query_row(
                "SELECT in_octets, out_octets, updated FROM interfaces WHERE device_id=?1 AND if_index=?2",
                params![chk.device_id, idx], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional().ok().flatten();
            let (in_bps, out_bps) = match prev {
                Some((pi, po, pts)) if ts > pts => {
                    let bits = if f.contains_key("hc_in") { 64 } else { 32 };
                    (counter_rate(pi, in_oct, (ts - pts) as f64, bits, speed, false),
                     counter_rate(po, out_oct, (ts - pts) as f64, bits, speed, false))
                }
                _ => (None, None),
            };
            if admin == 1 && oper != 1 && oper != 0 { down_ifaces.push(name.clone()); }
            let _ = conn.execute(
                "INSERT INTO interfaces(device_id,if_index,name,admin_status,oper_status,speed_bps,in_octets,out_octets,in_errors,out_errors,in_discards,out_discards,in_bps,out_bps,updated)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
                 ON CONFLICT(device_id,if_index) DO UPDATE SET name=?3,admin_status=?4,oper_status=?5,speed_bps=?6,in_octets=?7,out_octets=?8,in_errors=?9,out_errors=?10,in_discards=?11,out_discards=?12,in_bps=?13,out_bps=?14,updated=?15",
                params![chk.device_id, idx, name,
                    if admin == 1 { "up" } else { "down" },
                    if oper == 1 { "up" } else if oper == 2 { "down" } else { "unknown" },
                    speed, in_oct, out_oct, get_num("in_err"), get_num("out_err"),
                    get_num("in_disc"), get_num("out_disc"), in_bps, out_bps, ts],
            );
            if let Some(b) = in_bps { metrics.push((format!("if{idx}_in_bps"), b)); }
            if let Some(b) = out_bps { metrics.push((format!("if{idx}_out_bps"), b)); }
        }
        // device type guess update from sysDescr (confidence-labelled)
        let (dtype, conf) = guess_device_type(&descr);
        let _ = conn.execute("UPDATE devices SET device_type=?1, type_confidence=?2 WHERE id=?3 AND (device_type='' OR device_type='unknown')",
            params![dtype, conf, chk.device_id]);
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let short_descr: String = descr.chars().take(80).collect();
    if !down_ifaces.is_empty() && chk.config.get("alert_if_down").and_then(|v| v.as_bool()).unwrap_or(false) {
        let mut o = CheckOutcome::problem(format!("snmp ok ({short_descr}) but interfaces down: {}", down_ifaces.join(",")), Some(ms));
        o.metrics = metrics;
        return o;
    }
    let mut o = CheckOutcome::ok(1.0, format!("snmp {short_descr} ifaces={}", ifs.len()), ms);
    o.metrics = metrics;
    o
}

fn guess_device_type(descr: &str) -> (&'static str, f64) {
    let d = descr.to_ascii_lowercase();
    if d.contains("firewall") || d.contains("fortigate") || d.contains("palo alto") || d.contains("pan-os") {
        ("firewall", 0.7)
    } else if d.contains("router") || d.contains("ios xe") || d.contains("junos") && d.contains("mx") {
        ("router", 0.7)
    } else if d.contains("switch") || d.contains("catalyst") || d.contains("nexus") || d.contains("arista") {
        ("switch", 0.7)
    } else if d.contains("linux") || d.contains("windows") || d.contains("server") || d.contains("ubuntu") || d.contains("debian") {
        ("server", 0.6)
    } else if d.is_empty() {
        ("unknown", 0.0)
    } else {
        ("unknown", 0.3)
    }
}

fn in_maintenance(app: &Shared, device_id: &str, check_id: &str) -> bool {
    let t = now();
    for m in entity_list(app, "maintenance") {
        let start = m.get("start_utc").and_then(|v| v.as_i64()).unwrap_or(0);
        let end = m.get("end_utc").and_then(|v| v.as_i64()).unwrap_or(0);
        if t < start || t > end { continue; }
        let scope = m.get("scope").and_then(|v| v.as_str()).unwrap_or("all");
        let target = m.get("target_id").and_then(|v| v.as_str()).unwrap_or("");
        if scope == "all" || (scope == "device" && target == device_id) || (scope == "check" && target == check_id) {
            return true;
        }
    }
    false
}

fn record_outcome(app: &Shared, chk: &CheckRow, outcome: &CheckOutcome) {
    let ts = now();
    let fail_threshold = clamp(chk.config.get("fail_threshold").and_then(|v| v.as_i64()).unwrap_or(3), 1, 20);
    let recover_threshold = clamp(chk.config.get("recover_threshold").and_then(|v| v.as_i64()).unwrap_or(2), 1, 20);
    let mut transition: Option<(String, String)> = None; // (from, to)
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO results(check_id,ts,status,value,message,latency_ms) VALUES(?1,?2,?3,?4,?5,?6)",
            params![chk.id, ts, outcome.status, outcome.value, outcome.message, outcome.latency_ms]);
        let _ = conn.execute("UPDATE checks SET last_run=?1,last_status=?2,last_value=?3,last_message=?4 WHERE id=?5",
            params![ts, outcome.status, outcome.value, outcome.message, chk.id]);
        // metrics with cardinality cap
        let series: i64 = conn.query_row("SELECT COUNT(DISTINCT check_id || ':' || metric) FROM metrics", [], |r| r.get(0)).unwrap_or(0);
        for (metric, value) in &outcome.metrics {
            let exists: bool = conn.query_row("SELECT 1 FROM metrics WHERE check_id=?1 AND metric=?2 LIMIT 1",
                params![chk.id, metric], |_| Ok(true)).optional().ok().flatten().unwrap_or(false);
            if !exists && series >= 20000 { continue; }
            let _ = conn.execute("INSERT INTO metrics(ts,device_id,check_id,metric,value) VALUES(?1,?2,?3,?4,?5)",
                params![ts, chk.device_id, chk.id, metric, value]);
        }
        // alert state machine
        let _ = conn.execute("INSERT OR IGNORE INTO alerts(id,check_id,state,since,updated) VALUES(?1,?2,'UNKNOWN',?3,?3)",
            params![new_id("alert"), chk.id, ts]);
        let (state, fail_c, rec_c): (String, i64, i64) = conn.query_row(
            "SELECT state,fail_count,recover_count FROM alerts WHERE check_id=?1", params![chk.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap_or(("UNKNOWN".into(), 0, 0));
        let (mut nf, mut nr) = (fail_c, rec_c);
        let mut new_state = state.clone();
        match outcome.status.as_str() {
            "PROBLEM" => { nf += 1; nr = 0; if nf >= fail_threshold { new_state = "PROBLEM".into(); } }
            "OK" => { nr += 1; nf = 0; if nr >= recover_threshold || state == "UNKNOWN" { new_state = "OK".into(); } }
            _ => { // UNKNOWN: counters held, missed++
                let _ = conn.execute("UPDATE alerts SET missed_count=missed_count+1 WHERE check_id=?1", params![chk.id]);
                if chk.config.get("alert_on_no_data").and_then(|v| v.as_bool()).unwrap_or(chk.kind == "push") {
                    new_state = "UNKNOWN".into();
                }
            }
        }
        // dependency suppression
        let mut suppressed = 0;
        if !chk.depends_on.is_empty() {
            let parent_state: Option<String> = conn.query_row("SELECT state FROM alerts WHERE check_id=?1",
                params![chk.depends_on], |r| r.get(0)).optional().ok().flatten();
            if parent_state.as_deref() == Some("PROBLEM") { suppressed = 1; }
        }
        if new_state != state {
            transition = Some((state.clone(), new_state.clone()));
            let _ = conn.execute(
                "UPDATE alerts SET state=?1,fail_count=?2,recover_count=?3,since=?4,suppressed=?5,transition_seq=transition_seq+1,updated=?4 WHERE check_id=?6",
                params![new_state, nf, nr, ts, suppressed, chk.id]);
        } else {
            let _ = conn.execute("UPDATE alerts SET fail_count=?1,recover_count=?2,suppressed=?3,updated=?4 WHERE check_id=?5",
                params![nf, nr, suppressed, ts, chk.id]);
        }
    }
    if let Some((from, to)) = transition {
        log_event(app, "alert_transition", &chk.id,
            &format!("check {} {} -> {}: {}", chk.name, from, to, outcome.message),
            json!({"check_id": chk.id, "device_id": chk.device_id, "from": from, "to": to}));
        if to == "PROBLEM" || (from == "PROBLEM" && to == "OK") || (to == "UNKNOWN" && chk.config.get("alert_on_no_data").and_then(|v| v.as_bool()).unwrap_or(false)) {
            enqueue_notifications(app, chk, &from, &to, &outcome.message);
        }
    }
}

fn enqueue_notifications(app: &Shared, chk: &CheckRow, from: &str, to: &str, message: &str) {
    if in_maintenance(app, &chk.device_id, &chk.id) {
        log_event(app, "notification_suppressed", &chk.id, "maintenance window active", json!({}));
        return;
    }
    // overlay suppression: ack/silence
    {
        let conn = app.db.lock().unwrap();
        let row: Option<(Option<i64>, Option<i64>, i64, i64)> = conn.query_row(
            "SELECT ack_until, silence_until, suppressed, transition_seq FROM alerts WHERE check_id=?1",
            params![chk.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional().ok().flatten();
        if let Some((ack, sil, supp, _)) = row {
            if supp == 1 { return; }
            if to == "PROBLEM" && (ack.map(|t| t > now()).unwrap_or(false) || sil.map(|t| t > now()).unwrap_or(false)) {
                return;
            }
        }
    }
    let seq: i64 = {
        let conn = app.db.lock().unwrap();
        conn.query_row("SELECT transition_seq FROM alerts WHERE check_id=?1", params![chk.id], |r| r.get(0)).unwrap_or(0)
    };
    for ch in entity_list(app, "notifications") {
        if ch.get("enabled").and_then(|v| v.as_bool()) == Some(false) { continue; }
        let channel_id = ch["id"].as_str().unwrap_or("").to_string();
        let dedup = format!("{}:{}:{}:{}", chk.id, seq, to, channel_id);
        let payload = json!({
            "check_id": chk.id, "check_name": chk.name, "device_id": chk.device_id,
            "from": from, "to": to, "message": message, "ts": now(),
            "text": format!("[ForgeProbe] {} {} -> {}: {}", chk.name, from, to, message),
        });
        let conn = app.db.lock().unwrap();
        let exists: bool = conn.query_row("SELECT 1 FROM deliveries WHERE dedup_key=?1", params![dedup], |_| Ok(true))
            .optional().ok().flatten().unwrap_or(false);
        if exists { continue; }
        let _ = conn.execute(
            "INSERT INTO deliveries(id,channel_id,alert_id,dedup_key,status,attempts,next_attempt,payload_json,created,updated)
             VALUES(?1,?2,?3,?4,'pending',0,?5,?6,?5,?5)",
            params![new_id("del"), channel_id, chk.id, dedup, now(), payload.to_string()]);
    }
}

fn deliver_one(app: &Shared, channel: &Value, payload: &Value) -> Result<(), String> {
    let kind = channel.get("channel_type").and_then(|v| v.as_str()).unwrap_or("webhook");
    // channel config may be encrypted secret reference
    let mut cfg = channel.clone();
    if let Some(sid) = channel.get("secret_id").and_then(|v| v.as_str()) {
        if !sid.is_empty() {
            if let Some(s) = get_secret(app, sid) {
                if let Ok(v) = serde_json::from_str::<Value>(&s) {
                    if let (Some(o), Some(n)) = (cfg.as_object_mut(), v.as_object()) {
                        for (k, val) in n { o.insert(k.clone(), val.clone()); }
                    }
                }
            }
        }
    }
    let text = payload.get("text").and_then(|v| v.as_str()).unwrap_or("ForgeProbe alert");
    match kind {
        "email" => send_email(&cfg, text, payload),
        _ => {
            let url = cfg.get("url").and_then(|v| v.as_str()).ok_or("channel url missing")?;
            let body = match kind {
                "slack" | "discord" => json!({"text": text, "content": text}),
                "teams" => json!({"@type": "MessageCard", "text": text}),
                "telegram" => json!({"chat_id": cfg.get("chat_id").cloned().unwrap_or(json!("")), "text": text}),
                _ => payload.clone(),
            };
            let agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(10))).build().new_agent();
            let mut req = agent.post(url);
            if let Some(h) = cfg.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in h {
                    if let Some(vs) = v.as_str() { req = req.header(k, vs); }
                }
            }
            let resp = req.send_json(&body).map_err(|e| format!("webhook: {e}"))?;
            let status = resp.status().as_u16();
            if (200..300).contains(&status) { Ok(()) } else { Err(format!("webhook http {status}")) }
        }
    }
}

fn send_email(cfg: &Value, text: &str, payload: &Value) -> Result<(), String> {
    let host = cfg.get("smtp_host").and_then(|v| v.as_str()).ok_or("smtp_host missing")?;
    let port = cfg.get("smtp_port").and_then(|v| v.as_u64()).unwrap_or(587) as u16;
    let from = cfg.get("from").and_then(|v| v.as_str()).ok_or("from missing")?;
    let to = cfg.get("to").and_then(|v| v.as_str()).ok_or("to missing")?;
    let starttls = cfg.get("starttls").and_then(|v| v.as_bool()).unwrap_or(true);
    let addrs = resolve_host(host, port)?;
    let mut sock = TcpStream::connect_timeout(&addrs[0], Duration::from_secs(10)).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    fn read_line(s: &mut TcpStream) -> Result<String, String> {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b) {
                Ok(0) => break,
                Ok(_) => { buf.push(b[0]); if buf.ends_with(b"\n") { break; } if buf.len() > 4096 { break; } }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(String::from_utf8_lossy(&buf).to_string())
    }
    fn expect(s: &mut TcpStream, code: &str) -> Result<(), String> {
        loop {
            let line = read_line(s)?;
            if line.len() >= 4 && &line[3..4] == "-" { continue; }
            if line.starts_with(code) { return Ok(()); }
            return Err(format!("smtp expected {code}, got {}", line.trim()));
        }
    }
    expect(&mut sock, "220")?;
    sock.write_all(b"EHLO forgeprobe\r\n").map_err(|e| e.to_string())?;
    expect(&mut sock, "250")?;
    let mut plain_sock = sock.try_clone().map_err(|e| e.to_string())?;
    // STARTTLS upgrade
    let mut tls_stream: Option<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> = None;
    if starttls {
        sock.write_all(b"STARTTLS\r\n").map_err(|e| e.to_string())?;
        expect(&mut sock, "220")?;
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions().map_err(|e| e.to_string())?
            .with_root_certificates(rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() })
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        let mut s = rustls::StreamOwned::new(conn, sock);
        s.conn.complete_io(&mut s.sock).map_err(|e| format!("smtp starttls: {e}"))?;
        s.write_all(b"EHLO forgeprobe\r\n").map_err(|e| e.to_string())?;
        // read EHLO response over TLS
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        tls_stream = Some(s);
    }
    let msg = format!("From: {from}\r\nTo: {to}\r\nSubject: [ForgeProbe] {}\r\nContent-Type: text/plain\r\n\r\n{}\r\n{}\r\n.\r\n",
        payload.get("check_name").and_then(|v| v.as_str()).unwrap_or("alert"), text, payload);
    let cmds = format!("MAIL FROM:<{from}>\r\nRCPT TO:<{to}>\r\nDATA\r\n");
    if let Some(s) = tls_stream.as_mut() {
        s.write_all(cmds.as_bytes()).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        s.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"QUIT\r\n");
    } else {
        plain_sock.write_all(cmds.as_bytes()).map_err(|e| e.to_string())?;
        expect(&mut plain_sock, "250").or_else(|_| expect(&mut plain_sock, "354"))?;
        plain_sock.write_all(msg.as_bytes()).map_err(|e| e.to_string())?;
        expect(&mut plain_sock, "250")?;
        let _ = plain_sock.write_all(b"QUIT\r\n");
    }
    Ok(())
}

async fn delivery_worker(app: Shared) {
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let due: Vec<(String, String, String, i64)> = {
            let conn = app.db.lock().unwrap();
            let mut stmt = match conn.prepare("SELECT id,channel_id,payload_json,attempts FROM deliveries WHERE status='pending' AND next_attempt<=?1 LIMIT 20") {
                Ok(s) => s, Err(_) => continue,
            };
            let rows = stmt.query_map(params![now()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)));
            match rows { Ok(r) => r.filter_map(|x| x.ok()).collect(), Err(_) => vec![] }
        };
        for (id, channel_id, payload_s, attempts) in due {
            if !rate_limit(&app, &format!("notif:{channel_id}"), 60, 3600) {
                continue;
            }
            let channel = entity_get(&app, "notifications", &channel_id);
            let payload: Value = serde_json::from_str(&payload_s).unwrap_or(json!({}));
            let result = match channel {
                Some(ch) => {
                    let app2 = app.clone();
                    tokio::task::spawn_blocking(move || deliver_one(&app2, &ch, &payload)).await
                        .unwrap_or_else(|e| Err(e.to_string()))
                }
                None => Err("channel deleted".into()),
            };
            let conn = app.db.lock().unwrap();
            match result {
                Ok(()) => { let _ = conn.execute("UPDATE deliveries SET status='sent',attempts=attempts+1,updated=?1 WHERE id=?2", params![now(), id]); }
                Err(e) => {
                    let na = attempts + 1;
                    if na >= 5 {
                        let _ = conn.execute("UPDATE deliveries SET status='dead',attempts=?1,last_error=?2,updated=?3 WHERE id=?4", params![na, e, now(), id]);
                    } else {
                        let backoff = (30i64 << na).min(1800);
                        let _ = conn.execute("UPDATE deliveries SET attempts=?1,last_error=?2,next_attempt=?3,updated=?4 WHERE id=?5",
                            params![na, e, now() + backoff, now(), id]);
                    }
                }
            }
        }
    }
}

async fn scheduler(app: Shared) {
    let mut last_wall = now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let t = now();
        if (t - last_wall).abs() > 60 {
            log_event(&app, "clock_jump", "scheduler", &format!("wall clock jump {}s; re-anchoring, no catch-up burst", t - last_wall), json!({}));
            let conn = app.db.lock().unwrap();
            let _ = conn.execute("UPDATE checks SET next_run=?1+interval_s WHERE enabled=1", params![t]);
        }
        last_wall = t;
        *app.sched_heartbeat.lock().unwrap() = t;
        // stale marking
        {
            let stale: Vec<String> = {
                let conn = app.db.lock().unwrap();
                let mut stmt = conn.prepare(
                    "SELECT c.id FROM checks c JOIN alerts a ON a.check_id=c.id
                     WHERE c.enabled=1 AND a.state='OK' AND c.last_run IS NOT NULL
                     AND c.last_run < ?1 - MAX(3*c.interval_s, 180)").unwrap();
                let rows = stmt.query_map(params![t], |r| r.get::<_, String>(0)).unwrap();
                rows.filter_map(|r| r.ok()).collect()
            };
            for cid in stale {
                if let Some(chk) = load_check(&app, &cid) {
                    record_outcome(&app, &chk, &CheckOutcome::unknown("stale: no result within bound".into()));
                    let conn = app.db.lock().unwrap();
                    let _ = conn.execute("UPDATE alerts SET state='UNKNOWN',since=?1 WHERE check_id=?2", params![t, cid]);
                }
            }
        }
        let due: Vec<String> = {
            let conn = app.db.lock().unwrap();
            let mut stmt = conn.prepare("SELECT id FROM checks WHERE enabled=1 AND next_run<=?1 ORDER BY next_run LIMIT 500").unwrap();
            let rows = stmt.query_map(params![t], |r| r.get::<_, String>(0)).unwrap();
            rows.filter_map(|r| r.ok()).collect()
        };
        for cid in due {
            {
                let mut running = app.running.lock().unwrap();
                if running.contains(&cid) {
                    // overrun: skip + coalesce (push next_run forward)
                    let conn = app.db.lock().unwrap();
                    let _ = conn.execute("UPDATE checks SET next_run=?1+interval_s WHERE id=?2", params![t, cid]);
                    continue;
                }
                if running.len() >= 4096 { break; }
                running.insert(cid.clone());
            }
            let chk = match load_check(&app, &cid) { Some(c) => c, None => {
                app.running.lock().unwrap().remove(&cid); continue;
            }};
            {
                let conn = app.db.lock().unwrap();
                let jitter = (rand::random::<u64>() % 5) as i64;
                let _ = conn.execute("UPDATE checks SET next_run=?1+interval_s+?2 WHERE id=?3", params![t, jitter, cid]);
            }
            let app2 = app.clone();
            tokio::spawn(async move {
                let sem = if chk.kind == "snmp" { app2.snmp_sem.clone() } else { app2.fast_sem.clone() };
                let _permit = sem.acquire().await;
                let target_sem = {
                    let mut map = app2.target_locks.lock().unwrap();
                    map.entry(chk.target.clone()).or_insert_with(|| Arc::new(Semaphore::new(2))).clone()
                };
                let _tpermit = target_sem.acquire().await;
                let app3 = app2.clone();
                let chk2 = chk.clone();
                let outcome = tokio::task::spawn_blocking(move || run_check_blocking(&app3, &chk2)).await
                    .unwrap_or_else(|e| CheckOutcome::unknown(format!("check task failed: {e}")));
                record_outcome(&app2, &chk, &outcome);
                app2.running.lock().unwrap().remove(&chk.id);
            });
        }
        // periodic rollup + retention (every ~60s)
        if t % 60 == 0 {
            let app2 = app.clone();
            tokio::task::spawn_blocking(move || rollup_and_retention(&app2));
        }
    }
}

fn rollup_and_retention(app: &Shared) {
    let conn = app.db.lock().unwrap();
    for period in [60i64, 300, 3600, 86400] {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO rollups(bucket,period,check_id,metric,avg_v,min_v,max_v,cnt)
             SELECT (ts/?1)*?1, ?1, check_id, metric, AVG(value), MIN(value), MAX(value), COUNT(*)
             FROM metrics WHERE ts >= ?2 GROUP BY (ts/?1)*?1, check_id, metric",
            params![period, now() - period * 2],
        );
    }
    let _ = conn.execute("DELETE FROM metrics WHERE ts < ?1", params![now() - 7 * 86400]);
    let _ = conn.execute("DELETE FROM results WHERE ts < ?1", params![now() - 30 * 86400]);
    let _ = conn.execute("DELETE FROM rollups WHERE period=60 AND bucket < ?1", params![now() - 30 * 86400]);
    let _ = conn.execute("DELETE FROM rollups WHERE period=300 AND bucket < ?1", params![now() - 90 * 86400]);
    let _ = conn.execute("DELETE FROM rollups WHERE period=3600 AND bucket < ?1", params![now() - 365 * 86400]);
    let _ = conn.execute("DELETE FROM rollups WHERE period=86400 AND bucket < ?1", params![now() - 730 * 86400]);
    // Receiver event retention: age + row cap, unknown bucket smaller.
    {
        let cfg: ReceiverConfig = setting_get(&conn, "receiver_config")
            .and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let mut deleted = 0usize;
        deleted += conn.execute(
            "DELETE FROM events WHERE kind IN ('trap','syslog') AND device_id IS NOT NULL AND ts < ?1",
            params![now() - cfg.retention_days * 86400]).unwrap_or(0);
        deleted += conn.execute(
            "DELETE FROM events WHERE kind IN ('trap','syslog') AND device_id IS NULL AND ts < ?1",
            params![now() - cfg.unknown_retention_days * 86400]).unwrap_or(0);
        let total: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE kind IN ('trap','syslog')", [], |r| r.get(0)).unwrap_or(0);
        if total > cfg.max_events {
            deleted += conn.execute(
                "DELETE FROM events WHERE seq IN (SELECT seq FROM events
                 WHERE kind IN ('trap','syslog') ORDER BY seq ASC LIMIT ?1)",
                params![(total - cfg.max_events).min(5000)]).unwrap_or(0);
        }
        if deleted > 0 {
            drop(conn);
            app.receiver.lock().unwrap().truncated_history = true;
            let conn = app.db.lock().unwrap();
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            return;
        }
    }
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
}

// ---------- trap + syslog receiver (v0.3 experimental) ----------
use receiver::{allowlisted, extract_frames, generic_trap_name, instance_key, parse_syslog,
    parse_trap_v1_v2c, peek_v3, peek_version, sanitize, varbinds_json, Counters, ParsedEvent,
    ReceiverConfig, TokenBuckets, Varbind, MAX_PACKET};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::mpsc::{sync_channel, Receiver as MpscReceiver, SyncSender, TrySendError};

#[derive(Clone)]
struct DeviceAuth {
    id: String,
    name: String,
    host_ip: Option<IpAddr>,
    snmp_version: String,
    secret: String,
    username: String,
    auth_protocol: String,
    priv_protocol: String,
    context: String,
}
struct ReceiverRuntime {
    config: ReceiverConfig,
    running: bool,
    degraded: String,
    stop: Arc<AtomicBool>,
    queue_tx: Option<SyncSender<ParsedEvent>>,
    counters: Arc<Counters>,
    auth_cache: Arc<Mutex<(i64, Vec<DeviceAuth>)>>,
    inform_cache: Arc<Mutex<HashMap<String, i64>>>,
    engine_cache: Arc<Mutex<HashMap<String, (i64, i64)>>>,
    truncated_history: bool,
    engine_id: Vec<u8>,
    engine_boots: i64,
}
impl ReceiverRuntime {
    fn new() -> Self {
        ReceiverRuntime {
            config: ReceiverConfig::default(), running: false, degraded: String::new(),
            stop: Arc::new(AtomicBool::new(true)), queue_tx: None,
            counters: Arc::new(Counters::default()),
            auth_cache: Arc::new(Mutex::new((0, vec![]))),
            inform_cache: Arc::new(Mutex::new(HashMap::new())),
            engine_cache: Arc::new(Mutex::new(HashMap::new())),
            truncated_history: false,
            engine_id: vec![], engine_boots: 1,
        }
    }
}
fn receiver_config_load(app: &Shared) -> ReceiverConfig {
    let conn = app.db.lock().unwrap();
    setting_get(&conn, "receiver_config")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}
fn auth_cache_refresh(app: &Shared, cache: &Arc<Mutex<(i64, Vec<DeviceAuth>)>>) -> Vec<DeviceAuth> {
    {
        let g = cache.lock().unwrap();
        if now() - g.0 < 5 && g.0 != 0 { return g.1.clone(); }
    }
    let rows: Vec<(String, String, String, String, String, String, String, String, String)> = {
        let conn = app.db.lock().unwrap();
        let mut stmt = match conn.prepare(
            "SELECT id,name,host,COALESCE(snmp_version,''),COALESCE(secret_id,''),COALESCE(snmp_username,''),
                    COALESCE(snmp_auth_protocol,''),COALESCE(snmp_priv_protocol,''),COALESCE(snmp_context,'')
             FROM devices LIMIT 5000") { Ok(s) => s, Err(_) => return vec![] };
        let r = stmt.query_map([], |row| Ok((
            row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
            row.get::<_, String>(3)?, row.get::<_, String>(4)?, row.get::<_, String>(5)?,
            row.get::<_, String>(6)?, row.get::<_, String>(7)?, row.get::<_, String>(8)?)));
        match r { Ok(rows) => rows.filter_map(|x| x.ok()).collect(), Err(_) => vec![] }
    };
    let devices: Vec<DeviceAuth> = rows.into_iter().map(|(id, name, host, ver, sid, user, auth, privp, ctx)| {
        let secret = if sid.is_empty() { String::new() } else { get_secret(app, &sid).unwrap_or_default() };
        DeviceAuth {
            id, name, host_ip: host.parse().ok(), snmp_version: ver, secret,
            username: user, auth_protocol: auth, priv_protocol: privp, context: ctx,
        }
    }).collect();
    *cache.lock().unwrap() = (now(), devices.clone());
    devices
}
fn match_device(devices: &[DeviceAuth], ip: IpAddr) -> Option<DeviceAuth> {
    // Several lab devices can share one host IP; prefer the SNMP-configured
    // one with a secret so trap auth does not bind to a secret-less twin.
    devices.iter().filter(|d| d.host_ip == Some(ip))
        .max_by_key(|d| (!d.secret.is_empty(), !d.snmp_version.is_empty()))
        .cloned()
}
fn queue_event(tx: &SyncSender<ParsedEvent>, counters: &receiver::StageCounters, ev: ParsedEvent) -> bool {
    counters.inc(&counters.accepted);
    match tx.try_send(ev) {
        Ok(()) => { counters.inc(&counters.queued); true }
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            counters.inc(&counters.dropped);
            false
        }
    }
}
fn trap_event(source: SocketAddr, device: Option<&DeviceAuth>, trap_oid: &str, uptime: Option<u64>,
              vbs: &[Varbind], extra: Value) -> ParsedEvent {
    let name = generic_trap_name(trap_oid).unwrap_or("trap");
    let inst = instance_key(vbs);
    let mut data = json!({
        "trap_oid": trap_oid, "trap_name": name, "sys_uptime": uptime,
        "instance_key": inst, "varbinds": varbinds_json(vbs),
        "source_ip": source.ip().to_string(),
        "device_id": device.map(|d| d.id.clone()),
        "device_name": device.map(|d| d.name.clone()),
    });
    if let (Some(o), Some(e)) = (data.as_object_mut(), extra.as_object()) {
        for (k, v) in e { o.insert(k.clone(), v.clone()); }
    }
    ParsedEvent {
        kind: "trap".into(), source_ip: source.ip().to_string(),
        device_id: device.map(|d| d.id.clone()),
        message: sanitize(&format!("{} {} from {}{}", name, trap_oid,
            device.map(|d| d.name.as_str()).unwrap_or("unknown"),
            if inst.is_empty() { String::new() } else { format!(" {inst}") })),
        data, trap_oid: trap_oid.to_string(), instance_key: inst,
        severity: None, received_at: now(),
    }
}
fn snmp_value_to_varbind(oid: Vec<u32>, v: &SnmpValue) -> Varbind {
    let (value, ty) = match v {
        SnmpValue::Int(i) => (json!(i), "integer"),
        SnmpValue::Counter(c) => (json!(c), "counter"),
        SnmpValue::Str(s) => (json!(sanitize(s)), "octet_string"),
        SnmpValue::Oid(o) => (json!(receiver::oid_string(o)), "oid"),
        SnmpValue::Null => (Value::Null, "null"),
        SnmpValue::Other(t) => (json!({"tag": t}), "other"),
    };
    Varbind { oid, value, value_type: ty.into() }
}
#[allow(clippy::too_many_arguments)]
fn handle_trap_packet(app: &Shared, cfg: &ReceiverConfig, counters: &Arc<Counters>,
                      tx: &SyncSender<ParsedEvent>, cache: &Arc<Mutex<(i64, Vec<DeviceAuth>)>>,
                      inform_cache: &Arc<Mutex<HashMap<String, i64>>>,
                      engine_cache: &Arc<Mutex<HashMap<String, (i64, i64)>>>,
                      sock: &UdpSocket, buf: &[u8], source: SocketAddr,
                      recv_engine_id: &[u8], recv_boots: i64, recv_time: i64) {
    let c = &counters.trap;
    c.inc(&c.received);
    c.last_received.store(now() as u64, AtomicOrdering::Relaxed);
    if !allowlisted(&cfg.allowlist, source.ip()) {
        c.inc(&c.rejected); c.inc(&c.not_allowlisted);
        return;
    }
    let version = match peek_version(buf) {
        Some(v) => v,
        None => { c.inc(&c.rejected); c.inc(&c.parse_failed); return; }
    };
    let devices = auth_cache_refresh(app, cache);
    if version == 3 {
        // Shared-IP: bind to the v3-configured device, not a v2c twin.
        let device = devices.iter()
            .filter(|d| d.host_ip == Some(source.ip()) && d.snmp_version == "v3")
            .next().cloned().or_else(|| match_device(&devices, source.ip()));
        handle_trap_v3(cfg, counters, tx, inform_cache, engine_cache, sock, buf, source, device,
            recv_engine_id, recv_boots, recv_time);
        return;
    }
    let pkt = match parse_trap_v1_v2c(buf) {
        Ok(p) => p,
        Err(_) => { c.inc(&c.rejected); c.inc(&c.parse_failed); return; }
    };
    // Shared-IP: several devices may share one host (lab drones + localhost);
    // pick the one whose community matches, else fall back for auth-fail count.
    let device = devices.iter()
        .filter(|d| d.host_ip == Some(source.ip()))
        .find(|d| !d.secret.is_empty() && community_from_secret(&d.secret) == pkt.community)
        .cloned().or_else(|| match_device(&devices, source.ip()));
    // Auth: matched device must have community secret matching exactly.
    // Unknown source only when explicitly allowed; never alert-clear.
    match &device {
        Some(d) => {
            let expected = community_from_secret(&d.secret);
            if d.secret.is_empty() || expected.is_empty() || expected != pkt.community {
                c.inc(&c.rejected); c.inc(&c.auth_failed);
                return;
            }
        }
        None => {
            if !cfg.allow_unknown_sources {
                c.inc(&c.rejected); c.inc(&c.auth_failed);
                return;
            }
        }
    }
    let is_inform = pkt.pdu_tag == 0xa6;
    if is_inform {
        let key = format!("v2c:{}:{}:{}", device.as_ref().map(|d| d.id.as_str()).unwrap_or("unknown"), source.ip(), pkt.request_id);
        // community itself never stored; key uses length only + request id.
        let dup = {
            let mut g = inform_cache.lock().unwrap();
            g.retain(|_, ts| now() - *ts < 120);
            if g.len() > 10000 { g.clear(); }
            if g.contains_key(&key) { true } else { g.insert(key, now()); false }
        };
        if dup {
            c.inc(&c.duplicate);
            send_inform_response_v2c(sock, source, &pkt);
            return;
        }
    }
    let ev = trap_event(source, device.as_ref(), &pkt.trap_oid, pkt.uptime, &pkt.varbinds,
        json!({"snmp_version": if pkt.version == 0 {"v1"} else {"v2c"},
               "pdu": if is_inform {"inform"} else {"trap"},
               "enterprise": pkt.enterprise, "agent_addr": pkt.agent_addr,
               "generic": pkt.generic, "specific": pkt.specific,
               "unknown_source": device.is_none()}));
    // INFORM ack = queued (documented guarantee), response after queue accept.
    if queue_event(tx, c, ev) && is_inform {
        send_inform_response_v2c(sock, source, &pkt);
    }
}
fn send_response_connected(sock: &UdpSocket, source: SocketAddr, packet: &[u8]) {
    // Primary: reply from the receiver socket (correct source port).
    // Fallback: connected ephemeral socket where unconnected sendto is
    // restricted (build VM). Destination is always the authenticated
    // source only — never a reflector.
    if sock.send_to(packet, source).is_ok() {
        return;
    }
    if let Ok(s) = UdpSocket::bind(if source.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }) {
        if s.connect(source).is_ok() {
            let _ = s.send(packet);
        }
    }
}
fn send_inform_response_v2c(sock: &UdpSocket, source: SocketAddr, pkt: &receiver::TrapPacket) {
    // Only outbound receiver packet: authenticated + allowlisted INFORM response.
    let mut vbs = Vec::new();
    for vb in &pkt.varbinds {
        let val = match &vb.value {
            Value::String(s) if vb.value_type == "oid" => {
                oid_parse(s).map(|o| oid_encode(&o)).unwrap_or_else(|| ber_tlv(0x05, &[]))
            }
            Value::String(s) => ber_tlv(0x04, s.as_bytes()),
            Value::Number(n) => ber_int(n.as_i64().unwrap_or(0)),
            _ => ber_tlv(0x05, &[]),
        };
        vbs.extend(ber_tlv(0x30, &[oid_encode(&vb.oid), val].concat()));
    }
    let mut pdu_content = Vec::new();
    pdu_content.extend(ber_int(pkt.request_id));
    pdu_content.extend(ber_int(0));
    pdu_content.extend(ber_int(0));
    pdu_content.extend(ber_tlv(0x30, &vbs));
    let mut msg = Vec::new();
    msg.extend(ber_int(1));
    msg.extend(ber_tlv(0x04, pkt.community.as_bytes()));
    msg.extend(ber_tlv(0xa2, &pdu_content));
    send_response_connected(sock, source, &ber_tlv(0x30, &msg));
}
#[allow(clippy::too_many_arguments)]
fn handle_trap_v3(cfg: &ReceiverConfig, counters: &Arc<Counters>,
                  tx: &SyncSender<ParsedEvent>,
                  inform_cache: &Arc<Mutex<HashMap<String, i64>>>,
                  engine_cache: &Arc<Mutex<HashMap<String, (i64, i64)>>>,
                  sock: &UdpSocket, buf: &[u8], source: SocketAddr, device: Option<DeviceAuth>,
                  recv_engine_id: &[u8], recv_boots: i64, recv_time: i64) {
    let c = &counters.trap;
    let (username, sender_engine, flags, msg_id) = match receiver::peek_v3_full(buf) {
        Some(v) => v,
        None => { c.inc(&c.rejected); c.inc(&c.parse_failed); return; }
    };
    // INFORM engine discovery: noAuth probe with empty user/engine gets a
    // Report unknownEngineIDs carrying OUR authoritative engineID/boots/time.
    // This is not an event and not an auth failure.
    if flags & 0x01 == 0 && username.is_empty() {
        let report_cfg = snmp3::V3Config {
            username: String::new(), auth: snmp3::AuthProto::None,
            auth_password: String::new(), priv_proto: snmp3::PrivProto::None,
            priv_password: String::new(), context_name: String::new(),
        };
        let engine = snmp3::EngineState {
            engine_id: recv_engine_id.to_vec(), boots: recv_boots,
            time: recv_time, learned_unix: now(),
        };
        // Echo discovery request-id if parseable (plaintext scopedPDU).
        let req_id = {
            let outer = receiver::read_tlv(buf, 0, 0).ok();
            let mut rid = 1i64;
            if let Some(o) = outer {
                if let Ok(ver) = receiver::read_tlv(o.content, 0, 1) {
                    if let Ok(global) = receiver::read_tlv(o.content, ver.total, 1) {
                        if let Ok(sec) = receiver::read_tlv(o.content, ver.total + global.total, 1) {
                            if let Ok(scoped) = receiver::read_tlv(o.content, ver.total + global.total + sec.total, 1) {
                                if let Ok(ctx) = receiver::read_tlv(scoped.content, 0, 2) {
                                    if let Ok(ctxn) = receiver::read_tlv(scoped.content, ctx.total, 2) {
                                        if let Ok((_, rid2, _, _)) = snmp3::parse_pdu_full(
                                            scoped.content, ctx.total + ctxn.total) {
                                            rid = rid2;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            rid
        };
        let vb = ber_tlv(0x30, &[oid_encode(&[1,3,6,1,6,3,15,1,1,4,0]),
            ber_tlv(0x41, &[1])].concat());
        let mut pdu_content = Vec::new();
        pdu_content.extend(ber_int(req_id));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_tlv(0x30, &vb));
        let pdu = ber_tlv(0xa8, &pdu_content);
        let scoped = snmp3::scoped_pdu(recv_engine_id, "", &pdu);
        let mut salt = 1u64;
        let packet = snmp3::build_message(&report_cfg, &engine, &[], &[], &mut salt, msg_id, &scoped, false);
        send_response_connected(sock, source, &packet);
        return;
    }
    // v3 requires matched device + username; unknown v3 never accepted.
    let d = match device {
        Some(d) if d.username == username && !username.is_empty() => d,
        _ => { c.inc(&c.rejected); c.inc(&c.auth_failed); return; }
    };
    if flags & 0x03 != 0x03 {
        c.inc(&c.rejected); c.inc(&c.auth_failed);
        return; // receiver accepts v3 authPriv only (plan v2); authNoPriv/noAuth rejected+counted
    }
    let v3cfg = match v3_config_from_secret(&d.username, &d.auth_protocol, &d.priv_protocol, &d.context, Some(&d.secret)) {
        Ok(v) => v,
        Err(_) => { c.inc(&c.rejected); c.inc(&c.auth_failed); return; }
    };
    // parse_message localizes keys against sender authoritative engineID
    // found in packet (RFC 3414), NOT polling-discovered engine state.
    let parsed = match snmp3::parse_message(&v3cfg, buf) {
        Ok(p) => p,
        Err(_) => { c.inc(&c.rejected); c.inc(&c.auth_failed); return; }
    };
    if parsed.context_name != d.context {
        c.inc(&c.rejected); c.inc(&c.auth_failed);
        return;
    }
    if parsed.pdu_tag != 0xa7 && parsed.pdu_tag != 0xa6 {
        c.inc(&c.rejected); c.inc(&c.parse_failed);
        return;
    }
    // Replay / boots handling per (user, sender engine).
    let engine_key = format!("{}:{}", username, hex::encode(&sender_engine));
    let reboot;
    {
        let mut g = engine_cache.lock().unwrap();
        if g.len() > 10000 { g.clear(); }
        match g.get(&engine_key).copied() {
            Some((boots, etime)) => {
                if parsed.engine.boots < boots {
                    reboot = true; // accept auth-valid, flag reboot
                } else if parsed.engine.boots == boots && parsed.engine.time < etime - 150 {
                    c.inc(&c.rejected); c.inc(&c.auth_failed);
                    return; // replay window
                } else { reboot = false; }
            }
            None => reboot = false,
        }
        g.insert(engine_key, (parsed.engine.boots, parsed.engine.time));
    }
    let vbs: Vec<Varbind> = parsed.varbinds.iter()
        .map(|(oid, v)| snmp_value_to_varbind(oid.clone(), v)).collect();
    let mut trap_oid = String::new();
    let mut uptime = None;
    for vb in &vbs {
        if vb.oid == [1,3,6,1,6,3,1,1,4,1,0] { trap_oid = vb.value.as_str().unwrap_or("").to_string(); }
        if vb.oid == [1,3,6,1,2,1,1,3,0] { uptime = vb.value.as_u64(); }
    }
    if trap_oid.is_empty() { c.inc(&c.rejected); c.inc(&c.parse_failed); return; }
    let is_inform = parsed.pdu_tag == 0xa6;
    if is_inform {
        let key = format!("v3:{}:{}:{}:{}", hex::encode(&sender_engine), username, parsed.request_id, source.ip());
        let dup = {
            let mut g = inform_cache.lock().unwrap();
            g.retain(|_, ts| now() - *ts < 120);
            if g.len() > 10000 { g.clear(); }
            if g.contains_key(&key) { true } else { g.insert(key, now()); false }
        };
        if dup {
            c.inc(&c.duplicate);
            send_inform_response_v3(sock, source, &v3cfg, &parsed);
            return;
        }
    }
    let ev = trap_event(source, Some(&d), &trap_oid, uptime, &vbs,
        json!({"snmp_version": "v3", "pdu": if is_inform {"inform"} else {"trap"},
               "username": username, "sender_engine_id": hex::encode(&sender_engine),
               "engine_boots": parsed.engine.boots, "engine_time": parsed.engine.time,
               "reboot_flag": reboot, "unknown_source": false}));
    if queue_event(tx, c, ev) && is_inform {
        send_inform_response_v3(sock, source, &v3cfg, &parsed);
    }
    let _ = cfg;
}
fn send_inform_response_v3(sock: &UdpSocket, source: SocketAddr, cfg: &snmp3::V3Config, parsed: &snmp3::ParsedV3) {
    let oids: Vec<Vec<u32>> = parsed.varbinds.iter().map(|(o, _)| o.clone()).collect();
    let pdu = snmp3::build_pdu(0xa2, parsed.request_id, 0, 0, &oids);
    let scoped = snmp3::scoped_pdu(&parsed.context_engine_id, &parsed.context_name, &pdu);
    let auth_key = snmp3::localized_key(cfg.auth, &cfg.auth_password, &parsed.engine.engine_id);
    let priv_pw = if cfg.priv_password.is_empty() { &cfg.auth_password } else { &cfg.priv_password };
    let priv_k = snmp3::priv_key(cfg.auth, cfg.priv_proto, priv_pw, &parsed.engine.engine_id);
    let mut salt = (now() as u64) ^ 0x5a5a_1234;
    let packet = snmp3::build_message(cfg, &parsed.engine, &auth_key, &priv_k,
        &mut salt, parsed.msg_id, &scoped, false);
    send_response_connected(sock, source, &packet);
}
fn handle_syslog_bytes(cfg: &ReceiverConfig, counters: &Arc<Counters>,
                       tx: &SyncSender<ParsedEvent>, cache: &Arc<Mutex<(i64, Vec<DeviceAuth>)>>,
                       app: &Shared, raw: &[u8], source: SocketAddr, transport: &str) {
    let c = &counters.syslog;
    c.inc(&c.received);
    c.last_received.store(now() as u64, AtomicOrdering::Relaxed);
    if !allowlisted(&cfg.allowlist, source.ip()) {
        c.inc(&c.rejected); c.inc(&c.not_allowlisted);
        return;
    }
    let parsed = parse_syslog(raw);
    if parsed.parse_failed { c.inc(&c.parse_failed); }
    let devices = auth_cache_refresh(app, cache);
    let device = match_device(&devices, source.ip());
    if device.is_none() && !cfg.allow_unknown_sources {
        c.inc(&c.rejected); c.inc(&c.auth_failed);
        return;
    }
    let ev = ParsedEvent {
        kind: "syslog".into(), source_ip: source.ip().to_string(),
        device_id: device.as_ref().map(|d| d.id.clone()),
        message: sanitize(&format!("syslog sev{} {} {}: {}",
            parsed.severity.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
            parsed.hostname, parsed.app, parsed.message)),
        data: json!({"facility": parsed.facility, "severity": parsed.severity,
            "hostname": parsed.hostname, "app": parsed.app, "message": parsed.message,
            "sender_ts": parsed.sender_ts, "format": parsed.format,
            "parse_failed": parsed.parse_failed, "transport": transport,
            "source_ip": source.ip().to_string(),
            "device_id": device.as_ref().map(|d| d.id.clone()),
            "unknown_source": device.is_none()}),
        trap_oid: String::new(), instance_key: String::new(),
        severity: parsed.severity, received_at: now(),
    };
    queue_event(tx, c, ev);
}

struct EventRule {
    id: String, name: String, kind: String, priority: i64, action: String,
    oid_prefix: String, severity_max: Option<i64>, pattern: String,
    pair_group: String, regex: Option<regex::Regex>,
}
fn load_rules(conn: &Connection) -> Vec<EventRule> {
    let mut stmt = match conn.prepare(
        "SELECT id,name,kind,priority,action,oid_prefix,severity_max,pattern,pair_group
         FROM event_rules WHERE enabled=1 ORDER BY priority ASC, created ASC LIMIT 200") {
        Ok(s) => s, Err(_) => return vec![],
    };
    let rows = stmt.query_map([], |r| Ok((
        r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
        r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?,
        r.get::<_, Option<i64>>(6)?, r.get::<_, String>(7)?, r.get::<_, String>(8)?)));
    let raw: Vec<_> = match rows { Ok(r) => r.filter_map(|x| x.ok()).collect(), Err(_) => vec![] };
    raw.into_iter().map(|(id, name, kind, priority, action, oid_prefix, severity_max, pattern, pair_group)| {
        let regex = if pattern.is_empty() { None } else {
            regex::RegexBuilder::new(&pattern).size_limit(1 << 20).build().ok()
        };
        EventRule { id, name, kind, priority, action, oid_prefix, severity_max, pattern, pair_group, regex }
    }).collect()
}
fn rule_matches(rule: &EventRule, ev: &ParsedEvent) -> bool {
    if rule.kind != "any" && rule.kind != ev.kind { return false; }
    if !rule.oid_prefix.is_empty() {
        let prefix = rule.oid_prefix.trim_end_matches('.');
        if ev.trap_oid != prefix && !ev.trap_oid.starts_with(&format!("{prefix}.")) { return false; }
    }
    if let Some(max) = rule.severity_max {
        match ev.severity { Some(s) if s <= max => {}, _ => return false }
    }
    if !rule.pattern.is_empty() {
        match &rule.regex {
            Some(re) => {
                let hay = &ev.message[..ev.message.len().min(8192)];
                if !re.is_match(hay) { return false; }
            }
            None => return false,
        }
    }
    true
}
fn receiver_writer(app: Shared, rx: MpscReceiver<ParsedEvent>, counters: Arc<Counters>, stop: Arc<AtomicBool>) {
    loop {
        let first = match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(ev) => ev,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if stop.load(AtomicOrdering::Relaxed) { break; }
                continue;
            }
            Err(_) => break,
        };
        let mut batch = vec![first];
        let deadline = Instant::now() + Duration::from_millis(50);
        while batch.len() < 100 && Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(5)) {
                Ok(ev) => batch.push(ev),
                Err(_) => break,
            }
        }
        // Load notification channels BEFORE taking DB lock (entity_list locks).
        let channels = entity_list(&app, "notifications");
        let mut transitions: Vec<(String, String, String, String, i64)> = vec![]; // alert_id, from, to, message, seq
        let mut sse: Vec<String> = vec![];
        {
            let conn = app.db.lock().unwrap();
            let rules = load_rules(&conn);
            let _ = conn.execute_batch("BEGIN IMMEDIATE");
            for ev in &batch {
                let truncated = ev.message.len() >= 8192;
                let corr = new_id("corr");
                let source = ev.device_id.clone().unwrap_or_else(|| ev.source_ip.clone());
                let _ = conn.execute(
                    "INSERT INTO events(ts,kind,source,message,correlation_id,data_json,device_id,source_ip,truncated)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![ev.received_at, ev.kind, source, ev.message, corr, ev.data.to_string(),
                            ev.device_id, ev.source_ip, truncated as i64]);
                let seq = conn.last_insert_rowid();
                let ctr = if ev.kind == "trap" { &counters.trap } else { &counters.syslog };
                ctr.inc(&ctr.persisted);
                sse.push(json!({"kind":ev.kind,"source":source,"message":ev.message,"ts":ev.received_at,"seq":seq}).to_string());
                // Ordered first-match rules.
                for rule in &rules {
                    if !rule_matches(rule, ev) { continue; }
                    let _ = conn.execute("UPDATE event_rules SET hit_count=hit_count+1 WHERE id=?1", params![rule.id]);
                    if rule.action == "discard" {
                        ctr.inc(&ctr.discarded_by_rule);
                        break;
                    }
                    if rule.action == "event" { break; }
                    let pair_key = if rule.pair_group.is_empty() { rule.id.clone() } else { rule.pair_group.clone() };
                    let device_key = ev.device_id.clone().unwrap_or_else(|| format!("ip:{}", ev.source_ip));
                    if rule.action == "clear" && ev.device_id.is_none() {
                        break; // clear only from matched device (spoof guard)
                    }
                    let existing: Option<(String, String, i64)> = conn.query_row(
                        "SELECT id,state,transition_seq FROM event_alerts
                         WHERE pair_key=?1 AND device_key=?2 AND instance_key=?3",
                        params![pair_key, device_key, ev.instance_key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().ok().flatten();
                    let (alert_id, from_state, seq_no) = match existing {
                        Some(v) => v,
                        None => {
                            let id = new_id("ealert");
                            let _ = conn.execute(
                                "INSERT INTO event_alerts(id,rule_id,pair_key,device_id,device_key,instance_key,state,since,last_event_seq,event_count,transition_seq,message,created,updated)
                                 VALUES(?1,?2,?3,?4,?5,?6,'OK',?7,?8,0,0,?9,?7,?7)",
                                params![id, rule.id, pair_key, ev.device_id, device_key, ev.instance_key,
                                        ev.received_at, seq, ev.message]);
                            (id, "OK".to_string(), 0)
                        }
                    };
                    let to_state = if rule.action == "clear" { "OK" } else { "PROBLEM" };
                    let _ = conn.execute(
                        "UPDATE event_alerts SET last_event_seq=?1,event_count=event_count+1,message=?2,updated=?3,rule_id=?4 WHERE id=?5",
                        params![seq, ev.message, ev.received_at, rule.id, alert_id]);
                    if from_state != to_state {
                        let new_seq = seq_no + 1;
                        let _ = conn.execute(
                            "UPDATE event_alerts SET state=?1,since=?2,transition_seq=?3 WHERE id=?4",
                            params![to_state, ev.received_at, new_seq, alert_id]);
                        let _ = conn.execute(
                            "INSERT INTO alert_lifecycle(alert_id,ts,from_state,to_state,event_seq,actor,note)
                             VALUES(?1,?2,?3,?4,?5,?6,?7)",
                            params![alert_id, ev.received_at, from_state, to_state, seq, rule.name, ev.message]);
                        transitions.push((alert_id, from_state, to_state.to_string(), ev.message.clone(), new_seq));
                    }
                    break; // first match wins
                }
            }
            let _ = conn.execute_batch("COMMIT");
        }
        for msg in sse { let _ = app.events_tx.send(msg); }
        // Notifications: dedup before enqueue, bounded pending queue.
        for (alert_id, from, to, message, seq_no) in transitions {
            log_event(&app, "event_alert_transition", &alert_id,
                &format!("event alert {from} -> {to}: {message}"), json!({"alert_id": alert_id}));
            let pending: i64 = {
                let conn = app.db.lock().unwrap();
                conn.query_row("SELECT COUNT(*) FROM deliveries WHERE status='pending'", [], |r| r.get(0)).unwrap_or(0)
            };
            if pending >= 1000 {
                counters.trap.inc(&counters.trap.notify_suppressed);
                continue;
            }
            // ack/silence overlay suppresses PROBLEM notification only.
            let suppressed = {
                let conn = app.db.lock().unwrap();
                let row: Option<(Option<i64>, Option<i64>)> = conn.query_row(
                    "SELECT ack_until,silence_until FROM event_alerts WHERE id=?1",
                    params![alert_id], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten();
                row.map(|(a, s)| to == "PROBLEM"
                    && (a.map(|t| t > now()).unwrap_or(false) || s.map(|t| t > now()).unwrap_or(false)))
                    .unwrap_or(false)
            };
            if suppressed { continue; }
            for ch in &channels {
                if ch.get("enabled").and_then(|v| v.as_bool()) == Some(false) { continue; }
                let channel_id = ch["id"].as_str().unwrap_or("").to_string();
                let dedup = format!("ealert:{alert_id}:{seq_no}:{to}:{channel_id}");
                let payload = json!({"event_alert_id": alert_id, "from": from, "to": to,
                    "message": message, "ts": now(),
                    "text": format!("[ForgeProbe] event alert {from} -> {to}: {message}")});
                let conn = app.db.lock().unwrap();
                let exists: bool = conn.query_row("SELECT 1 FROM deliveries WHERE dedup_key=?1",
                    params![dedup], |_| Ok(true)).optional().ok().flatten().unwrap_or(false);
                if exists { continue; }
                let _ = conn.execute(
                    "INSERT INTO deliveries(id,channel_id,alert_id,dedup_key,status,attempts,next_attempt,payload_json,created,updated)
                     VALUES(?1,?2,?3,?4,'pending',0,?5,?6,?5,?5)",
                    params![new_id("del"), channel_id, alert_id, dedup, now(), payload.to_string()]);
            }
        }
    }
}
fn receiver_stop(app: &Shared) {
    let (stop, tx) = {
        let mut rt = app.receiver.lock().unwrap();
        rt.running = false;
        rt.queue_tx.take();
        (rt.stop.clone(), ())
    };
    let _ = tx;
    stop.store(true, AtomicOrdering::Relaxed);
    // Listener threads poll stop every 200-500ms and exit, closing sockets.
    std::thread::sleep(Duration::from_millis(600));
}
fn bind_addr(bind: &str, port: u16) -> Result<SocketAddr, std::net::AddrParseError> {
    if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]:{port}").parse()
    } else {
        format!("{bind}:{port}").parse()
    }
}
fn receiver_start(app: &Shared, cfg: ReceiverConfig) -> Result<(), String> {
    receiver_stop(app);
    if !cfg.trap_enabled && !cfg.syslog_enabled {
        let mut rt = app.receiver.lock().unwrap();
        rt.config = cfg;
        rt.running = false;
        rt.degraded = String::new();
        return Ok(());
    }
    let stop = Arc::new(AtomicBool::new(false));
    // Receiver authoritative engine for INFORM (RFC 3414: trap sender is
    // authoritative, INFORM receiver is authoritative). Persist engineID,
    // increment boots each receiver start.
    let (engine_id, engine_boots) = {
        let conn = app.db.lock().unwrap();
        let eid = setting_get(&conn, "receiver_engine_id")
            .and_then(|h| hex::decode(h).ok()).filter(|b| !b.is_empty())
            .unwrap_or_else(|| {
                let mut b = vec![0x80, 0x00, 0x1f, 0x88];
                b.extend_from_slice(&rand::random::<[u8; 8]>());
                setting_set(&conn, "receiver_engine_id", &hex::encode(&b));
                b
            });
        let boots: i64 = setting_get(&conn, "receiver_engine_boots")
            .and_then(|v| v.parse().ok()).unwrap_or(0) + 1;
        setting_set(&conn, "receiver_engine_boots", &boots.to_string());
        (eid, boots)
    };
    {
        let mut rt = app.receiver.lock().unwrap();
        rt.engine_id = engine_id.clone();
        rt.engine_boots = engine_boots;
    }
    let (tx, rx) = sync_channel::<ParsedEvent>(cfg.queue_capacity);
    let counters = {
        let rt = app.receiver.lock().unwrap();
        rt.counters.clone()
    };
    let (cache, inform_cache, engine_cache) = {
        let rt = app.receiver.lock().unwrap();
        (rt.auth_cache.clone(), rt.inform_cache.clone(), rt.engine_cache.clone())
    };
    // Bind first so failure = degraded, never crash, no half-running state.
    let trap_sock = if cfg.trap_enabled {
        let addr: SocketAddr = bind_addr(&cfg.trap_bind, cfg.trap_port)
            .map_err(|_| "bad trap bind".to_string())?;
        Some(UdpSocket::bind(addr).map_err(|e| format!(
            "trap receiver bind {addr} failed: {e} (privileged port? use setcap cap_net_bind_service or high port e.g. 1620)"))?)
    } else { None };
    let syslog_udp = if cfg.syslog_enabled {
        let addr: SocketAddr = bind_addr(&cfg.syslog_bind, cfg.syslog_udp_port)
            .map_err(|_| "bad syslog bind".to_string())?;
        Some(UdpSocket::bind(addr).map_err(|e| format!(
            "syslog UDP bind {addr} failed: {e} (privileged port? use setcap or high port e.g. 5514)"))?)
    } else { None };
    let syslog_tcp = if cfg.syslog_enabled {
        let addr: SocketAddr = bind_addr(&cfg.syslog_bind, cfg.syslog_tcp_port)
            .map_err(|_| "bad syslog bind".to_string())?;
        let l = std::net::TcpListener::bind(addr).map_err(|e| format!(
            "syslog TCP bind {addr} failed: {e} (privileged port? use setcap or high port e.g. 5514)"))?;
        l.set_nonblocking(true).ok();
        Some(l)
    } else { None };
    {
        let mut rt = app.receiver.lock().unwrap();
        rt.config = cfg.clone();
        rt.running = true;
        rt.degraded = String::new();
        rt.stop = stop.clone();
        rt.queue_tx = Some(tx.clone());
    }
    // Writer thread (batched WAL writes).
    {
        let app2 = app.clone();
        let counters2 = counters.clone();
        let stop2 = stop.clone();
        std::thread::spawn(move || receiver_writer(app2, rx, counters2, stop2));
    }
    if let Some(sock) = trap_sock {
        sock.set_read_timeout(Some(Duration::from_millis(300))).ok();
        let (app2, cfg2, counters2, tx2, stop2) =
            (app.clone(), cfg.clone(), counters.clone(), tx.clone(), stop.clone());
        let (cache2, inform2, engine2) = (cache.clone(), inform_cache.clone(), engine_cache.clone());
        let (recv_engine_id, recv_boots, recv_started) = (engine_id.clone(), engine_boots, Instant::now());
        std::thread::spawn(move || {
            let mut buckets = TokenBuckets::new(cfg2.rate_per_sec);
            let mut buf = vec![0u8; MAX_PACKET];
            while !stop2.load(AtomicOrdering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, source)) => {
                        if !buckets.allow(source.ip()) {
                            counters2.trap.inc(&counters2.trap.received);
                            counters2.trap.inc(&counters2.trap.rejected);
                            counters2.trap.inc(&counters2.trap.rate_limited);
                            continue;
                        }
                        handle_trap_packet(&app2, &cfg2, &counters2, &tx2, &cache2,
                            &inform2, &engine2, &sock, &buf[..n], source,
                            &recv_engine_id, recv_boots, recv_started.elapsed().as_secs() as i64);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(_) => continue,
                }
            }
        });
    }
    if let Some(sock) = syslog_udp {
        sock.set_read_timeout(Some(Duration::from_millis(300))).ok();
        let (app2, cfg2, counters2, tx2, stop2) =
            (app.clone(), cfg.clone(), counters.clone(), tx.clone(), stop.clone());
        let cache2 = cache.clone();
        std::thread::spawn(move || {
            let mut buckets = TokenBuckets::new(cfg2.rate_per_sec);
            let mut buf = vec![0u8; MAX_PACKET];
            while !stop2.load(AtomicOrdering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, source)) => {
                        if !buckets.allow(source.ip()) {
                            counters2.syslog.inc(&counters2.syslog.received);
                            counters2.syslog.inc(&counters2.syslog.rejected);
                            counters2.syslog.inc(&counters2.syslog.rate_limited);
                            continue;
                        }
                        handle_syslog_bytes(&cfg2, &counters2, &tx2, &cache2, &app2, &buf[..n], source, "udp");
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => continue,
                    Err(_) => continue,
                }
            }
        });
    }
    if let Some(listener) = syslog_tcp {
        let (app2, cfg2, counters2, tx2, stop2) =
            (app.clone(), cfg.clone(), counters.clone(), tx.clone(), stop.clone());
        let cache2 = cache.clone();
        let conn_count = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            while !stop2.load(AtomicOrdering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, source)) => {
                        if conn_count.load(AtomicOrdering::Relaxed) >= 64 {
                            counters2.syslog.inc(&counters2.syslog.rejected);
                            continue;
                        }
                        conn_count.fetch_add(1, AtomicOrdering::Relaxed);
                        let (app3, cfg3, counters3, tx3, stop3, cache3, cc) = (
                            app2.clone(), cfg2.clone(), counters2.clone(), tx2.clone(),
                            stop2.clone(), cache2.clone(), conn_count.clone());
                        std::thread::spawn(move || {
                            stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
                            let mut buckets = TokenBuckets::new(cfg3.rate_per_sec);
                            let mut buf: Vec<u8> = Vec::new();
                            let mut chunk = [0u8; 8192];
                            let started = Instant::now();
                            loop {
                                if stop3.load(AtomicOrdering::Relaxed) || started.elapsed() > Duration::from_secs(3600) { break; }
                                match stream.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buf.extend_from_slice(&chunk[..n]);
                                        if buf.len() > MAX_PACKET * 2 {
                                            counters3.syslog.inc(&counters3.syslog.rejected);
                                            counters3.syslog.inc(&counters3.syslog.parse_failed);
                                            break;
                                        }
                                        let (frames, used, err) = extract_frames(&buf);
                                        for frame in frames {
                                            if buckets.allow(source.ip()) {
                                                handle_syslog_bytes(&cfg3, &counters3, &tx3, &cache3, &app3, &frame, source, "tcp");
                                            } else {
                                                counters3.syslog.inc(&counters3.syslog.received);
                                                counters3.syslog.inc(&counters3.syslog.rejected);
                                                counters3.syslog.inc(&counters3.syslog.rate_limited);
                                            }
                                        }
                                        buf.drain(..used);
                                        if err.is_some() {
                                            counters3.syslog.inc(&counters3.syslog.rejected);
                                            counters3.syslog.inc(&counters3.syslog.parse_failed);
                                            break;
                                        }
                                    }
                                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut => {
                                        if stop3.load(AtomicOrdering::Relaxed) { break; }
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                            cc.fetch_sub(1, AtomicOrdering::Relaxed);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(200)),
                }
            }
        });
    }
    Ok(())
}
fn receiver_status_json(app: &Shared) -> Value {
    let rt = app.receiver.lock().unwrap();
    json!({
        "config": serde_json::to_value(&rt.config).unwrap_or(json!({})),
        "running": rt.running,
        "degraded": rt.degraded,
        "state": if !rt.degraded.is_empty() { "degraded" }
                 else if rt.running { "running" } else { "off" },
        "counters": {"trap": rt.counters.trap.json(), "syslog": rt.counters.syslog.json()},
        "truncated_history": rt.truncated_history,
        "inform_ack": "queued (bounded queue accepted), not durably persisted",
        "receiver_engine_id": hex::encode(&rt.engine_id),
        "receiver_engine_boots": rt.engine_boots,
        "experimental": "v0.3 receiver is experimental/lab only; not hardware-verified",
        "privileged_ports": "162/514 need cap_net_bind_service or use high ports 1620/5514 + redirect; never run whole app as root",
    })
}

// ---------- API handlers ----------
#[derive(Deserialize)]
struct PageQ { limit: Option<i64>, offset: Option<i64>, q: Option<String>, kind: Option<String>, device_id: Option<String> }
fn page(q: &PageQ) -> (i64, i64) {
    (clamp(q.limit.unwrap_or(100), 1, 500), q.offset.unwrap_or(0).max(0))
}

async fn h_health(State(app): State<Shared>) -> Response {
    let hb = *app.sched_heartbeat.lock().unwrap();
    let (recv_state, recv_degraded) = {
        let rt = app.receiver.lock().unwrap();
        (if !rt.degraded.is_empty() {"degraded"} else if rt.running {"running"} else {"off"}, rt.degraded.clone())
    };
    ok_json(json!({"status":"ok","version":VERSION,"uptime_s":now()-app.started,
        "scheduler_heartbeat_age_s": if hb==0 { -1 } else { now()-hb }, "no_ui": app.no_ui,
        "receivers": {"state": recv_state, "degraded": recv_degraded}}))
}
async fn h_ready(State(app): State<Shared>) -> Response {
    let ok = { let conn = app.db.lock().unwrap();
        conn.query_row("SELECT 1", [], |_| Ok(1)).is_ok() };
    if ok { ok_json(json!({"ready":true})) } else { err(StatusCode::SERVICE_UNAVAILABLE, "db not ready") }
}
async fn h_setup_status(State(app): State<Shared>) -> Response {
    let conn = app.db.lock().unwrap();
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
    ok_json(json!({"setup_required": n == 0}))
}
async fn h_setup(State(app): State<Shared>, Json(body): Json<Value>) -> Response {
    let n: i64 = { let conn = app.db.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0) };
    if n > 0 { return err(StatusCode::CONFLICT, "setup already completed"); }
    let token = body_str(&body, "setup_token");
    let expected = app.setup_token_hash.lock().unwrap().clone();
    match expected {
        Some(h) if sha256_hex(&token) == h => {}
        _ => return err(StatusCode::FORBIDDEN, "invalid setup token (printed at first boot / FORGEPROBE_SETUP_TOKEN)"),
    }
    let username = body_str(&body, "username");
    let password = body_str(&body, "password");
    if username.len() < 3 || password.len() < 10 {
        return err(StatusCode::BAD_REQUEST, "username >=3 chars, password >=10 chars");
    }
    let id = new_id("user");
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO users(id,username,pass_hash,role,created) VALUES(?1,?2,?3,'admin',?4)",
            params![id, username, hash_password(&password), now()]);
    }
    *app.setup_token_hash.lock().unwrap() = None;
    log_event(&app, "setup", &username, "first admin created", json!({}));
    ok_json(json!({"id": id, "username": username, "role": "admin"}))
}
async fn h_login(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let username = body_str(&body, "username");
    let password = body_str(&body, "password");
    let ip = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("local").to_string();
    if !rate_limit(&app, &format!("login:{username}:{ip}"), 5, 300) {
        return err(StatusCode::TOO_MANY_REQUESTS, "login rate limit; try again in a few minutes");
    }
    let row: Option<(String, String, String)> = {
        let conn = app.db.lock().unwrap();
        conn.query_row("SELECT id,pass_hash,role FROM users WHERE username=?1 AND disabled=0",
            params![username], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().ok().flatten()
    };
    let (id, hash, role) = match row {
        Some(r) if verify_password(&password, &r.1) => r,
        _ => {
            log_event(&app, "login_failed", &username, "login failed", json!({}));
            return err(StatusCode::UNAUTHORIZED, "invalid username or password");
        }
    };
    let token = rand_hex(32);
    let csrf = rand_hex(16);
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO sessions(token_hash,user_id,csrf,expires,created) VALUES(?1,?2,?3,?4,?5)",
            params![sha256_hex(&token), id, csrf, now() + 12 * 3600, now()]);
    }
    log_event(&app, "login", &username, "login ok", json!({}));
    let secure = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https");
    let cookie = format!("fp_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200{}", if secure { "; Secure" } else { "" });
    let mut resp = ok_json(json!({"username": username, "role": role, "csrf": csrf}));
    resp.headers_mut().insert(header::SET_COOKIE, cookie.parse().unwrap());
    resp
}
async fn h_logout(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Ok(u) = require(&app, &headers, "read") {
        let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
        if let Some(token) = cookie.split(';').filter_map(|p| p.trim().strip_prefix("fp_session=")).next() {
            let conn = app.db.lock().unwrap();
            let _ = conn.execute("DELETE FROM sessions WHERE token_hash=?1", params![sha256_hex(token)]);
        }
        log_event(&app, "logout", &u.username, "logout", json!({}));
    }
    let mut resp = ok_json(json!({"ok": true}));
    resp.headers_mut().insert(header::SET_COOKIE, "fp_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0".parse().unwrap());
    resp
}
async fn h_me(State(app): State<Shared>, headers: HeaderMap) -> Response {
    match require(&app, &headers, "read") {
        Ok(u) => {
            let csrf: Option<String> = if u.via == "session" {
                let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
                let token = cookie.split(';').filter_map(|p| p.trim().strip_prefix("fp_session=")).next().unwrap_or("");
                let conn = app.db.lock().unwrap();
                conn.query_row("SELECT csrf FROM sessions WHERE token_hash=?1", params![sha256_hex(token)], |r| r.get(0))
                    .optional().ok().flatten()
            } else { None };
            ok_json(json!({"id":u.id,"username":u.username,"role":u.role.name(),"via":u.via,"csrf":csrf,
                "permissions":{"read":u.can("read"),"write":u.can("write"),"ack":u.can("ack"),"admin":u.can("admin")}}))
        }
        Err(e) => e,
    }
}

// users (admin)
async fn h_users_list(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id,username,role,created,disabled FROM users ORDER BY created").unwrap();
    let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"username":r.get::<_,String>(1)?,
        "role":r.get::<_,String>(2)?,"created":r.get::<_,i64>(3)?,"disabled":r.get::<_,i64>(4)?==1}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_users_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    let username = body_str(&body, "username");
    let password = body_str(&body, "password");
    let role = body_str(&body, "role");
    if Role::parse(&role).is_none() { return err(StatusCode::BAD_REQUEST, "role must be admin|operator|viewer|l1|l2|l3"); }
    if username.len() < 3 || password.len() < 10 { return err(StatusCode::BAD_REQUEST, "username >=3, password >=10"); }
    let id = new_id("user");
    let conn = app.db.lock().unwrap();
    match conn.execute("INSERT INTO users(id,username,pass_hash,role,created) VALUES(?1,?2,?3,?4,?5)",
        params![id, username, hash_password(&password), role, now()]) {
        Ok(_) => { drop(conn); log_event(&app, "user_created", &u.username, &format!("user {username} role {role}"), json!({}));
            ok_json(json!({"id":id,"username":username,"role":role})) }
        Err(e) => err(StatusCode::CONFLICT, &format!("create user: {e}")),
    }
}
async fn h_users_update(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let conn = app.db.lock().unwrap();
    if let Some(role) = body.get("role").and_then(|v| v.as_str()) {
        if Role::parse(role).is_none() { return err(StatusCode::BAD_REQUEST, "bad role"); }
        let _ = conn.execute("UPDATE users SET role=?1 WHERE id=?2", params![role, id]);
    }
    if let Some(dis) = body.get("disabled").and_then(|v| v.as_bool()) {
        let _ = conn.execute("UPDATE users SET disabled=?1 WHERE id=?2", params![dis as i64, id]);
    }
    if let Some(pw) = body.get("password").and_then(|v| v.as_str()) {
        if pw.len() < 10 { return err(StatusCode::BAD_REQUEST, "password >=10"); }
        let _ = conn.execute("UPDATE users SET pass_hash=?1 WHERE id=?2", params![hash_password(pw), id]);
        let _ = conn.execute("DELETE FROM sessions WHERE user_id=?1", params![id]);
    }
    ok_json(json!({"ok": true}))
}
async fn h_users_delete(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    if u.id == id { return err(StatusCode::BAD_REQUEST, "cannot delete yourself"); }
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM users WHERE id=?1", params![id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "user not found") } else { ok_json(json!({"ok":true})) }
}

// api keys (admin)
async fn h_keys_list(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id,name,prefix,role,scopes,expires,revoked,created,last_used FROM api_keys ORDER BY created").unwrap();
    let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
        "prefix":r.get::<_,String>(2)?,"role":r.get::<_,String>(3)?,"scopes":r.get::<_,String>(4)?,
        "expires":r.get::<_,i64>(5)?,"revoked":r.get::<_,i64>(6)?==1,"created":r.get::<_,i64>(7)?,"last_used":r.get::<_,Option<i64>>(8)?}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_keys_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    let name = body_str(&body, "name");
    let role = if body_str(&body, "role").is_empty() { "operator".into() } else { body_str(&body, "role") };
    if Role::parse(&role).is_none() { return err(StatusCode::BAD_REQUEST, "bad role"); }
    let scopes = body.get("scopes").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
        .unwrap_or_else(|| "read,write,ack".into());
    let days = clamp(body_i64(&body, "expiry_days", 90), 1, 365);
    let plain = format!("fp_{}", rand_hex(24));
    let id = new_id("key");
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO api_keys(id,name,key_hash,prefix,role,scopes,expires,created) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![id, name, sha256_hex(&plain), &plain[..11], role, scopes, now() + days * 86400, now()]);
    }
    log_event(&app, "api_key_created", &u.username, &format!("api key {name}"), json!({}));
    ok_json(json!({"id":id,"name":name,"api_key":plain,"note":"shown once; store it now","expires":now()+days*86400}))
}
async fn h_keys_revoke(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE api_keys SET revoked=1 WHERE id=?1", params![id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "key not found") } else { ok_json(json!({"ok":true})) }
}

// secrets (admin write, list metadata only)
async fn h_secrets_list(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id,name,kind,key_version,created,updated FROM secrets ORDER BY created").unwrap();
    let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
        "kind":r.get::<_,String>(2)?,"key_version":r.get::<_,i64>(3)?,"created":r.get::<_,i64>(4)?,"updated":r.get::<_,i64>(5)?}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>(), "note":"values never returned"}))
}
async fn h_secrets_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    let name = body_str(&body, "name");
    let kind = if body_str(&body, "kind").is_empty() { "generic".into() } else { body_str(&body, "kind") };
    let value = body.get("value").map(|v| if v.is_string() { v.as_str().unwrap().to_string() } else { v.to_string() }).unwrap_or_default();
    if name.is_empty() || value.is_empty() { return err(StatusCode::BAD_REQUEST, "name and value required"); }
    let id = new_id("secret");
    let key = *app.key.lock().unwrap();
    let kv = *app.key_version.lock().unwrap();
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO secrets(id,name,kind,ciphertext,key_version,created,updated) VALUES(?1,?2,?3,?4,?5,?6,?6)",
            params![id, name, kind, encrypt_secret(&key, &value), kv, now()]);
    }
    log_event(&app, "secret_created", &u.username, &format!("secret {name} ({kind})"), json!({"secret_id": id}));
    ok_json(json!({"id":id,"name":name,"kind":kind}))
}
async fn h_secrets_delete(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM secrets WHERE id=?1", params![id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "secret not found") } else { ok_json(json!({"ok":true})) }
}

// devices
fn device_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"host":r.get::<_,String>(2)?,
        "device_type":r.get::<_,Option<String>>(3)?.unwrap_or_default(),
        "type_confidence":r.get::<_,Option<f64>>(4)?.unwrap_or(0.0),
        "site":r.get::<_,Option<String>>(5)?.unwrap_or_default(),
        "groups":serde_json::from_str::<Value>(&r.get::<_,Option<String>>(6)?.unwrap_or_else(||"[]".into())).unwrap_or(json!([])),
        "tags":serde_json::from_str::<Value>(&r.get::<_,Option<String>>(7)?.unwrap_or_else(||"[]".into())).unwrap_or(json!([])),
        "snmp_version":r.get::<_,Option<String>>(8)?.unwrap_or_default(),
        "snmp_optin":r.get::<_,i64>(9)?==1,
        "secret_id":r.get::<_,Option<String>>(10)?.unwrap_or_default(),
        "notes":r.get::<_,Option<String>>(11)?.unwrap_or_default(),
        "created":r.get::<_,i64>(12)?,"updated":r.get::<_,i64>(13)?,
        "snmp_username":r.get::<_,Option<String>>(14)?.unwrap_or_default(),
        "snmp_auth_protocol":r.get::<_,Option<String>>(15)?.unwrap_or_default(),
        "snmp_priv_protocol":r.get::<_,Option<String>>(16)?.unwrap_or_default(),
        "snmp_context":r.get::<_,Option<String>>(17)?.unwrap_or_default(),
        "snmp_engine_id":r.get::<_,Option<String>>(18)?.unwrap_or_default(),
        "snmp_engine_boots":r.get::<_,Option<i64>>(19)?.unwrap_or(0),
        "snmp_engine_time":r.get::<_,Option<i64>>(20)?.unwrap_or(0)}))
}
const DEVICE_COLS: &str = "id,name,host,device_type,type_confidence,site,groups_json,tags_json,snmp_version,snmp_optin,secret_id,notes,created,updated,snmp_username,snmp_auth_protocol,snmp_priv_protocol,snmp_context,snmp_engine_id,snmp_engine_boots,snmp_engine_time";
async fn h_devices_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(&format!("SELECT {DEVICE_COLS} FROM devices ORDER BY name LIMIT ?1 OFFSET ?2")).unwrap();
    let rows = stmt.query_map(params![limit, offset], device_json).unwrap();
    let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0)).unwrap_or(0);
    ok_json(json!({"items": items, "total": total}))
}
fn canon_auth(body: &Value) -> String {
    snmp3::AuthProto::parse(&body_str(body, "snmp_auth_protocol"))
        .map(|a| if a == snmp3::AuthProto::None { String::new() } else { a.name().to_string() })
        .unwrap_or_default()
}
fn canon_priv(body: &Value) -> String {
    snmp3::PrivProto::parse(&body_str(body, "snmp_priv_protocol"))
        .map(|p| if p == snmp3::PrivProto::None { String::new() } else { p.name().to_string() })
        .unwrap_or_default()
}
fn validate_device(body: &Value) -> Result<(), String> {
    if body_str(body, "name").is_empty() { return Err("name required".into()); }
    if body_str(body, "host").is_empty() { return Err("host required".into()); }
    let v = body_str(body, "snmp_version");
    if !v.is_empty() && v != "v2c" && v != "v3" { return Err("snmp_version must be v2c|v3".into()); }
    let auth_name = body_str(body, "snmp_auth_protocol");
    let auth = snmp3::AuthProto::parse(&auth_name)
        .ok_or("snmp_auth_protocol must be md5|sha1|sha224|sha256|sha384|sha512|none")?;
    let priv_name = body_str(body, "snmp_priv_protocol");
    let priv_proto = snmp3::PrivProto::parse(&priv_name)
        .ok_or("snmp_priv_protocol must be des|aes128|aes192|aes256|aes192-blumenthal|aes256-blumenthal|none")?;
    if priv_proto != snmp3::PrivProto::None && auth == snmp3::AuthProto::None {
        return Err("snmp priv requires auth (authPriv)".into());
    }
    if v == "v3" {
        let user = body_str(body, "snmp_username");
        if user.is_empty() || user.len() > 32 {
            return Err("snmp_username required for v3 (1-32 chars)".into());
        }
    }
    if body_str(body, "snmp_context").len() > 64 {
        return Err("snmp_context too long (max 64)".into());
    }
    Ok(())
}
async fn h_devices_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    if let Some(idem) = headers.get("idempotency-key").and_then(|v| v.to_str().ok()) {
        let conn = app.db.lock().unwrap();
        if let Ok(Some(prev)) = conn.query_row("SELECT response_json FROM idempotency WHERE key=?1", params![idem], |r| r.get::<_, String>(0)).optional() {
            return ok_json(serde_json::from_str(&prev).unwrap_or(json!({})));
        }
    }
    if let Err(m) = validate_device(&body) { return err(StatusCode::BAD_REQUEST, &m); }
    let id = new_id("dev");
    let dtype = if body_str(&body, "device_type").is_empty() { "unknown".into() } else { body_str(&body, "device_type") };
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO devices(id,name,host,device_type,type_confidence,site,groups_json,tags_json,snmp_version,snmp_optin,secret_id,notes,created,updated,snmp_username,snmp_auth_protocol,snmp_priv_protocol,snmp_context)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13,?14,?15,?16,?17)",
            params![id, body_str(&body,"name"), body_str(&body,"host"), dtype,
                body.get("type_confidence").and_then(|v| v.as_f64()).unwrap_or(0.0),
                body_str(&body,"site"),
                body.get("groups").map(|v| v.to_string()).unwrap_or_else(||"[]".into()),
                body.get("tags").map(|v| v.to_string()).unwrap_or_else(||"[]".into()),
                body_str(&body,"snmp_version"),
                body.get("snmp_optin").and_then(|v| v.as_bool()).unwrap_or(false) as i64,
                body_str(&body,"secret_id"), body_str(&body,"notes"), now(),
                body_str(&body,"snmp_username"), canon_auth(&body), canon_priv(&body),
                body_str(&body,"snmp_context")]);
        if let Some(idem) = headers.get("idempotency-key").and_then(|v| v.to_str().ok()) {
            let _ = conn.execute("INSERT OR IGNORE INTO idempotency(key,response_json,created) VALUES(?1,?2,?3)",
                params![idem, json!({"id": id}).to_string(), now()]);
        }
    }
    log_event(&app, "device_created", &u.username, &format!("device {}", body_str(&body, "name")), json!({"device_id": id}));
    ok_json(json!({"id": id}))
}
async fn h_device_get(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let conn = app.db.lock().unwrap();
    let dev = conn.query_row(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id=?1"), params![id], device_json)
        .optional().ok().flatten();
    match dev {
        Some(mut d) => {
            let mut stmt = conn.prepare("SELECT if_index,name,admin_status,oper_status,speed_bps,in_bps,out_bps,in_errors,out_errors,updated FROM interfaces WHERE device_id=?1 ORDER BY if_index").unwrap();
            let rows = stmt.query_map(params![id], |r| Ok(json!({"if_index":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,
                "admin_status":r.get::<_,String>(2)?,"oper_status":r.get::<_,String>(3)?,"speed_bps":r.get::<_,f64>(4)?,
                "in_bps":r.get::<_,Option<f64>>(5)?,"out_bps":r.get::<_,Option<f64>>(6)?,
                "in_errors":r.get::<_,f64>(7)?,"out_errors":r.get::<_,f64>(8)?,"updated":r.get::<_,i64>(9)?}))).unwrap();
            d["interfaces"] = json!(rows.filter_map(|r| r.ok()).collect::<Vec<_>>());
            ok_json(d)
        }
        None => err(StatusCode::NOT_FOUND, "device not found"),
    }
}
async fn h_device_update(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    // validate any snmp fields being changed
    {
        let mut probe = json!({"name":"x","host":"x"});
        for f in ["snmp_version","snmp_username","snmp_auth_protocol","snmp_priv_protocol","snmp_context"] {
            if let Some(v) = body.get(f) { probe[f] = v.clone(); }
        }
        // only enforce username when version explicitly v3 in this update
        if body_str(&probe, "snmp_version") != "v3" {
            probe["snmp_version"] = json!("");
        }
        if let Err(m) = validate_device(&probe) { return err(StatusCode::BAD_REQUEST, &m); }
    }
    let conn = app.db.lock().unwrap();
    for (field, col) in [("name","name"),("host","host"),("device_type","device_type"),("site","site"),
                         ("snmp_version","snmp_version"),("secret_id","secret_id"),("notes","notes"),
                         ("snmp_username","snmp_username"),("snmp_context","snmp_context")] {
        if let Some(v) = body.get(field).and_then(|x| x.as_str()) {
            let _ = conn.execute(&format!("UPDATE devices SET {col}=?1,updated=?2 WHERE id=?3"), params![v, now(), id]);
        }
    }
    if let Some(v) = body.get("snmp_optin").and_then(|x| x.as_bool()) {
        let _ = conn.execute("UPDATE devices SET snmp_optin=?1,updated=?2 WHERE id=?3", params![v as i64, now(), id]);
    }
    if body.get("snmp_auth_protocol").is_some() {
        let _ = conn.execute("UPDATE devices SET snmp_auth_protocol=?1,updated=?2 WHERE id=?3",
            params![canon_auth(&body), now(), id]);
    }
    if body.get("snmp_priv_protocol").is_some() {
        let _ = conn.execute("UPDATE devices SET snmp_priv_protocol=?1,updated=?2 WHERE id=?3",
            params![canon_priv(&body), now(), id]);
    }
    for (field, col) in [("groups","groups_json"),("tags","tags_json")] {
        if let Some(v) = body.get(field) {
            let _ = conn.execute(&format!("UPDATE devices SET {col}=?1,updated=?2 WHERE id=?3"), params![v.to_string(), now(), id]);
        }
    }
    ok_json(json!({"ok": true}))
}
async fn h_device_delete(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let conn = app.db.lock().unwrap();
    let _ = conn.execute("DELETE FROM checks WHERE device_id=?1", params![id]);
    let _ = conn.execute("DELETE FROM interfaces WHERE device_id=?1", params![id]);
    let n = conn.execute("DELETE FROM devices WHERE id=?1", params![id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "device not found") } else { ok_json(json!({"ok":true})) }
}
async fn h_interfaces_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT i.device_id,d.name,i.if_index,i.name,i.admin_status,i.oper_status,i.speed_bps,i.in_bps,i.out_bps,i.in_errors,i.out_errors,i.in_discards,i.out_discards,i.updated
         FROM interfaces i LEFT JOIN devices d ON d.id=i.device_id ORDER BY d.name,i.if_index LIMIT ?1 OFFSET ?2").unwrap();
    let rows = stmt.query_map(params![limit, offset], |r| Ok(json!({
        "device_id":r.get::<_,String>(0)?,"device_name":r.get::<_,Option<String>>(1)?.unwrap_or_default(),
        "if_index":r.get::<_,i64>(2)?,"name":r.get::<_,String>(3)?,"admin_status":r.get::<_,String>(4)?,
        "oper_status":r.get::<_,String>(5)?,"speed_bps":r.get::<_,f64>(6)?,"in_bps":r.get::<_,Option<f64>>(7)?,
        "out_bps":r.get::<_,Option<f64>>(8)?,"in_errors":r.get::<_,f64>(9)?,"out_errors":r.get::<_,f64>(10)?,
        "in_discards":r.get::<_,f64>(11)?,"out_discards":r.get::<_,f64>(12)?,"updated":r.get::<_,i64>(13)?}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}

// checks
fn check_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"id":r.get::<_,String>(0)?,"device_id":r.get::<_,Option<String>>(1)?.unwrap_or_default(),
        "name":r.get::<_,String>(2)?,"kind":r.get::<_,String>(3)?,"target":r.get::<_,String>(4)?,
        "interval_s":r.get::<_,i64>(5)?,"timeout_s":r.get::<_,i64>(6)?,"enabled":r.get::<_,i64>(7)?==1,
        "config":serde_json::from_str::<Value>(&r.get::<_,Option<String>>(8)?.unwrap_or_else(||"{}".into())).unwrap_or(json!({})),
        "depends_on":r.get::<_,Option<String>>(9)?.unwrap_or_default(),
        "last_run":r.get::<_,Option<i64>>(10)?,"last_status":r.get::<_,Option<String>>(11)?,
        "last_value":r.get::<_,Option<f64>>(12)?,"last_message":r.get::<_,Option<String>>(13)?}))
}
const CHECK_COLS: &str = "id,device_id,name,kind,target,interval_s,timeout_s,enabled,config_json,depends_on,last_run,last_status,last_value,last_message";
const CHECK_KINDS: &[&str] = &["icmp","tcp","http","dns","tls","snmp","push","docker","ssh_banner"];
fn validate_check(body: &Value) -> Result<(), String> {
    let kind = body_str(body, "kind");
    if !CHECK_KINDS.contains(&kind.as_str()) { return Err(format!("kind must be one of {CHECK_KINDS:?}")); }
    if body_str(body, "name").is_empty() { return Err("name required".into()); }
    if kind != "push" && body_str(body, "target").is_empty() { return Err("target required".into()); }
    let interval = body_i64(body, "interval_s", 60);
    let min_interval = if kind == "icmp" { 5 } else { 20 };
    if interval < min_interval || interval > 86400 { return Err(format!("interval_s must be {min_interval}..86400")); }
    let timeout = body_i64(body, "timeout_s", 5);
    if !(1..=30).contains(&timeout) || timeout >= interval { return Err("timeout_s must be 1..30 and < interval".into()); }
    if kind == "http" {
        let cfg = body.get("config").cloned().unwrap_or(json!({}));
        let method = cfg.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_ascii_uppercase();
        if method != "GET" && method != "HEAD" {
            return Err("http checks are GET/HEAD only (read-only invariant)".into());
        }
        parse_url(&body_str(body, "target"))?;
    }
    Ok(())
}
fn dependency_cycle(app: &Shared, check_id: &str, depends_on: &str) -> bool {
    // walk depends_on chain; cycle if we revisit check_id
    let mut cur = depends_on.to_string();
    let mut seen = HashSet::new();
    while !cur.is_empty() {
        if cur == check_id { return true; }
        if !seen.insert(cur.clone()) { return true; }
        let conn = app.db.lock().unwrap();
        cur = conn.query_row("SELECT depends_on FROM checks WHERE id=?1", params![cur],
            |r| r.get::<_, Option<String>>(0)).optional().ok().flatten().flatten().unwrap_or_default();
    }
    false
}
async fn h_checks_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(&format!("SELECT {CHECK_COLS} FROM checks ORDER BY name LIMIT ?1 OFFSET ?2")).unwrap();
    let rows = stmt.query_map(params![limit, offset], check_json).unwrap();
    let items: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM checks", [], |r| r.get(0)).unwrap_or(0);
    ok_json(json!({"items": items, "total": total}))
}
async fn h_checks_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    if let Err(m) = validate_check(&body) { return err(StatusCode::BAD_REQUEST, &m); }
    let id = new_id("check");
    let depends_on = body_str(&body, "depends_on");
    if dependency_cycle(&app, &id, &depends_on) { return err(StatusCode::BAD_REQUEST, "dependency cycle"); }
    {
        let conn = app.db.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO checks(id,device_id,name,kind,target,interval_s,timeout_s,enabled,config_json,depends_on,next_run,created,updated)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,?11)",
            params![id, body_str(&body,"device_id"), body_str(&body,"name"), body_str(&body,"kind"),
                body_str(&body,"target"), body_i64(&body,"interval_s",60), body_i64(&body,"timeout_s",5),
                body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) as i64,
                body.get("config").map(|v| v.to_string()).unwrap_or_else(||"{}".into()),
                depends_on, now()]);
        let _ = conn.execute("INSERT OR IGNORE INTO alerts(id,check_id,state,since,updated) VALUES(?1,?2,'UNKNOWN',?3,?3)",
            params![new_id("alert"), id, now()]);
    }
    let mut resp = json!({"id": id});
    if body_str(&body, "kind") == "push" {
        let token = format!("hb_{}", rand_hex(24));
        let conn = app.db.lock().unwrap();
        let _ = conn.execute("INSERT INTO heartbeats(check_id,token_hash,expires) VALUES(?1,?2,?3)",
            params![id, sha256_hex(&token), now() + 90 * 86400]);
        resp["heartbeat_token"] = json!(token);
        resp["heartbeat_url"] = json!(format!("/api/heartbeat/{id}"));
        resp["note"] = json!("token shown once; POST with X-Heartbeat-Token header");
    }
    log_event(&app, "check_created", &u.username, &format!("check {}", body_str(&body, "name")), json!({"check_id": id}));
    ok_json(resp)
}
async fn h_check_update(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    // merge with existing for validation
    let existing = {
        let conn = app.db.lock().unwrap();
        conn.query_row(&format!("SELECT {CHECK_COLS} FROM checks WHERE id=?1"), params![id], check_json)
            .optional().ok().flatten()
    };
    let existing = match existing { Some(e) => e, None => return err(StatusCode::NOT_FOUND, "check not found") };
    let mut merged = existing.clone();
    if let (Some(m), Some(b)) = (merged.as_object_mut(), body.as_object()) {
        for (k, v) in b { m.insert(k.clone(), v.clone()); }
    }
    if let Err(m) = validate_check(&merged) { return err(StatusCode::BAD_REQUEST, &m); }
    if dependency_cycle(&app, &id, &body_str(&merged, "depends_on")) {
        return err(StatusCode::BAD_REQUEST, "dependency cycle");
    }
    let conn = app.db.lock().unwrap();
    let _ = conn.execute(
        "UPDATE checks SET device_id=?1,name=?2,kind=?3,target=?4,interval_s=?5,timeout_s=?6,enabled=?7,config_json=?8,depends_on=?9,updated=?10 WHERE id=?11",
        params![body_str(&merged,"device_id"), body_str(&merged,"name"), body_str(&merged,"kind"),
            body_str(&merged,"target"), body_i64(&merged,"interval_s",60), body_i64(&merged,"timeout_s",5),
            merged.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) as i64,
            merged.get("config").map(|v| v.to_string()).unwrap_or_else(||"{}".into()),
            body_str(&merged,"depends_on"), now(), id]);
    ok_json(json!({"ok": true}))
}
async fn h_check_delete(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let conn = app.db.lock().unwrap();
    let _ = conn.execute("DELETE FROM alerts WHERE check_id=?1", params![id]);
    let _ = conn.execute("DELETE FROM heartbeats WHERE check_id=?1", params![id]);
    let n = conn.execute("DELETE FROM checks WHERE id=?1", params![id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "check not found") } else { ok_json(json!({"ok":true})) }
}
async fn h_check_run(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let chk = match load_check(&app, &id) { Some(c) => c, None => return err(StatusCode::NOT_FOUND, "check not found") };
    let app2 = app.clone();
    let chk2 = chk.clone();
    let outcome = tokio::task::spawn_blocking(move || run_check_blocking(&app2, &chk2)).await
        .unwrap_or_else(|e| CheckOutcome::unknown(e.to_string()));
    record_outcome(&app, &chk, &outcome);
    ok_json(json!({"check_id": id, "status": outcome.status, "value": outcome.value,
        "message": outcome.message, "latency_ms": outcome.latency_ms}))
}
async fn h_heartbeat(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let token = headers.get("x-heartbeat-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    if !rate_limit(&app, &format!("hb:{id}"), 60, 60) {
        return err(StatusCode::TOO_MANY_REQUESTS, "heartbeat rate limit");
    }
    let conn = app.db.lock().unwrap();
    let row: Option<(String, i64)> = conn.query_row("SELECT token_hash,expires FROM heartbeats WHERE check_id=?1",
        params![id], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten();
    match row {
        Some((h, exp)) if h == sha256_hex(&token) && exp > now() => {
            let _ = conn.execute("UPDATE heartbeats SET last_seen=?1 WHERE check_id=?2", params![now(), id]);
            drop(conn);
            if let Some(chk) = load_check(&app, &id) {
                record_outcome(&app, &chk, &CheckOutcome::ok(1.0, "heartbeat received".into(), 0.0));
            }
            ok_json(json!({"ok": true}))
        }
        _ => err(StatusCode::UNAUTHORIZED, "invalid or expired heartbeat token"),
    }
}
async fn h_heartbeat_rotate(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let token = format!("hb_{}", rand_hex(24));
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE heartbeats SET token_hash=?1,expires=?2 WHERE check_id=?3",
        params![sha256_hex(&token), now() + 90 * 86400, id]).unwrap_or(0);
    if n == 0 { err(StatusCode::NOT_FOUND, "heartbeat check not found") }
    else { ok_json(json!({"heartbeat_token": token, "note": "shown once"})) }
}

// alerts / events / metrics / dashboard
async fn h_alerts_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT a.id,a.check_id,c.name,c.device_id,a.state,a.since,a.ack_until,a.ack_by,a.silence_until,a.suppressed,c.last_message
         FROM alerts a JOIN checks c ON c.id=a.check_id ORDER BY CASE a.state WHEN 'PROBLEM' THEN 0 WHEN 'UNKNOWN' THEN 1 ELSE 2 END, a.since DESC LIMIT ?1 OFFSET ?2").unwrap();
    let t = now();
    let rows = stmt.query_map(params![limit, offset], |r| {
        let ack_until = r.get::<_, Option<i64>>(6)?;
        let silence_until = r.get::<_, Option<i64>>(8)?;
        Ok(json!({"id":r.get::<_,String>(0)?,"check_id":r.get::<_,String>(1)?,"check_name":r.get::<_,String>(2)?,
            "device_id":r.get::<_,Option<String>>(3)?.unwrap_or_default(),"state":r.get::<_,String>(4)?,
            "since":r.get::<_,Option<i64>>(5)?,"ack_until":ack_until,"ack_by":r.get::<_,Option<String>>(7)?,
            "silence_until":silence_until,"suppressed":r.get::<_,i64>(9)?==1,
            "message":r.get::<_,Option<String>>(10)?.unwrap_or_default(),
            "overlays":{"acked":ack_until.map(|x| x>t).unwrap_or(false),
                        "silenced":silence_until.map(|x| x>t).unwrap_or(false)}}))
    }).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_alert_ack(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "ack") { Ok(u) => u, Err(e) => return e };
    let mins = clamp(body_i64(&body, "minutes", 60), 5, 7 * 24 * 60);
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE alerts SET ack_until=?1,ack_by=?2,updated=?3 WHERE id=?4 OR check_id=?4",
        params![now() + mins * 60, u.username, now(), id]).unwrap_or(0);
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "alert not found"); }
    log_event(&app, "alert_ack", &u.username, &format!("ack {id} for {mins}m"), json!({}));
    ok_json(json!({"ok": true, "ack_until": now() + mins * 60}))
}
async fn h_alert_silence(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "ack") { Ok(u) => u, Err(e) => return e };
    let mins = clamp(body_i64(&body, "minutes", 60), 5, 7 * 24 * 60);
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE alerts SET silence_until=?1,updated=?2 WHERE id=?3 OR check_id=?3",
        params![now() + mins * 60, now(), id]).unwrap_or(0);
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "alert not found"); }
    log_event(&app, "alert_silence", &u.username, &format!("silence {id} for {mins}m"), json!({}));
    ok_json(json!({"ok": true, "silence_until": now() + mins * 60}))
}
async fn h_events_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let kind = q.kind.clone().unwrap_or_default();
    let device_id = q.device_id.clone().unwrap_or_default();
    let mut stmt = conn.prepare(
        "SELECT seq,ts,kind,source,message,correlation_id,device_id,source_ip,truncated,data_json FROM events
         WHERE (?1='' OR kind=?1) AND (?2='' OR device_id=?2)
         ORDER BY seq DESC LIMIT ?3 OFFSET ?4").unwrap();
    let rows = stmt.query_map(params![kind, device_id, limit, offset], |r| Ok(json!({"seq":r.get::<_,i64>(0)?,"ts":r.get::<_,i64>(1)?,
        "kind":r.get::<_,String>(2)?,"source":r.get::<_,String>(3)?,"message":r.get::<_,String>(4)?,
        "correlation_id":r.get::<_,String>(5)?,"device_id":r.get::<_,Option<String>>(6)?,
        "source_ip":r.get::<_,Option<String>>(7)?.unwrap_or_default(),
        "truncated":r.get::<_,Option<i64>>(8)?.unwrap_or(0)==1,
        "data":serde_json::from_str::<Value>(&r.get::<_,Option<String>>(9)?.unwrap_or_default()).unwrap_or(json!({}))}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_events_stream(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let mut rx = app.events_tx.subscribe();
    let stream = async_stream::stream! {
        yield Ok::<_, std::convert::Infallible>(format!("data: {}\n\n", json!({"kind":"connected","ts":now()})));
        loop {
            match rx.recv().await {
                Ok(msg) => yield Ok(format!("data: {msg}\n\n")),
                Err(_) => break,
            }
        }
    };
    // axum 0.7 SSE via body stream
    let body = axum::body::Body::from_stream(stream.map(|r: Result<String, std::convert::Infallible>| {
        r.map(|s| axum::body::Bytes::from(s))
    }));
    Response::builder().header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache").body(body).unwrap()
}
use futures_util::StreamExt as _;

#[derive(Deserialize)]
struct MetricQ { check_id: Option<String>, metric: Option<String>, from: Option<i64>, to: Option<i64>, step: Option<i64> }
async fn h_metrics_query(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<MetricQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let to = q.to.unwrap_or_else(now);
    let from = q.from.unwrap_or(to - 3600);
    if to - from > 730 * 86400 { return err(StatusCode::BAD_REQUEST, "range max 730d"); }
    let step = clamp(q.step.unwrap_or(60), 10, 86400);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT (ts/?1)*?1 AS bucket, AVG(value), MIN(value), MAX(value), COUNT(*) FROM metrics
         WHERE ts>=?2 AND ts<=?3 AND (?4='' OR check_id=?4) AND (?5='' OR metric=?5)
         GROUP BY bucket ORDER BY bucket LIMIT 5000").unwrap();
    let rows = stmt.query_map(params![step, from, to, q.check_id.clone().unwrap_or_default(), q.metric.clone().unwrap_or_default()],
        |r| Ok(json!({"ts":r.get::<_,i64>(0)?,"avg":r.get::<_,f64>(1)?,"min":r.get::<_,f64>(2)?,"max":r.get::<_,f64>(3)?,"count":r.get::<_,i64>(4)?}))).unwrap();
    ok_json(json!({"points": rows.filter_map(|r| r.ok()).collect::<Vec<_>>(), "step": step}))
}
async fn h_dashboard(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let conn = app.db.lock().unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let devices = count("SELECT COUNT(*) FROM devices");
    let checks = count("SELECT COUNT(*) FROM checks WHERE enabled=1");
    let ok = count("SELECT COUNT(*) FROM alerts WHERE state='OK'");
    let problem = count("SELECT COUNT(*) FROM alerts WHERE state='PROBLEM'")
        + count("SELECT COUNT(*) FROM event_alerts WHERE state='PROBLEM'");
    let unknown = count("SELECT COUNT(*) FROM alerts WHERE state='UNKNOWN'");
    let if_up = count("SELECT COUNT(*) FROM interfaces WHERE oper_status='up'");
    let if_down = count("SELECT COUNT(*) FROM interfaces WHERE oper_status='down' AND admin_status='up'");
    let avg_lat: f64 = conn.query_row("SELECT COALESCE(AVG(latency_ms),0) FROM results WHERE ts>?1", params![now() - 3600], |r| r.get(0)).unwrap_or(0.0);
    // uptime % last 24h from results
    let (tot, okc): (i64, i64) = conn.query_row(
        "SELECT COUNT(*), SUM(CASE WHEN status='OK' THEN 1 ELSE 0 END) FROM results WHERE ts>?1",
        params![now() - 86400], |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0)))).unwrap_or((0, 0));
    ok_json(json!({"devices":devices,"checks":checks,"ok":ok,"problem":problem,"unknown":unknown,
        "interfaces_up":if_up,"interfaces_down":if_down,"avg_latency_ms":avg_lat,
        "uptime_pct_24h": if tot>0 { okc as f64*100.0/tot as f64 } else { 100.0 },
        "scheduler_heartbeat_age_s": now() - *app.sched_heartbeat.lock().unwrap()}))
}
async fn h_deliveries(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare("SELECT id,channel_id,status,attempts,next_attempt,last_error,created FROM deliveries ORDER BY created DESC LIMIT ?1 OFFSET ?2").unwrap();
    let rows = stmt.query_map(params![limit, offset], |r| Ok(json!({"id":r.get::<_,String>(0)?,"channel_id":r.get::<_,String>(1)?,
        "status":r.get::<_,String>(2)?,"attempts":r.get::<_,i64>(3)?,"next_attempt":r.get::<_,Option<i64>>(4)?,
        "last_error":r.get::<_,Option<String>>(5)?,"created":r.get::<_,i64>(6)?}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}

// generic entity CRUD factory via kind in path
const ENTITY_KINDS: &[&str] = &["templates", "notifications", "maintenance", "status_pages", "topology_edges"];
fn mask_entity(kind: &str, mut v: Value) -> Value {
    if kind == "notifications" {
        if let Some(url) = v.get("url").and_then(|x| x.as_str()) {
            let masked = if url.len() > 24 { format!("{}…", &url[..24]) } else { "…".into() };
            v["url"] = json!(masked);
        }
        if v.get("secret_id").is_some() { v["secret_id"] = json!(v["secret_id"]); }
    }
    v
}
async fn h_entities_list(State(app): State<Shared>, headers: HeaderMap, Path(kind): Path<String>) -> Response {
    if !ENTITY_KINDS.contains(&kind.as_str()) { return err(StatusCode::NOT_FOUND, "unknown entity kind"); }
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let items: Vec<Value> = entity_list(&app, &kind).into_iter().map(|v| mask_entity(&kind, v)).collect();
    ok_json(json!({"items": items}))
}
async fn h_entities_create(State(app): State<Shared>, headers: HeaderMap, Path(kind): Path<String>, Json(body): Json<Value>) -> Response {
    if !ENTITY_KINDS.contains(&kind.as_str()) { return err(StatusCode::NOT_FOUND, "unknown entity kind"); }
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    let name = body_str(&body, "name");
    if name.is_empty() { return err(StatusCode::BAD_REQUEST, "name required"); }
    let mut data = body.clone();
    if kind == "status_pages" && data.get("slug").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        data["slug"] = json!(format!("{}-{}", name.to_ascii_lowercase().replace(' ', "-"), &rand_hex(6)));
    }
    if kind == "maintenance" {
        // accept start_utc/end_utc epoch, or start/end ISO-ish epoch
        let s = data.get("start_utc").and_then(|v| v.as_i64()).unwrap_or_else(now);
        let e = data.get("end_utc").and_then(|v| v.as_i64()).unwrap_or(s + 3600);
        if e <= s { return err(StatusCode::BAD_REQUEST, "maintenance end must be after start"); }
        data["start_utc"] = json!(s); data["end_utc"] = json!(e);
        if data.get("timezone").is_none() { data["timezone"] = json!("UTC"); }
    }
    if kind == "topology_edges" {
        if body_str(&body, "from_device").is_empty() || body_str(&body, "to_device").is_empty() {
            return err(StatusCode::BAD_REQUEST, "from_device and to_device required");
        }
    }
    let id = new_id(match kind.as_str() {
        "templates" => "tpl", "notifications" => "chan", "maintenance" => "maint",
        "status_pages" => "status", _ => "edge",
    });
    entity_put(&app, &kind, &id, &name, &data);
    log_event(&app, "entity_created", &u.username, &format!("{kind} {name}"), json!({"id": id}));
    let mut resp = json!({"id": id, "name": name});
    if kind == "status_pages" { resp["slug"] = data["slug"].clone(); }
    ok_json(resp)
}
async fn h_entities_update(State(app): State<Shared>, headers: HeaderMap, Path((kind, id)): Path<(String, String)>, Json(body): Json<Value>) -> Response {
    if !ENTITY_KINDS.contains(&kind.as_str()) { return err(StatusCode::NOT_FOUND, "unknown entity kind"); }
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let existing = match entity_get(&app, &kind, &id) { Some(e) => e, None => return err(StatusCode::NOT_FOUND, "not found") };
    let mut merged = existing;
    if let (Some(m), Some(b)) = (merged.as_object_mut(), body.as_object()) {
        for (k, v) in b { if k != "id" { m.insert(k.clone(), v.clone()); } }
    }
    let name = merged.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    entity_put(&app, &kind, &id, &name, &merged);
    ok_json(json!({"ok": true}))
}
async fn h_entities_delete(State(app): State<Shared>, headers: HeaderMap, Path((kind, id)): Path<(String, String)>) -> Response {
    if !ENTITY_KINDS.contains(&kind.as_str()) { return err(StatusCode::NOT_FOUND, "unknown entity kind"); }
    if let Err(e) = require(&app, &headers, "write") { return e; }
    if entity_delete(&app, &kind, &id) { ok_json(json!({"ok":true})) } else { err(StatusCode::NOT_FOUND, "not found") }
}
async fn h_template_apply(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    let tpl = match entity_get(&app, "templates", &id) { Some(t) => t, None => return err(StatusCode::NOT_FOUND, "template not found") };
    let device_id = body_str(&body, "device_id");
    let host: String = {
        let conn = app.db.lock().unwrap();
        conn.query_row("SELECT host FROM devices WHERE id=?1", params![device_id], |r| r.get(0))
            .optional().ok().flatten().unwrap_or_default()
    };
    if host.is_empty() { return err(StatusCode::NOT_FOUND, "device not found"); }
    let mut created = Vec::new();
    if let Some(checks) = tpl.get("checks").and_then(|v| v.as_array()) {
        for c in checks {
            let mut cbody = c.clone();
            cbody["device_id"] = json!(device_id);
            if body_str(&cbody, "target").is_empty() || body_str(&cbody, "target") == "{host}" {
                cbody["target"] = json!(host);
            } else {
                let t = body_str(&cbody, "target").replace("{host}", &host);
                cbody["target"] = json!(t);
            }
            if validate_check(&cbody).is_err() { continue; }
            let cid = new_id("check");
            let conn = app.db.lock().unwrap();
            let _ = conn.execute(
                "INSERT INTO checks(id,device_id,name,kind,target,interval_s,timeout_s,enabled,config_json,depends_on,next_run,created,updated)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,1,?8,'',?9,?9,?9)",
                params![cid, device_id, body_str(&cbody,"name"), body_str(&cbody,"kind"), body_str(&cbody,"target"),
                    body_i64(&cbody,"interval_s",60), body_i64(&cbody,"timeout_s",5),
                    cbody.get("config").map(|v| v.to_string()).unwrap_or_else(||"{}".into()), now()]);
            let _ = conn.execute("INSERT OR IGNORE INTO alerts(id,check_id,state,since,updated) VALUES(?1,?2,'UNKNOWN',?3,?3)",
                params![new_id("alert"), cid, now()]);
            created.push(cid);
        }
    }
    log_event(&app, "template_applied", &u.username, &format!("template {id} -> device {device_id}: {} checks", created.len()), json!({}));
    ok_json(json!({"created_check_ids": created}))
}
async fn h_notification_test(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let ch = match entity_get(&app, "notifications", &id) { Some(c) => c, None => return err(StatusCode::NOT_FOUND, "channel not found") };
    let payload = json!({"text":"[ForgeProbe] test notification","check_name":"test","ts":now()});
    let app2 = app.clone();
    let result = tokio::task::spawn_blocking(move || deliver_one(&app2, &ch, &payload)).await
        .unwrap_or_else(|e| Err(e.to_string()));
    match result {
        Ok(()) => ok_json(json!({"ok": true, "delivered": true})),
        Err(e) => err(StatusCode::BAD_GATEWAY, &e),
    }
}

// discovery (default-deny)
fn parse_cidr(s: &str) -> Option<(u32, u32)> {
    let (ip, bits) = s.split_once('/')?;
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    let bits: u32 = bits.parse().ok()?;
    if bits > 32 { return None; }
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((u32::from(addr) & mask, mask))
}
fn cidr_contains(outer: &str, inner: &str) -> bool {
    match (parse_cidr(outer), parse_cidr(inner)) {
        (Some((onet, omask)), Some((inet, imask))) => {
            imask & omask == omask && inet & omask == onet
        }
        _ => false,
    }
}
fn cidr_hosts(cidr: &str, exclude: &[String]) -> Vec<String> {
    let (net, mask) = match parse_cidr(cidr) { Some(x) => x, None => return vec![] };
    let count = (!mask).saturating_add(1).min(1026);
    let mut out = Vec::new();
    for i in 0..count {
        let ip = std::net::Ipv4Addr::from(net + i);
        if count > 2 && (i == 0 || i == count - 1) { continue; } // skip network/broadcast
        let s = ip.to_string();
        if exclude.iter().any(|e| cidr_contains(e, &format!("{s}/32")) || e == &s) { continue; }
        out.push(s);
        if out.len() >= 1024 { break; }
    }
    out
}
fn discovery_allowlist(app: &Shared) -> Vec<String> {
    let conn = app.db.lock().unwrap();
    setting_get(&conn, "discovery_allowlist")
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
}
async fn h_discovery_dry_run(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    let cidr = body_str(&body, "cidr");
    if parse_cidr(&cidr).is_none() { return err(StatusCode::BAD_REQUEST, "cidr must be IPv4 CIDR e.g. 192.168.1.0/24"); }
    let allow = discovery_allowlist(&app);
    if allow.is_empty() || !allow.iter().any(|a| cidr_contains(a, &cidr)) {
        return err(StatusCode::FORBIDDEN,
            "discovery default-deny: CIDR not in allowlist (Admin sets it in Settings > discovery_allowlist)");
    }
    let exclude: Vec<String> = body.get("exclude").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let hosts = cidr_hosts(&cidr, &exclude);
    let ports: Vec<i64> = body.get("ports").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_else(|| vec![22, 80, 443]);
    ok_json(json!({"cidr": cidr, "target_count": hosts.len(), "targets_preview": hosts.iter().take(20).collect::<Vec<_>>(),
        "probes": {"tcp_ports": ports, "icmp": body.get("icmp").and_then(|v| v.as_bool()).unwrap_or(true),
                   "snmp": body.get("snmp_secret_id").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false),
                   "snmp_version": if body_str(&body,"snmp_version").is_empty() { "v2c".to_string() } else { body_str(&body,"snmp_version") },
                   "snmp_username": body_str(&body,"snmp_username"),
                   "snmp_auth_protocol": canon_auth(&body),
                   "snmp_priv_protocol": canon_priv(&body)},
        "credential_ids": [body_str(&body, "snmp_secret_id")],
        "note": "dry-run only; POST /api/discovery/jobs with confirm=true to run"}))
}
async fn h_discovery_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    if body.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
        return err(StatusCode::BAD_REQUEST, "confirm=true required after dry-run preview");
    }
    let cidr = body_str(&body, "cidr");
    let allow = discovery_allowlist(&app);
    if allow.is_empty() || !allow.iter().any(|a| cidr_contains(a, &cidr)) {
        return err(StatusCode::FORBIDDEN, "discovery default-deny: CIDR not in allowlist");
    }
    let exclude: Vec<String> = body.get("exclude").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let hosts = cidr_hosts(&cidr, &exclude);
    if hosts.len() > 1024 { return err(StatusCode::BAD_REQUEST, "max 1024 targets per job"); }
    let ports: Vec<u16> = body.get("ports").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64().map(|p| p as u16)).collect()).unwrap_or_else(|| vec![22, 80, 443]);
    let snmp_secret = body_str(&body, "snmp_secret_id");
    let snmp_version = if body_str(&body,"snmp_version").is_empty() { "v2c".to_string() } else { body_str(&body,"snmp_version") };
    if snmp_version != "v2c" && snmp_version != "v3" {
        return err(StatusCode::BAD_REQUEST, "snmp_version must be v2c|v3");
    }
    let snmp_cfg_body = json!({"snmp_username": body_str(&body,"snmp_username"),
        "snmp_auth_protocol": canon_auth(&body), "snmp_priv_protocol": canon_priv(&body),
        "snmp_context": body_str(&body,"snmp_context")});
    if snmp_version == "v3" && !snmp_secret.is_empty() {
        // validate config shape early (passwords checked at probe time)
        let probe = json!({"name":"x","host":"x","snmp_version":"v3",
            "snmp_username": body_str(&body,"snmp_username"),
            "snmp_auth_protocol": body_str(&body,"snmp_auth_protocol"),
            "snmp_priv_protocol": body_str(&body,"snmp_priv_protocol"),
            "snmp_context": body_str(&body,"snmp_context")});
        if let Err(m) = validate_device(&probe) { return err(StatusCode::BAD_REQUEST, &m); }
    }
    let job_id = new_id("disc");
    let data = json!({"cidr": cidr, "status": "running", "total": hosts.len(), "done": 0,
        "found": [], "started_by": u.username, "credential_ids": [snmp_secret.clone()],
        "snmp_version": snmp_version.clone(), "snmp_config": snmp_cfg_body.clone()});
    entity_put(&app, "discovery_jobs", &job_id, &cidr, &data);
    log_event(&app, "discovery_started", &u.username,
        &format!("discovery {cidr} {} targets credential_ids=[{snmp_secret}]", hosts.len()), json!({"job_id": job_id}));
    let app2 = app.clone();
    let job2 = job_id.clone();
    tokio::spawn(async move {
        let sem = Arc::new(Semaphore::new(32));
        let mut handles = Vec::new();
        for host in hosts {
            if app2.discovery_cancel.lock().unwrap().contains(&job2) { break; }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let app3 = app2.clone();
            let ports2 = ports.clone();
            let secret2 = snmp_secret.clone();
            let version2 = snmp_version.clone();
            let cfg2 = snmp_cfg_body.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                let _p = permit;
                let mut open = Vec::new();
                for port in &ports2 {
                    if TcpStream::connect_timeout(&SocketAddr::new(host.parse().unwrap(), *port), Duration::from_millis(700)).is_ok() {
                        open.push(*port);
                    }
                }
                let icmp_ok = matches!(icmp_check(&host, Duration::from_millis(700)).status.as_str(), "OK");
                let mut snmp_descr = String::new();
                if !secret2.is_empty() {
                    if let Some(s) = get_secret(&app3, &secret2) {
                        // Discovery SNMP is GET sysDescr/sysUpTime only, never walks.
                        let sys_oids = [vec![1,3,6,1,2,1,1,1,0], vec![1,3,6,1,2,1,1,3,0]];
                        let resp = if version2 == "v3" {
                            match v3_config_from_secret(
                                &body_str(&cfg2,"snmp_username"), &body_str(&cfg2,"snmp_auth_protocol"),
                                &body_str(&cfg2,"snmp_priv_protocol"), &body_str(&cfg2,"snmp_context"),
                                Some(&s)) {
                                Ok(cfg) => {
                                    let mut session = snmp3::V3Session::new(cfg, snmp3::EngineState::default());
                                    session.get(&host, 161, &sys_oids, Duration::from_secs(2), 0)
                                        .map_err(|e| e.message())
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            snmp_get(&host, 161, &community_from_secret(&s),
                                &sys_oids, Duration::from_secs(2), 0)
                        };
                        if let Ok(resp) = resp {
                            for (_, v) in resp {
                                if let SnmpValue::Str(s) = v { snmp_descr = s; }
                            }
                        }
                    }
                }
                if open.is_empty() && !icmp_ok && snmp_descr.is_empty() {
                    None
                } else {
                    let (dtype, conf) = guess_device_type(&snmp_descr);
                    Some(json!({"host": host, "open_ports": open, "icmp": icmp_ok,
                        "snmp_descr": snmp_descr.chars().take(120).collect::<String>(),
                        "device_type_guess": dtype, "type_confidence": conf}))
                }
            }));
            tokio::time::sleep(Duration::from_millis(20)).await; // ~50 pps pacing
        }
        let mut found = Vec::new();
        for h in handles {
            if let Ok(Some(v)) = h.await { found.push(v); }
        }
        let cancelled = app2.discovery_cancel.lock().unwrap().remove(&job2);
        if let Some(mut job) = entity_get(&app2, "discovery_jobs", &job2) {
            job["status"] = json!(if cancelled { "cancelled" } else { "completed" });
            job["found"] = json!(found);
            job["done"] = job["total"].clone();
            let name = job["name"].as_str().unwrap_or("").to_string();
            entity_put(&app2, "discovery_jobs", &job2, &name, &job);
        }
        log_event(&app2, "discovery_finished", "system", &format!("discovery job {job2} finished"), json!({}));
    });
    ok_json(json!({"job_id": job_id, "status": "running"}))
}
async fn h_discovery_list(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    ok_json(json!({"items": entity_list(&app, "discovery_jobs")}))
}
async fn h_discovery_get(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    match entity_get(&app, "discovery_jobs", &id) {
        Some(j) => ok_json(j),
        None => err(StatusCode::NOT_FOUND, "job not found"),
    }
}
async fn h_discovery_cancel(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "write") { return e; }
    app.discovery_cancel.lock().unwrap().insert(id.clone());
    ok_json(json!({"ok": true, "cancelling": id}))
}
async fn h_discovery_import(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "write") { Ok(u) => u, Err(e) => return e };
    let job = match entity_get(&app, "discovery_jobs", &id) { Some(j) => j, None => return err(StatusCode::NOT_FOUND, "job not found") };
    let selected: Vec<String> = body.get("hosts").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let mut created = Vec::new();
    if let Some(found) = job.get("found").and_then(|v| v.as_array()) {
        for f in found {
            let host = f.get("host").and_then(|v| v.as_str()).unwrap_or("");
            if !selected.is_empty() && !selected.iter().any(|s| s == host) { continue; }
            let dev_id = new_id("dev");
            let conn = app.db.lock().unwrap();
            let job_version = job.get("snmp_version").and_then(|v| v.as_str()).unwrap_or("");
            let job_secret = job.get("credential_ids").and_then(|v| v.as_array())
                .and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
            let job_cfg = job.get("snmp_config").cloned().unwrap_or(json!({}));
            let _ = conn.execute(
                "INSERT INTO devices(id,name,host,device_type,type_confidence,site,groups_json,tags_json,snmp_version,snmp_optin,secret_id,notes,created,updated,snmp_username,snmp_auth_protocol,snmp_priv_protocol,snmp_context)
                 VALUES(?1,?2,?2,?3,?4,'','[]','[]',?6,?7,?8,'imported from discovery',?5,?5,?9,?10,?11,?12)",
                params![dev_id, host,
                    f.get("device_type_guess").and_then(|v| v.as_str()).unwrap_or("unknown"),
                    f.get("type_confidence").and_then(|v| v.as_f64()).unwrap_or(0.0), now(),
                    job_version, if job_version == "v2c" && !job_secret.is_empty() { 1 } else { 0 },
                    job_secret,
                    body_str(&job_cfg,"snmp_username"), body_str(&job_cfg,"snmp_auth_protocol"),
                    body_str(&job_cfg,"snmp_priv_protocol"), body_str(&job_cfg,"snmp_context")]);
            created.push(dev_id);
        }
    }
    log_event(&app, "discovery_import", &u.username, &format!("imported {} devices", created.len()), json!({}));
    ok_json(json!({"created_device_ids": created}))
}

// ---------- receivers / event rules / event alerts ----------
async fn h_receivers_get(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    ok_json(receiver_status_json(&app))
}
async fn h_receivers_put(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    let cfg: ReceiverConfig = match serde_json::from_value(body.clone()) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, &format!("bad receiver config: {e}")),
    };
    if let Err(e) = cfg.validate() { return err(StatusCode::BAD_REQUEST, &e); }
    {
        let conn = app.db.lock().unwrap();
        setting_set(&conn, "receiver_config", &serde_json::to_string(&cfg).unwrap());
    }
    let app2 = app.clone();
    let cfg2 = cfg.clone();
    let result = tokio::task::spawn_blocking(move || receiver_start(&app2, cfg2)).await
        .unwrap_or_else(|e| Err(e.to_string()));
    match result {
        Ok(()) => {
            log_event(&app, "receiver_config", &u.username,
                &format!("trap_enabled={} syslog_enabled={} allowlist={:?}",
                    cfg.trap_enabled, cfg.syslog_enabled, cfg.allowlist), json!({}));
            ok_json(receiver_status_json(&app))
        }
        Err(e) => {
            {
                let mut rt = app.receiver.lock().unwrap();
                rt.config = cfg;
                rt.running = false;
                rt.degraded = e.clone();
            }
            log_event(&app, "receiver_degraded", &u.username, &e, json!({}));
            // Degraded state is reported, not hidden: 200 with state=degraded
            // so GUI can show actionable bind error.
            ok_json(receiver_status_json(&app))
        }
    }
}
fn rule_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,
        "priority":r.get::<_,i64>(3)?,"enabled":r.get::<_,i64>(4)?==1,"action":r.get::<_,String>(5)?,
        "oid_prefix":r.get::<_,String>(6)?,"severity_max":r.get::<_,Option<i64>>(7)?,
        "pattern":r.get::<_,String>(8)?,"pair_group":r.get::<_,String>(9)?,
        "hit_count":r.get::<_,i64>(10)?,"created":r.get::<_,i64>(11)?,"updated":r.get::<_,i64>(12)?}))
}
const RULE_COLS: &str = "id,name,kind,priority,enabled,action,oid_prefix,severity_max,pattern,pair_group,hit_count,created,updated";
fn validate_rule(body: &Value) -> Result<(), String> {
    if body_str(body, "name").is_empty() { return Err("name required".into()); }
    let kind = body_str(body, "kind");
    if !["trap", "syslog", "any"].contains(&kind.as_str()) {
        return Err("kind must be trap|syslog|any".into());
    }
    let action = body_str(body, "action");
    if !["alert", "clear", "discard", "event"].contains(&action.as_str()) {
        return Err("action must be alert|clear|discard|event".into());
    }
    let pattern = body_str(body, "pattern");
    if pattern.len() > 512 { return Err("pattern max 512 chars".into()); }
    if !pattern.is_empty() {
        // Compile-on-save, linear-time regex crate only (no backtracking).
        regex::RegexBuilder::new(&pattern).size_limit(1 << 20).build()
            .map_err(|e| format!("bad regex pattern: {e}"))?;
    }
    let oid = body_str(body, "oid_prefix");
    if !oid.is_empty() && oid_parse(&oid).is_none() {
        return Err("oid_prefix must be a dotted OID".into());
    }
    if let Some(s) = body.get("severity_max").and_then(|v| v.as_i64()) {
        if !(0..=7).contains(&s) { return Err("severity_max must be 0-7".into()); }
    }
    Ok(())
}
async fn h_rules_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let kind = q.q.clone().unwrap_or_default();
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(&format!(
        "SELECT {RULE_COLS} FROM event_rules WHERE (?1='' OR kind=?1 OR kind='any')
         ORDER BY priority ASC, created ASC LIMIT ?2 OFFSET ?3")).unwrap();
    let rows = stmt.query_map(params![kind, limit, offset], rule_json).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_rules_create(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    if let Err(e) = validate_rule(&body) { return err(StatusCode::BAD_REQUEST, &e); }
    let id = new_id("rule");
    {
        let conn = app.db.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM event_rules", [], |r| r.get(0)).unwrap_or(0);
        if count >= 200 { return err(StatusCode::BAD_REQUEST, "rule cap 200"); }
        let _ = conn.execute(
            "INSERT INTO event_rules(id,name,kind,priority,enabled,action,oid_prefix,severity_max,pattern,pair_group,hit_count,created,updated)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,0,?11,?11)",
            params![id, body_str(&body,"name"), body_str(&body,"kind"),
                clamp(body_i64(&body,"priority",100), 0, 100000),
                body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) as i64,
                body_str(&body,"action"), body_str(&body,"oid_prefix"),
                body.get("severity_max").and_then(|v| v.as_i64()),
                body_str(&body,"pattern"), body_str(&body,"pair_group"), now()]);
    }
    log_event(&app, "event_rule_created", &u.username, &format!("rule {} {}", id, body_str(&body, "name")), json!({}));
    ok_json(json!({"id": id}))
}
async fn h_rule_update(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    if let Err(e) = validate_rule(&body) { return err(StatusCode::BAD_REQUEST, &e); }
    // Rule edits never rewrite historical events/alerts (no replay in v0.3).
    let conn = app.db.lock().unwrap();
    let n = conn.execute(
        "UPDATE event_rules SET name=?1,kind=?2,priority=?3,enabled=?4,action=?5,oid_prefix=?6,
         severity_max=?7,pattern=?8,pair_group=?9,updated=?10 WHERE id=?11",
        params![body_str(&body,"name"), body_str(&body,"kind"),
            clamp(body_i64(&body,"priority",100), 0, 100000),
            body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) as i64,
            body_str(&body,"action"), body_str(&body,"oid_prefix"),
            body.get("severity_max").and_then(|v| v.as_i64()),
            body_str(&body,"pattern"), body_str(&body,"pair_group"), now(), id]).unwrap_or(0);
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "rule not found"); }
    log_event(&app, "event_rule_updated", &u.username, &format!("rule {id}"), json!({}));
    ok_json(json!({"ok": true}))
}
async fn h_rule_delete(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    // Deleting a rule never erases historical events or alerts.
    let conn = app.db.lock().unwrap();
    let n = conn.execute("DELETE FROM event_rules WHERE id=?1", params![id]).unwrap_or(0);
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "rule not found"); }
    log_event(&app, "event_rule_deleted", &u.username, &format!("rule {id}"), json!({}));
    ok_json(json!({"ok": true}))
}
async fn h_event_alerts_list(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<PageQ>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let (limit, offset) = page(&q);
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT ea.id,ea.rule_id,COALESCE(r.name,''),ea.pair_key,ea.device_id,ea.device_key,ea.instance_key,
                ea.state,ea.since,ea.ack_until,ea.ack_by,ea.silence_until,ea.event_count,ea.message,ea.last_event_seq
         FROM event_alerts ea LEFT JOIN event_rules r ON r.id=ea.rule_id
         ORDER BY CASE ea.state WHEN 'PROBLEM' THEN 0 ELSE 1 END, ea.since DESC LIMIT ?1 OFFSET ?2").unwrap();
    let t = now();
    let rows = stmt.query_map(params![limit, offset], |r| {
        let ack_until = r.get::<_, Option<i64>>(9)?;
        let silence_until = r.get::<_, Option<i64>>(11)?;
        Ok(json!({"id":r.get::<_,String>(0)?,"rule_id":r.get::<_,String>(1)?,"rule_name":r.get::<_,String>(2)?,
            "pair_key":r.get::<_,String>(3)?,"device_id":r.get::<_,Option<String>>(4)?,
            "device_key":r.get::<_,String>(5)?,"instance_key":r.get::<_,String>(6)?,
            "state":r.get::<_,String>(7)?,"since":r.get::<_,Option<i64>>(8)?,
            "ack_until":ack_until,"ack_by":r.get::<_,Option<String>>(10)?,
            "silence_until":silence_until,"event_count":r.get::<_,i64>(12)?,
            "message":r.get::<_,Option<String>>(13)?.unwrap_or_default(),
            "last_event_seq":r.get::<_,Option<i64>>(14)?,
            "overlays":{"acked":ack_until.map(|x| x>t).unwrap_or(false),
                        "silenced":silence_until.map(|x| x>t).unwrap_or(false)}}))
    }).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}
async fn h_event_alert_ack(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "ack") { Ok(u) => u, Err(e) => return e };
    let mins = clamp(body_i64(&body, "minutes", 60), 5, 7 * 24 * 60);
    // Ack is an overlay; it never implies recovery (state unchanged).
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE event_alerts SET ack_until=?1,ack_by=?2,updated=?3 WHERE id=?4",
        params![now() + mins * 60, u.username, now(), id]).unwrap_or(0);
    if n > 0 {
        let _ = conn.execute(
            "INSERT INTO alert_lifecycle(alert_id,ts,from_state,to_state,event_seq,actor,note)
             SELECT id,?1,state,state,last_event_seq,?2,?3 FROM event_alerts WHERE id=?4",
            params![now(), u.username, format!("ack {mins}m"), id]);
    }
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "event alert not found"); }
    log_event(&app, "event_alert_ack", &u.username, &format!("ack {id} for {mins}m"), json!({}));
    ok_json(json!({"ok": true, "ack_until": now() + mins * 60}))
}
async fn h_event_alert_silence(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "ack") { Ok(u) => u, Err(e) => return e };
    let mins = clamp(body_i64(&body, "minutes", 60), 5, 7 * 24 * 60);
    let conn = app.db.lock().unwrap();
    let n = conn.execute("UPDATE event_alerts SET silence_until=?1,updated=?2 WHERE id=?3",
        params![now() + mins * 60, now(), id]).unwrap_or(0);
    drop(conn);
    if n == 0 { return err(StatusCode::NOT_FOUND, "event alert not found"); }
    log_event(&app, "event_alert_silence", &u.username, &format!("silence {id} for {mins}m"), json!({}));
    ok_json(json!({"ok": true, "silence_until": now() + mins * 60}))
}
async fn h_alert_lifecycle(State(app): State<Shared>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT id,alert_id,ts,from_state,to_state,event_seq,actor,note FROM alert_lifecycle
         WHERE alert_id=?1 ORDER BY ts ASC, id ASC LIMIT 500").unwrap();
    let rows = stmt.query_map(params![id], |r| Ok(json!({
        "id":r.get::<_,i64>(0)?,"alert_id":r.get::<_,String>(1)?,"ts":r.get::<_,i64>(2)?,
        "from":r.get::<_,String>(3)?,"to":r.get::<_,String>(4)?,"event_seq":r.get::<_,Option<i64>>(5)?,
        "actor":r.get::<_,String>(6)?,"note":r.get::<_,String>(7)?}))).unwrap();
    ok_json(json!({"items": rows.filter_map(|r| r.ok()).collect::<Vec<_>>()}))
}

// settings / status public / import-export / openapi / prom metrics
async fn h_settings_get(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    // Do NOT hold app.db here: discovery_allowlist() locks it again and
    // std::sync::Mutex is not re-entrant — that self-deadlocked the whole
    // server when the GUI opened Configure > Discovery (fetches /api/settings).
    ok_json(json!({
        "discovery_allowlist": discovery_allowlist(&app),
        "retention": {"raw_days":7,"rollup_1m_days":30,"rollup_5m_days":90,"rollup_1h_days":365,"rollup_1d_days":730},
        "version": VERSION, "no_ui": app.no_ui,
        "scope": {"snmpv3": "USM authPriv supported: auth md5/sha1/sha224/sha256/sha384/sha512, priv des/aes128/aes192/aes256 (Reeder/Cisco) + aes192-blumenthal/aes256-blumenthal; nothing device-verified yet",
                  "receivers_v03": "trap+syslog receiver experimental/lab only, default OFF, empty allowlist accepts nothing; not hardware-verified",
                  "deferred": ["docker check","ssh_banner check","yaml import","websocket","multi-stage escalation","advanced SLA","lldp/cdp","agent","netflow","syslog TLS","vendor trap catalogue"],
                  "scale_claim": "500 devices/5000 checks is a design target, not claimed until 24h soak"},
    }))
}
async fn h_settings_put(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    if let Some(list) = body.get("discovery_allowlist").and_then(|v| v.as_array()) {
        let cidrs: Vec<String> = list.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        for c in &cidrs {
            if parse_cidr(c).is_none() { return err(StatusCode::BAD_REQUEST, &format!("bad CIDR {c}")); }
        }
        let conn = app.db.lock().unwrap();
        setting_set(&conn, "discovery_allowlist", &serde_json::to_string(&cidrs).unwrap());
        drop(conn);
        log_event(&app, "settings_changed", &u.username, &format!("discovery_allowlist={cidrs:?}"), json!({}));
    }
    ok_json(json!({"ok": true}))
}
async fn h_status_public(State(app): State<Shared>, headers: HeaderMap, Path(slug): Path<String>) -> Response {
    let ip = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("local").to_string();
    if !rate_limit(&app, &format!("status:{slug}:{ip}"), 120, 60) {
        return err(StatusCode::TOO_MANY_REQUESTS, "rate limit");
    }
    let page = entity_list(&app, "status_pages").into_iter()
        .find(|p| p.get("slug").and_then(|v| v.as_str()) == Some(slug.as_str()));
    let page = match page { Some(p) => p, None => return err(StatusCode::NOT_FOUND, "status page not found") };
    if page.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return err(StatusCode::NOT_FOUND, "status page not found");
    }
    // Public projection: names + states only, no IPs/secrets/events.
    let conn = app.db.lock().unwrap();
    let mut stmt = conn.prepare(
        "SELECT c.name, a.state FROM checks c JOIN alerts a ON a.check_id=c.id WHERE c.enabled=1 ORDER BY c.name LIMIT 200").unwrap();
    let rows = stmt.query_map([], |r| Ok(json!({"name":r.get::<_,String>(0)?,"state":r.get::<_,String>(1)?}))).unwrap();
    let services: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    let overall = if services.iter().any(|s| s["state"] == "PROBLEM") { "degraded" }
        else if services.iter().any(|s| s["state"] == "UNKNOWN") { "unknown" } else { "operational" };
    ok_json(json!({"title": page.get("name"), "overall": overall, "services": services, "ts": now()}))
}
async fn h_export(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "admin") { return e; }
    let (devices, checks) = {
        let conn = app.db.lock().unwrap();
        let devices: Vec<Value> = {
            let mut stmt = conn.prepare(&format!("SELECT {DEVICE_COLS} FROM devices")).unwrap();
            stmt.query_map([], device_json).unwrap().filter_map(|r| r.ok()).collect()
        };
        let checks: Vec<Value> = {
            let mut stmt = conn.prepare(&format!("SELECT {CHECK_COLS} FROM checks")).unwrap();
            stmt.query_map([], check_json).unwrap().filter_map(|r| r.ok()).collect()
        };
        (devices, checks)
    };
    ok_json(json!({"version": VERSION, "exported_at": now(), "devices": devices, "checks": checks,
        "templates": entity_list(&app, "templates"),
        "note": "secret values excluded; secret_id references only"}))
}
async fn h_import(State(app): State<Shared>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let u = match require(&app, &headers, "admin") { Ok(u) => u, Err(e) => return e };
    let mut dev_map: HashMap<String, String> = HashMap::new();
    let mut created_d = 0; let mut created_c = 0;
    if let Some(devices) = body.get("devices").and_then(|v| v.as_array()) {
        for d in devices {
            if validate_device(d).is_err() { continue; }
            let old_id = body_str(d, "id");
            let id = new_id("dev");
            let conn = app.db.lock().unwrap();
            let _ = conn.execute(
                "INSERT INTO devices(id,name,host,device_type,type_confidence,site,groups_json,tags_json,snmp_version,snmp_optin,secret_id,notes,created,updated,snmp_username,snmp_auth_protocol,snmp_priv_protocol,snmp_context)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13,?14,?15,?16,?17)",
                params![id, body_str(d,"name"), body_str(d,"host"), body_str(d,"device_type"),
                    d.get("type_confidence").and_then(|v| v.as_f64()).unwrap_or(0.0), body_str(d,"site"),
                    d.get("groups").map(|v| v.to_string()).unwrap_or_else(||"[]".into()),
                    d.get("tags").map(|v| v.to_string()).unwrap_or_else(||"[]".into()),
                    body_str(d,"snmp_version"), d.get("snmp_optin").and_then(|v| v.as_bool()).unwrap_or(false) as i64,
                    body_str(d,"secret_id"), body_str(d,"notes"), now(),
                    body_str(d,"snmp_username"), canon_auth(d), canon_priv(d), body_str(d,"snmp_context")]);
            dev_map.insert(old_id, id);
            created_d += 1;
        }
    }
    if let Some(checks) = body.get("checks").and_then(|v| v.as_array()) {
        for c in checks {
            let mut cbody = c.clone();
            if let Some(new_dev) = dev_map.get(&body_str(c, "device_id")) {
                cbody["device_id"] = json!(new_dev);
            }
            if validate_check(&cbody).is_err() { continue; }
            let id = new_id("check");
            let conn = app.db.lock().unwrap();
            let _ = conn.execute(
                "INSERT INTO checks(id,device_id,name,kind,target,interval_s,timeout_s,enabled,config_json,depends_on,next_run,created,updated)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'',?10,?10,?10)",
                params![id, body_str(&cbody,"device_id"), body_str(&cbody,"name"), body_str(&cbody,"kind"),
                    body_str(&cbody,"target"), body_i64(&cbody,"interval_s",60), body_i64(&cbody,"timeout_s",5),
                    cbody.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) as i64,
                    cbody.get("config").map(|v| v.to_string()).unwrap_or_else(||"{}".into()), now()]);
            let _ = conn.execute("INSERT OR IGNORE INTO alerts(id,check_id,state,since,updated) VALUES(?1,?2,'UNKNOWN',?3,?3)",
                params![new_id("alert"), id, now()]);
            created_c += 1;
        }
    }
    log_event(&app, "import", &u.username, &format!("imported {created_d} devices {created_c} checks"), json!({}));
    ok_json(json!({"devices": created_d, "checks": created_c}))
}

const ROUTES: &[(&str, &str, &str)] = &[
    ("GET","/api/health","public"),("GET","/api/ready","public"),
    ("GET","/api/setup/status","public"),("POST","/api/setup","setup-token"),
    ("POST","/api/login","public"),("POST","/api/logout","read"),("GET","/api/me","read"),
    ("GET","/api/dashboard","read"),
    ("GET","/api/devices","read"),("POST","/api/devices","write"),
    ("GET","/api/devices/:id","read"),("PUT","/api/devices/:id","write"),("DELETE","/api/devices/:id","write"),
    ("GET","/api/interfaces","read"),
    ("GET","/api/checks","read"),("POST","/api/checks","write"),
    ("PUT","/api/checks/:id","write"),("DELETE","/api/checks/:id","write"),("POST","/api/checks/:id/run","write"),
    ("POST","/api/heartbeat/:id","heartbeat-token"),("POST","/api/checks/:id/heartbeat/rotate","write"),
    ("GET","/api/alerts","read"),("POST","/api/alerts/:id/ack","ack"),("POST","/api/alerts/:id/silence","ack"),
    ("GET","/api/events","read"),("GET","/api/events/stream","read"),
    ("GET","/api/metrics/query","read"),("GET","/metrics","read"),
    ("GET","/api/deliveries","read"),
    ("GET","/api/entities/:kind","read"),("POST","/api/entities/:kind","write"),
    ("PUT","/api/entities/:kind/:id","write"),("DELETE","/api/entities/:kind/:id","write"),
    ("POST","/api/templates/:id/apply","write"),("POST","/api/notifications/:id/test","write"),
    ("POST","/api/discovery/dry-run","write"),("POST","/api/discovery/jobs","write"),
    ("GET","/api/discovery/jobs","read"),("GET","/api/discovery/jobs/:id","read"),
    ("POST","/api/discovery/jobs/:id/cancel","write"),("POST","/api/discovery/jobs/:id/import","write"),
    ("GET","/api/settings","read"),("PUT","/api/settings","admin"),
    ("GET","/api/status/:slug","public"),
    ("GET","/api/export","admin"),("POST","/api/import","admin"),
    ("GET","/api/users","admin"),("POST","/api/users","admin"),
    ("PUT","/api/users/:id","admin"),("DELETE","/api/users/:id","admin"),
    ("GET","/api/api-keys","admin"),("POST","/api/api-keys","admin"),("POST","/api/api-keys/:id/revoke","admin"),
    ("GET","/api/secrets","read"),("POST","/api/secrets","admin"),("DELETE","/api/secrets/:id","admin"),
    ("GET","/api/openapi.json","read"),
    ("GET","/api/receivers","read"),("PUT","/api/receivers","admin"),
    ("GET","/api/event-rules","read"),("POST","/api/event-rules","admin"),
    ("PUT","/api/event-rules/:id","admin"),("DELETE","/api/event-rules/:id","admin"),
    ("GET","/api/trap-rules","read"),("POST","/api/trap-rules","admin"),
    ("GET","/api/syslog-rules","read"),("POST","/api/syslog-rules","admin"),
    ("GET","/api/event-alerts","read"),
    ("POST","/api/event-alerts/:id/ack","ack"),("POST","/api/event-alerts/:id/silence","ack"),
    ("GET","/api/event-alerts/:id/lifecycle","read"),
];
async fn h_openapi(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let mut paths = serde_json::Map::new();
    for (method, path, perm) in ROUTES {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry[method.to_ascii_lowercase()] = json!({
            "summary": format!("{method} {path}"),
            "x-required-permission": perm,
            "responses": {"200": {"description": "ok"}, "401": {"description": "unauthenticated"},
                          "403": {"description": "forbidden"}, "404": {"description": "not found"}}
        });
    }
    ok_json(json!({"openapi":"3.0.3","info":{"title":"ForgeProbe API","version":VERSION,
            "description":"SNMPv3 USM: device snmp_version=v3 + snmp_username + snmp_auth_protocol (md5|sha1|sha224|sha256|sha384|sha512|none) + snmp_priv_protocol (des|aes128|aes192|aes256|aes192-blumenthal|aes256-blumenthal|none) + snmp_context; secret_id points to a vault secret whose value is JSON {auth_password, priv_password} (priv optional, defaults to auth). Secret values are never returned."},
        "paths": paths,
        "components":{"schemas":{"Device":{"type":"object","properties":{
            "name":{"type":"string"},"host":{"type":"string"},
            "snmp_version":{"type":"string","enum":["","v2c","v3"]},
            "snmp_optin":{"type":"boolean","description":"v2c per-device opt-in"},
            "snmp_username":{"type":"string"},
            "snmp_auth_protocol":{"type":"string","enum":["","md5","sha1","sha224","sha256","sha384","sha512","none"]},
            "snmp_priv_protocol":{"type":"string","enum":["","des","aes128","aes192","aes256","aes192-blumenthal","aes256-blumenthal","none"]},
            "snmp_context":{"type":"string"},
            "snmp_engine_id":{"type":"string","description":"learned engineID hex, read-only"},
            "secret_id":{"type":"string"}}}},
            "securitySchemes":{
            "sessionCookie":{"type":"apiKey","in":"cookie","name":"fp_session"},
            "apiKey":{"type":"apiKey","in":"header","name":"X-API-Key"}}}}))
}
async fn h_prom_metrics(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Err(e) = require(&app, &headers, "read") { return e; }
    let conn = app.db.lock().unwrap();
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let body = format!(
        "# HELP forgeprobe_devices Devices configured\n# TYPE forgeprobe_devices gauge\nforgeprobe_devices {}\n\
         # HELP forgeprobe_checks Checks enabled\n# TYPE forgeprobe_checks gauge\nforgeprobe_checks {}\n\
         # HELP forgeprobe_alerts Alerts by state\n# TYPE forgeprobe_alerts gauge\n\
         forgeprobe_alerts{{state=\"OK\"}} {}\nforgeprobe_alerts{{state=\"PROBLEM\"}} {}\nforgeprobe_alerts{{state=\"UNKNOWN\"}} {}\n\
         # HELP forgeprobe_uptime_seconds Process uptime\n# TYPE forgeprobe_uptime_seconds gauge\nforgeprobe_uptime_seconds {}\n\
         # HELP forgeprobe_scheduler_heartbeat_age_seconds Scheduler heartbeat age\n# TYPE forgeprobe_scheduler_heartbeat_age_seconds gauge\nforgeprobe_scheduler_heartbeat_age_seconds {}\n",
        count("SELECT COUNT(*) FROM devices"), count("SELECT COUNT(*) FROM checks WHERE enabled=1"),
        count("SELECT COUNT(*) FROM alerts WHERE state='OK'"),
        count("SELECT COUNT(*) FROM alerts WHERE state='PROBLEM'"),
        count("SELECT COUNT(*) FROM alerts WHERE state='UNKNOWN'"),
        now() - app.started, now() - *app.sched_heartbeat.lock().unwrap());
    let event_alerts_problem = count("SELECT COUNT(*) FROM event_alerts WHERE state='PROBLEM'");
    drop(conn);
    let body = {
        let rt = app.receiver.lock().unwrap();
        let mut b = body;
        for (name, c) in [("trap", &rt.counters.trap), ("syslog", &rt.counters.syslog)] {
            for (stage, v) in [("received", &c.received), ("accepted", &c.accepted),
                ("queued", &c.queued), ("persisted", &c.persisted), ("dropped", &c.dropped),
                ("rejected", &c.rejected), ("parse_failed", &c.parse_failed),
                ("auth_failed", &c.auth_failed), ("rate_limited", &c.rate_limited)] {
                b.push_str(&format!("forgeprobe_receiver_events{{receiver=\"{name}\",stage=\"{stage}\"}} {}\n",
                    v.load(std::sync::atomic::Ordering::Relaxed)));
            }
        }
        b.push_str(&format!("forgeprobe_event_alerts{{state=\"PROBLEM\"}} {}\n",
            event_alerts_problem));
        b
    };
    Response::builder().header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
        .body(axum::body::Body::from(body)).unwrap()
}

// ---------- router / CLI ----------
fn build_router(app: Shared) -> Router {
    let mut r = Router::new()
        .route("/api/health", get(h_health))
        .route("/api/ready", get(h_ready))
        .route("/api/setup/status", get(h_setup_status))
        .route("/api/setup", post(h_setup))
        .route("/api/login", post(h_login))
        .route("/api/logout", post(h_logout))
        .route("/api/me", get(h_me))
        .route("/api/dashboard", get(h_dashboard))
        .route("/api/devices", get(h_devices_list).post(h_devices_create))
        .route("/api/devices/:id", get(h_device_get).put(h_device_update).delete(h_device_delete))
        .route("/api/interfaces", get(h_interfaces_list))
        .route("/api/checks", get(h_checks_list).post(h_checks_create))
        .route("/api/checks/:id", put(h_check_update).delete(h_check_delete))
        .route("/api/checks/:id/run", post(h_check_run))
        .route("/api/heartbeat/:id", post(h_heartbeat))
        .route("/api/checks/:id/heartbeat/rotate", post(h_heartbeat_rotate))
        .route("/api/alerts", get(h_alerts_list))
        .route("/api/alerts/:id/ack", post(h_alert_ack))
        .route("/api/alerts/:id/silence", post(h_alert_silence))
        .route("/api/events", get(h_events_list))
        .route("/api/events/stream", get(h_events_stream))
        .route("/api/metrics/query", get(h_metrics_query))
        .route("/metrics", get(h_prom_metrics))
        .route("/api/deliveries", get(h_deliveries))
        .route("/api/entities/:kind", get(h_entities_list).post(h_entities_create))
        .route("/api/entities/:kind/:id", put(h_entities_update).delete(h_entities_delete))
        .route("/api/templates/:id/apply", post(h_template_apply))
        .route("/api/notifications/:id/test", post(h_notification_test))
        .route("/api/discovery/dry-run", post(h_discovery_dry_run))
        .route("/api/discovery/jobs", get(h_discovery_list).post(h_discovery_create))
        .route("/api/discovery/jobs/:id", get(h_discovery_get))
        .route("/api/discovery/jobs/:id/cancel", post(h_discovery_cancel))
        .route("/api/discovery/jobs/:id/import", post(h_discovery_import))
        .route("/api/settings", get(h_settings_get).put(h_settings_put))
        .route("/api/status/:slug", get(h_status_public))
        .route("/api/export", get(h_export))
        .route("/api/import", post(h_import))
        .route("/api/users", get(h_users_list).post(h_users_create))
        .route("/api/users/:id", put(h_users_update).delete(h_users_delete))
        .route("/api/api-keys", get(h_keys_list).post(h_keys_create))
        .route("/api/api-keys/:id/revoke", post(h_keys_revoke))
        .route("/api/secrets", get(h_secrets_list).post(h_secrets_create))
        .route("/api/secrets/:id", delete(h_secrets_delete))
        .route("/api/openapi.json", get(h_openapi))
        .route("/api/receivers", get(h_receivers_get).put(h_receivers_put))
        .route("/api/event-rules", get(h_rules_list).post(h_rules_create))
        .route("/api/event-rules/:id", put(h_rule_update).delete(h_rule_delete))
        .route("/api/trap-rules", get(h_rules_list).post(h_rules_create))
        .route("/api/syslog-rules", get(h_rules_list).post(h_rules_create))
        .route("/api/event-alerts", get(h_event_alerts_list))
        .route("/api/event-alerts/:id/ack", post(h_event_alert_ack))
        .route("/api/event-alerts/:id/silence", post(h_event_alert_silence))
        .route("/api/event-alerts/:id/lifecycle", get(h_alert_lifecycle));
    if !app.no_ui {
        r = r.route("/", get(|| async { Html(UI_HTML) }))
            .route("/ui", get(|| async { Html(UI_HTML) }));
    }
    r.with_state(app)
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn print_help() {
    println!("ForgeProbe {VERSION} — lightweight network monitoring (read-only)
USAGE:
  forgeprobe serve [--no-ui] [--bind 127.0.0.1] [--port 8420] [--data-dir DIR]
  forgeprobe check --type icmp|tcp|http|dns|tls|snmp --target TARGET [--port N] [--community C] [--insecure]
  SNMPv3 check: --type snmp --snmp-version v3 --username USER
    [--auth-protocol sha1] [--priv-protocol aes128] [--context NAME]
    --auth-password-env ENV_VAR_NAME [--priv-password-env ENV_VAR_NAME]
    (passwords are read from the named environment variables, never argv)
  forgeprobe backup --data-dir DIR --out FILE
  forgeprobe restore --data-dir DIR --in FILE
  forgeprobe rotate-key --data-dir DIR
  forgeprobe version
Env: FORGEPROBE_MASTER_KEY (base64/hex 32B), FORGEPROBE_SETUP_TOKEN,
     FORGEPROBE_ADMIN_USER + FORGEPROBE_ADMIN_PASSWORD (first-run only)");
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().cloned().unwrap_or_else(|| "serve".into());
    match cmd.as_str() {
        "version" | "--version" => println!("forgeprobe {VERSION}"),
        "help" | "--help" | "-h" => print_help(),
        "check" => cli_check(&args),
        "backup" => cli_backup(&args),
        "restore" => cli_restore(&args),
        "rotate-key" => cli_rotate_key(&args),
        "serve" => serve(&args).await,
        other => { eprintln!("unknown command {other}"); print_help(); std::process::exit(2); }
    }
}

fn cli_check(args: &[String]) {
    let kind = arg_value(args, "--type").unwrap_or_else(|| "tcp".into());
    let target = arg_value(args, "--target").unwrap_or_default();
    if target.is_empty() { eprintln!("--target required"); std::process::exit(2); }
    let timeout = Duration::from_secs(arg_value(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(5));
    let cfg = json!({"method": arg_value(args,"--method").unwrap_or_else(||"GET".into()),
        "insecure": args.iter().any(|a| a == "--insecure"),
        "keyword": arg_value(args, "--keyword")});
    let outcome = match kind.as_str() {
        "icmp" => icmp_check(&target, timeout),
        "tcp" => { let (h, p) = split_host_port(&target, arg_value(args,"--port").and_then(|v| v.parse().ok()).unwrap_or(80)); tcp_check(&h, p, timeout) }
        "http" => http_check(&target, &cfg, timeout),
        "dns" => dns_check(&target, &cfg),
        "tls" => { let (h, p) = split_host_port(&target, 443); tls_check(&h, p, &cfg, timeout) }
        "snmp" => cli_snmp_check(args, &target, timeout),
        other => CheckOutcome::unknown(format!("unknown check type {other}")),
    };
    println!("{}", json!({"type": kind, "target": target, "status": outcome.status,
        "value": outcome.value, "message": outcome.message, "latency_ms": outcome.latency_ms}));
    if outcome.status == "PROBLEM" { std::process::exit(1); }
}

fn cli_snmp_check(args: &[String], target: &str, timeout: Duration) -> CheckOutcome {
    let port: u16 = arg_value(args, "--port").and_then(|v| v.parse().ok()).unwrap_or(161);
    let sys_oids = [vec![1,3,6,1,2,1,1,1,0], vec![1,3,6,1,2,1,1,3,0]];
    let version = arg_value(args, "--snmp-version").unwrap_or_else(|| "v2c".into());
    if args.iter().any(|a| a == "--auth-password" || a == "--priv-password") {
        return CheckOutcome::unknown(
            "passwords must not be passed in argv; use --auth-password-env/--priv-password-env naming an environment variable".into());
    }
    if version == "v3" {
        let env_value = |flag: &str, default_name: &str| -> String {
            let name = arg_value(args, flag).unwrap_or_else(|| default_name.to_string());
            std::env::var(&name).unwrap_or_default()
        };
        let cfg = snmp3::V3Config {
            username: arg_value(args, "--username").unwrap_or_default(),
            auth: snmp3::AuthProto::parse(&arg_value(args, "--auth-protocol").unwrap_or_else(|| "sha1".into()))
                .unwrap_or(snmp3::AuthProto::None),
            auth_password: env_value("--auth-password-env", "FORGEPROBE_SNMP_AUTH_PASSWORD"),
            priv_proto: snmp3::PrivProto::parse(&arg_value(args, "--priv-protocol").unwrap_or_else(|| "aes128".into()))
                .unwrap_or(snmp3::PrivProto::None),
            priv_password: env_value("--priv-password-env", "FORGEPROBE_SNMP_PRIV_PASSWORD"),
            context_name: arg_value(args, "--context").unwrap_or_default(),
        };
        if let Err(e) = cfg.validate() {
            return CheckOutcome::unknown(e);
        }
        // Diagnostic interop modes (no packet is sent):
        // --dump-request-hex with --engine-id/--engine-boots/--engine-time
        // prints the exact request bytes; --parse-response-hex HEX parses
        // and verifies/decrypts a response packet from another stack.
        if let Some(hexpkt) = arg_value(args, "--parse-response-hex") {
            let bytes = match hex::decode(&hexpkt) {
                Ok(b) => b,
                Err(e) => return CheckOutcome::unknown(format!("bad hex packet: {e}")),
            };
            return match snmp3::parse_message(&cfg, &bytes) {
                Ok(parsed) => {
                    let descr = parsed.varbinds.iter()
                        .find_map(|(_, v)| if let SnmpValue::Str(s) = v { Some(s.clone()) } else { None })
                        .unwrap_or_default();
                    CheckOutcome::ok(1.0, format!(
                        "snmpv3 parsed pdu={:#x} engine={} boots={} time={} user={} {descr}",
                        parsed.pdu_tag, hex::encode(&parsed.engine.engine_id),
                        parsed.engine.boots, parsed.engine.time, parsed.username), 0.0)
                }
                Err(e) => CheckOutcome::unknown(e.message()),
            };
        }
        if args.iter().any(|a| a == "--discovery-probe") {
            let probe_cfg = snmp3::V3Config {
                username: String::new(), auth: snmp3::AuthProto::None,
                auth_password: String::new(), priv_proto: snmp3::PrivProto::None,
                priv_password: String::new(), context_name: String::new(),
            };
            let empty = snmp3::EngineState::default();
            let pdu = snmp3::build_pdu(0xa0, 4241, 0, 0, &[vec![1,3,6,1,6,3,10,2,1,1,0]]);
            let scoped = snmp3::scoped_pdu(&[], "", &pdu);
            let mut salt = 1u64;
            let packet = snmp3::build_message(&probe_cfg, &empty, &[], &[], &mut salt, 4241, &scoped, true);
            println!("{}", hex::encode(&packet));
            return CheckOutcome::ok(1.0, "snmpv3 discovery probe dumped (not sent)".into(), 0.0);
        }
        if args.iter().any(|a| a == "--dump-request-hex") {
            let engine = snmp3::EngineState {
                engine_id: hex::decode(arg_value(args, "--engine-id").unwrap_or_default())
                    .unwrap_or_default(),
                boots: arg_value(args, "--engine-boots").and_then(|v| v.parse().ok()).unwrap_or(1),
                time: arg_value(args, "--engine-time").and_then(|v| v.parse().ok()).unwrap_or(100),
                learned_unix: now(),
            };
            let auth_key = snmp3::localized_key(cfg.auth, &cfg.auth_password, &engine.engine_id);
            let priv_k = snmp3::priv_key(cfg.auth, cfg.priv_proto,
                if cfg.priv_password.is_empty() { &cfg.auth_password } else { &cfg.priv_password },
                &engine.engine_id);
            let pdu = snmp3::build_pdu(0xa5, 4242, 0, 25, &[vec![1,3,6,1,2,1,2,2,1]]);
            let scoped = snmp3::scoped_pdu(&engine.engine_id, &cfg.context_name, &pdu);
            let mut salt = 0x1122334455667788u64;
            let packet = snmp3::build_message(&cfg, &engine, &auth_key, &priv_k,
                &mut salt, 4242, &scoped, true);
            println!("{}", hex::encode(&packet));
            return CheckOutcome::ok(1.0, "snmpv3 request packet dumped (not sent)".into(), 0.0);
        }
        let mut session = snmp3::V3Session::new(cfg, snmp3::EngineState::default());
        return match session.get(target, port, &sys_oids, timeout, 1) {
            Ok(resp) => {
                let descr = resp.iter().find_map(|(_, v)| if let SnmpValue::Str(s) = v { Some(s.clone()) } else { None }).unwrap_or_default();
                CheckOutcome::ok(1.0, format!("snmpv3 {descr}"), 0.0)
            }
            Err(e) if e.is_timeout() => CheckOutcome::problem(e.message(), None),
            Err(e) => CheckOutcome::unknown(e.message()),
        };
    }
    let community = arg_value(args, "--community").unwrap_or_else(|| "public".into());
    match snmp_get(target, port, &community, &sys_oids, timeout, 1) {
        Ok(resp) => {
            let descr = resp.iter().find_map(|(_, v)| if let SnmpValue::Str(s) = v { Some(s.clone()) } else { None }).unwrap_or_default();
            CheckOutcome::ok(1.0, format!("snmp {descr}"), 0.0)
        }
        Err(e) => CheckOutcome::problem(e, None),
    }
}
fn cli_backup(args: &[String]) {
    let dir = PathBuf::from(arg_value(args, "--data-dir").unwrap_or_else(|| "forgeprobe-data".into()));
    let out = arg_value(args, "--out").unwrap_or_else(|| "forgeprobe-backup.db".into());
    let conn = open_db(&dir);
    let mut dest = Connection::open(&out).unwrap();
    let backup = rusqlite::backup::Backup::new(&conn, &mut dest).unwrap();
    backup.run_to_completion(100, Duration::from_millis(10), None).unwrap();
    println!("{}", json!({"backup": out, "note": "master.key must be backed up separately; lost key = secrets unrecoverable"}));
}
fn cli_restore(args: &[String]) {
    let dir = PathBuf::from(arg_value(args, "--data-dir").unwrap_or_else(|| "forgeprobe-data".into()));
    let input = arg_value(args, "--in").expect("--in FILE required");
    std::fs::create_dir_all(&dir).unwrap();
    // integrity check source first
    {
        let src = Connection::open(&input).unwrap();
        let ok: String = src.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap_or_default();
        if ok != "ok" { eprintln!("restore source integrity_check: {ok}"); std::process::exit(1); }
    }
    for suffix in ["forgeprobe.db-wal", "forgeprobe.db-shm"] {
        let _ = std::fs::remove_file(dir.join(suffix));
    }
    std::fs::copy(&input, dir.join("forgeprobe.db")).unwrap();
    println!("{}", json!({"restored": input, "data_dir": dir.display().to_string(),
        "note": "ensure master.key matches the backup or secrets cannot be decrypted"}));
}
fn cli_rotate_key(args: &[String]) {
    let dir = PathBuf::from(arg_value(args, "--data-dir").unwrap_or_else(|| "forgeprobe-data".into()));
    let old_key = load_or_create_key(&dir);
    let conn = open_db(&dir);
    let rows: Vec<(String, String)> = {
        let mut stmt = conn.prepare("SELECT id,ciphertext FROM secrets").unwrap();
        let r = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).unwrap();
        r.filter_map(|x| x.ok()).collect()
    };
    let mut new_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut new_key);
    let version: i64 = setting_get(&conn, "key_version").and_then(|s| s.parse().ok()).unwrap_or(1) + 1;
    for (id, ct) in &rows {
        let plain = decrypt_secret(&old_key, ct).expect("secret decrypt failed; aborting rotation, key unchanged");
        let _ = conn.execute("UPDATE secrets SET ciphertext=?1,key_version=?2,updated=?3 WHERE id=?4",
            params![encrypt_secret(&new_key, &plain), version, now(), id]);
    }
    setting_set(&conn, "key_version", &version.to_string());
    let key_path = dir.join("master.key");
    std::fs::write(&key_path, B64.encode(new_key)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    println!("{}", json!({"rotated_secrets": rows.len(), "key_version": version,
        "note": "if FORGEPROBE_MASTER_KEY env is used, update it to the new key in master.key"}));
}

async fn serve(args: &[String]) {
    let no_ui = args.iter().any(|a| a == "--no-ui");
    let bind = arg_value(args, "--bind").unwrap_or_else(|| "127.0.0.1".into());
    let port: u16 = arg_value(args, "--port").and_then(|v| v.parse().ok()).unwrap_or(8420);
    let data_dir = PathBuf::from(arg_value(args, "--data-dir").unwrap_or_else(|| "forgeprobe-data".into()));
    std::fs::create_dir_all(&data_dir).unwrap();
    let key = load_or_create_key(&data_dir);
    let conn = open_db(&data_dir);
    let key_version: i64 = setting_get(&conn, "key_version").and_then(|s| s.parse().ok()).unwrap_or(1);
    // first-run admin via env (explicit operator choice) or setup token
    let user_count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
    let mut setup_hash = None;
    if user_count == 0 {
        if let (Ok(u), Ok(p)) = (std::env::var("FORGEPROBE_ADMIN_USER"), std::env::var("FORGEPROBE_ADMIN_PASSWORD")) {
            let _ = conn.execute("INSERT INTO users(id,username,pass_hash,role,created) VALUES(?1,?2,?3,'admin',?4)",
                params![new_id("user"), u, hash_password(&p), now()]);
            eprintln!("first admin '{u}' created from env");
        } else {
            let token = std::env::var("FORGEPROBE_SETUP_TOKEN").unwrap_or_else(|_| rand_hex(16));
            eprintln!("FIRST RUN: open the GUI and create admin with setup token: {token}");
            setup_hash = Some(sha256_hex(&token));
        }
    }
    let (events_tx, _) = broadcast::channel(256);
    let app: Shared = Arc::new(App {
        db: Mutex::new(conn),
        data_dir: data_dir.clone(),
        key: Mutex::new(key),
        key_version: Mutex::new(key_version),
        no_ui,
        events_tx,
        running: Mutex::new(HashSet::new()),
        target_locks: Mutex::new(HashMap::new()),
        fast_sem: Arc::new(Semaphore::new(32)),
        snmp_sem: Arc::new(Semaphore::new(8)),
        sched_heartbeat: Mutex::new(now()),
        login_attempts: Mutex::new(HashMap::new()),
        rate: Mutex::new(HashMap::new()),
        discovery_cancel: Mutex::new(HashSet::new()),
        setup_token_hash: Mutex::new(setup_hash),
        receiver: Mutex::new(ReceiverRuntime::new()),
        started: now(),
    });
    tokio::spawn(scheduler(app.clone()));
    tokio::spawn(delivery_worker(app.clone()));
    {
        let cfg = receiver_config_load(&app);
        if cfg.trap_enabled || cfg.syslog_enabled {
            let app2 = app.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(e) = receiver_start(&app2, cfg.clone()) {
                    let mut rt = app2.receiver.lock().unwrap();
                    rt.config = cfg;
                    rt.degraded = e;
                }
            });
        } else {
            app.receiver.lock().unwrap().config = cfg;
        }
    }
    let addr: SocketAddr = format!("{bind}:{port}").parse().expect("invalid --bind/--port");
    if !addr.ip().is_loopback() {
        eprintln!("WARNING: binding {addr} (non-loopback). Put a TLS reverse proxy in front; see README.");
    }
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind failed");
    eprintln!("ForgeProbe {VERSION} listening on http://{addr} ui={} data_dir={}",
        if no_ui { "off (--no-ui)" } else { "on" }, data_dir.display());
    log_event(&app, "started", "system", &format!("listening {addr} no_ui={no_ui}"), json!({}));
    axum::serve(listener, build_router(app)).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_matrix() {
        assert!(Role::Viewer.can("read") && !Role::Viewer.can("write") && !Role::Viewer.can("ack"));
        assert!(Role::L1.can("ack") && !Role::L1.can("write"));
        assert!(Role::L2.can("write") && !Role::L2.can("admin"));
        assert!(Role::L3.can("admin"));
        assert!(Role::Operator.can("write") && !Role::Operator.can("admin"));
    }
    #[test]
    fn http_method_get_head_only() {
        let cfg = json!({"method": "POST"});
        let o = http_check("http://127.0.0.1:1/", &cfg, Duration::from_secs(1));
        assert_eq!(o.status, "UNKNOWN");
        assert!(o.message.contains("GET/HEAD only"));
        assert!(validate_check(&json!({"name":"x","kind":"http","target":"http://a/","interval_s":60,"timeout_s":5,"config":{"method":"DELETE"}})).is_err());
        assert!(validate_check(&json!({"name":"x","kind":"http","target":"http://a/","interval_s":60,"timeout_s":5,"config":{"method":"GET"}})).is_ok());
    }
    #[test]
    fn check_validation_bounds() {
        assert!(validate_check(&json!({"name":"x","kind":"tcp","target":"h:80","interval_s":10,"timeout_s":5})).is_err());
        assert!(validate_check(&json!({"name":"x","kind":"icmp","target":"h","interval_s":5,"timeout_s":2})).is_ok());
        assert!(validate_check(&json!({"name":"x","kind":"tcp","target":"h:80","interval_s":60,"timeout_s":60})).is_err());
        assert!(validate_check(&json!({"name":"x","kind":"bogus","target":"h","interval_s":60,"timeout_s":5})).is_err());
    }
    #[test]
    fn counter_wrap_and_reset() {
        // 32-bit wrap plausible
        assert!(counter_rate(4294967000.0, 1000.0, 10.0, 32, 1e9, false).is_some());
        // 64-bit decrease = reset -> None (UNKNOWN, not zero)
        assert!(counter_rate(1e12, 5.0, 10.0, 64, 1e10, false).is_none());
        // uptime reset -> None
        assert!(counter_rate(100.0, 200.0, 10.0, 64, 1e9, true).is_none());
        // normal
        assert_eq!(counter_rate(0.0, 125000.0, 10.0, 64, 0.0, false), Some(100000.0));
    }
    #[test]
    fn cidr_allowlist_logic() {
        assert!(cidr_contains("192.168.0.0/16", "192.168.1.0/24"));
        assert!(!cidr_contains("192.168.1.0/24", "192.168.0.0/16"));
        assert!(!cidr_contains("10.0.0.0/8", "192.168.1.0/24"));
        assert_eq!(cidr_hosts("192.168.1.0/30", &[]).len(), 2);
        assert_eq!(cidr_hosts("192.168.1.0/30", &["192.168.1.1".into()]).len(), 1);
    }
    #[test]
    fn oid_codec_roundtrip() {
        let oid = vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 12];
        let enc = oid_encode(&oid);
        let (tag, cs, total) = ber_read(&enc, 0).unwrap();
        assert_eq!(tag, 0x06);
        assert_eq!(oid_decode(&enc[cs..total]), oid);
        assert_eq!(oid_parse("1.3.6.1.2.1.1.1.0").unwrap(), vec![1,3,6,1,2,1,1,1,0]);
    }
    #[test]
    fn snmp_response_fixture_parse() {
        // Construct a v2c response: sysDescr="FakeSwitch", ifHCInOctets counter64
        let vb1 = ber_tlv(0x30, &[oid_encode(&[1,3,6,1,2,1,1,1,0]), ber_tlv(0x04, b"FakeSwitch")].concat());
        let vb2 = ber_tlv(0x30, &[oid_encode(&[1,3,6,1,2,1,31,1,1,1,6,1]),
            ber_tlv(0x46, &5000000000u64.to_be_bytes())].concat());
        let mut pdu_content = Vec::new();
        pdu_content.extend(ber_int(42)); pdu_content.extend(ber_int(0)); pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_tlv(0x30, &[vb1, vb2].concat()));
        let mut msg = Vec::new();
        msg.extend(ber_int(1)); msg.extend(ber_tlv(0x04, b"public"));
        msg.extend(ber_tlv(0xa2, &pdu_content));
        let packet = ber_tlv(0x30, &msg);
        let out = parse_snmp_response(&packet).unwrap();
        assert_eq!(out.len(), 2);
        assert!(matches!(&out[0].1, SnmpValue::Str(s) if s == "FakeSwitch"));
        assert!(matches!(out[1].1, SnmpValue::Counter(5000000000)));
        assert_eq!(out[1].0, vec![1,3,6,1,2,1,31,1,1,1,6,1]);
    }
    #[test]
    fn secret_encrypt_roundtrip() {
        let key = [7u8; 32];
        let ct = encrypt_secret(&key, "{\"community\":\"s3cret\"}");
        assert!(!ct.contains("s3cret"));
        assert_eq!(decrypt_secret(&key, &ct).unwrap(), "{\"community\":\"s3cret\"}");
        assert!(decrypt_secret(&[8u8; 32], &ct).is_none());
    }
    #[test]
    fn cert_time_parse() {
        assert_eq!(parse_asn1_time(0x17, "300101000000Z"), Some(1893456000));
        assert_eq!(parse_asn1_time(0x18, "20300101000000Z"), Some(1893456000));
    }
    #[test]
    fn device_type_guess_confidence() {
        assert_eq!(guess_device_type("Cisco IOS XE Router").0, "router");
        assert_eq!(guess_device_type("Linux server 6.8").0, "server");
        assert_eq!(guess_device_type("").1, 0.0);
    }
    #[test]
    fn routes_have_permissions() {
        for (_, path, perm) in ROUTES {
            assert!(path.starts_with('/'), "{path}");
            assert!(["public","read","write","ack","admin","setup-token","heartbeat-token"].contains(perm), "{path} {perm}");
        }
        assert!(ROUTES.len() >= 50);
    }
    #[test]
    fn password_argon2() {
        let h = hash_password("correct horse battery");
        assert!(h.starts_with("$argon2"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
    }
    #[test]
    fn url_parse_ipv6() {
        let (s, h, p, path) = parse_url("https://[::1]:8443/health").unwrap();
        assert_eq!((s.as_str(), h.as_str(), p, path.as_str()), ("https", "::1", 8443, "/health"));
        assert!(parse_url("ftp://x/").is_err());
        assert!(parse_url("http://user:pass@x/").is_err());
    }
}
