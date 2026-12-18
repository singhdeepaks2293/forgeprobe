// SPDX-License-Identifier: Apache-2.0
//! SNMPv3 User-based Security Model (USM), RFC 3412/3414/3416 message
//! format, RFC 3826 AES privacy, RFC 7860 HMAC-SHA-2 authentication.
//! Read-only: only Get/GetNext/GetBulk PDUs are ever built.
//!
//! Auth: MD5, SHA1, SHA224, SHA256, SHA384, SHA512.
//! Priv: DES (RFC 3414 CBC), AES128 (RFC 3826 CFB128),
//! AES192/AES256 with Reeder key extension (Cisco / net-snmp default,
//! config names `aes192`/`aes256`) and Blumenthal key extension
//! (draft-blumenthal-aes-usm, config names `aes192-blumenthal` /
//! `aes256-blumenthal`). The two extensions differ only when the
//! localized priv key is shorter than the cipher key.
use crate::{
    ber_int, ber_read, ber_tlv, now, oid_decode, oid_encode, resolve_host, snmp_parse_value,
    SnmpValue,
};
use rand::RngCore;
use std::net::UdpSocket;
use std::time::Duration;

// ---------- protocol enums ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthProto {
    None,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}
impl AuthProto {
    pub fn parse(s: &str) -> Option<AuthProto> {
        Some(match s.trim().to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "" | "none" | "noauth" => AuthProto::None,
            "md5" => AuthProto::Md5,
            "sha" | "sha1" => AuthProto::Sha1,
            "sha224" => AuthProto::Sha224,
            "sha256" => AuthProto::Sha256,
            "sha384" => AuthProto::Sha384,
            "sha512" => AuthProto::Sha512,
            _ => return None,
        })
    }
    pub fn name(&self) -> &'static str {
        match self {
            AuthProto::None => "none",
            AuthProto::Md5 => "md5",
            AuthProto::Sha1 => "sha1",
            AuthProto::Sha224 => "sha224",
            AuthProto::Sha256 => "sha256",
            AuthProto::Sha384 => "sha384",
            AuthProto::Sha512 => "sha512",
        }
    }
    /// Localized key length (hash output length).
    fn key_len(&self) -> usize {
        match self {
            AuthProto::None => 0,
            AuthProto::Md5 => 16,
            AuthProto::Sha1 => 20,
            AuthProto::Sha224 => 28,
            AuthProto::Sha256 => 32,
            AuthProto::Sha384 => 48,
            AuthProto::Sha512 => 64,
        }
    }
    /// msgAuthenticationParameters length (HMAC truncation).
    fn mac_len(&self) -> usize {
        match self {
            AuthProto::None => 0,
            AuthProto::Md5 | AuthProto::Sha1 => 12,
            AuthProto::Sha224 => 16,
            AuthProto::Sha256 => 24,
            AuthProto::Sha384 => 32,
            AuthProto::Sha512 => 48,
        }
    }
    fn block_len(&self) -> usize {
        match self {
            AuthProto::Sha384 | AuthProto::Sha512 => 128,
            _ => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivProto {
    None,
    Des,
    Aes128,
    Aes192,           // Reeder extension (Cisco/net-snmp)
    Aes256,           // Reeder extension (Cisco/net-snmp)
    Aes192Blumenthal, // draft-blumenthal-aes-usm extension
    Aes256Blumenthal,
}
impl PrivProto {
    pub fn parse(s: &str) -> Option<PrivProto> {
        Some(match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "" | "none" | "nopriv" => PrivProto::None,
            "des" => PrivProto::Des,
            "aes" | "aes128" | "aes-128" => PrivProto::Aes128,
            "aes192" | "aes-192" | "aes192c" => PrivProto::Aes192,
            "aes256" | "aes-256" | "aes256c" => PrivProto::Aes256,
            "aes192-blumenthal" | "aes192b" => PrivProto::Aes192Blumenthal,
            "aes256-blumenthal" | "aes256b" => PrivProto::Aes256Blumenthal,
            _ => return None,
        })
    }
    pub fn name(&self) -> &'static str {
        match self {
            PrivProto::None => "none",
            PrivProto::Des => "des",
            PrivProto::Aes128 => "aes128",
            PrivProto::Aes192 => "aes192",
            PrivProto::Aes256 => "aes256",
            PrivProto::Aes192Blumenthal => "aes192-blumenthal",
            PrivProto::Aes256Blumenthal => "aes256-blumenthal",
        }
    }
    fn key_len(&self) -> usize {
        match self {
            PrivProto::None => 0,
            PrivProto::Des | PrivProto::Aes128 => 16,
            PrivProto::Aes192 | PrivProto::Aes192Blumenthal => 24,
            PrivProto::Aes256 | PrivProto::Aes256Blumenthal => 32,
        }
    }
    fn is_blumenthal(&self) -> bool {
        matches!(self, PrivProto::Aes192Blumenthal | PrivProto::Aes256Blumenthal)
    }
}

#[derive(Clone, Debug)]
pub struct V3Config {
    pub username: String,
    pub auth: AuthProto,
    pub auth_password: String,
    pub priv_proto: PrivProto,
    pub priv_password: String,
    pub context_name: String,
}
impl V3Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.username.is_empty() || self.username.len() > 32 {
            return Err("snmpv3 username required (1-32 chars)".into());
        }
        if self.priv_proto != PrivProto::None && self.auth == AuthProto::None {
            return Err("snmpv3 priv requires auth (authPriv); auth=none with priv is invalid".into());
        }
        if self.auth != AuthProto::None && self.auth_password.len() < 8 {
            return Err("snmpv3 auth password must be >= 8 chars (USM minimum)".into());
        }
        if self.priv_proto != PrivProto::None && self.effective_priv_password().len() < 8 {
            return Err("snmpv3 priv password must be >= 8 chars (USM minimum)".into());
        }
        if self.context_name.len() > 64 {
            return Err("snmpv3 context name too long (max 64)".into());
        }
        Ok(())
    }
    fn effective_priv_password(&self) -> &str {
        if self.priv_password.is_empty() {
            &self.auth_password
        } else {
            &self.priv_password
        }
    }
    fn flags(&self) -> u8 {
        let mut f = 0x04; // reportable
        if self.auth != AuthProto::None {
            f |= 0x01;
        }
        if self.priv_proto != PrivProto::None {
            f |= 0x02;
        }
        f
    }
}

#[derive(Clone, Debug, Default)]
pub struct EngineState {
    pub engine_id: Vec<u8>,
    pub boots: i64,
    pub time: i64,
    /// Unix seconds when boots/time were learned (for cache ageing).
    pub learned_unix: i64,
}
impl EngineState {
    pub fn known(&self) -> bool {
        !self.engine_id.is_empty()
    }
    /// Engine time projected to now from the learned snapshot.
    fn projected_time(&self) -> i64 {
        if self.learned_unix > 0 {
            self.time + (now() - self.learned_unix).max(0)
        } else {
            self.time
        }
    }
}

#[derive(Debug)]
pub enum V3Error {
    /// No response / socket error: device unreachable (PROBLEM).
    Timeout(String),
    /// USM Report PDU from agent: config/credential/time issue (UNKNOWN).
    Report { oid: Vec<u32>, message: String, engine: EngineState },
    /// Local verification/decryption/config failure (UNKNOWN).
    Auth(String),
    Other(String),
}
impl V3Error {
    pub fn message(&self) -> String {
        match self {
            V3Error::Timeout(m) | V3Error::Auth(m) | V3Error::Other(m) => m.clone(),
            V3Error::Report { message, .. } => message.clone(),
        }
    }
    pub fn is_timeout(&self) -> bool {
        matches!(self, V3Error::Timeout(_))
    }
}

// ---------- hashing / HMAC / key derivation ----------
fn hash(auth: AuthProto, data: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    match auth {
        AuthProto::Md5 => {
            use md5::Digest as _;
            md5::Md5::digest(data).to_vec()
        }
        AuthProto::Sha1 => {
            use sha1::Digest as _;
            sha1::Sha1::digest(data).to_vec()
        }
        AuthProto::Sha224 => sha2::Sha224::digest(data).to_vec(),
        AuthProto::Sha256 => sha2::Sha256::digest(data).to_vec(),
        AuthProto::Sha384 => sha2::Sha384::digest(data).to_vec(),
        AuthProto::Sha512 => sha2::Sha512::digest(data).to_vec(),
        AuthProto::None => Vec::new(),
    }
}

/// RFC 3414 Appendix A password-to-key: repeat password to 1,048,576
/// octets and hash. Returns Ku (unlocalized).
pub fn password_to_key(auth: AuthProto, password: &[u8]) -> Vec<u8> {
    if password.is_empty() || auth == AuthProto::None {
        return Vec::new();
    }
    let mut buf = vec![0u8; 1_048_576];
    for i in 0..buf.len() {
        buf[i] = password[i % password.len()];
    }
    hash(auth, &buf)
}

/// Kul = H(Ku || engineID || Ku)
pub fn localize_key(auth: AuthProto, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(ku.len() * 2 + engine_id.len());
    data.extend_from_slice(ku);
    data.extend_from_slice(engine_id);
    data.extend_from_slice(ku);
    hash(auth, &data)
}

pub fn localized_key(auth: AuthProto, password: &str, engine_id: &[u8]) -> Vec<u8> {
    let ku = password_to_key(auth, password.as_bytes());
    localize_key(auth, &ku, engine_id)
}

/// Privacy key: localized priv key cut/extended to cipher key size.
/// Extension (only when Kul shorter than needed):
/// - Reeder (Cisco/net-snmp): Kul2 = localize(password_to_key(Kul as
///   password)); append Kul2 (repeat if still short).
/// - Blumenthal: append H(current key material) repeatedly.
pub fn priv_key(
    auth: AuthProto,
    priv_proto: PrivProto,
    priv_password: &str,
    engine_id: &[u8],
) -> Vec<u8> {
    let need = priv_proto.key_len();
    if need == 0 {
        return Vec::new();
    }
    let mut key = localized_key(auth, priv_password, engine_id);
    while key.len() < need {
        if priv_proto.is_blumenthal() {
            let extra = hash(auth, &key);
            key.extend_from_slice(&extra);
        } else {
            // Reeder: treat current key bytes as a new password.
            let ku2 = password_to_key(auth, &key.clone());
            let kul2 = localize_key(auth, &ku2, engine_id);
            key.extend_from_slice(&kul2);
        }
    }
    key.truncate(need);
    key
}

fn hmac(auth: AuthProto, key: &[u8], data: &[u8]) -> Vec<u8> {
    let block = auth.block_len();
    let mut k = vec![0u8; block];
    if key.len() > block {
        let hashed = hash(auth, key);
        k[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = hash(auth, &[ipad.as_slice(), data].concat());
    hash(auth, &[opad.as_slice(), inner.as_slice()].concat())
}

// ---------- privacy ciphers ----------
fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let mut b = aes::cipher::generic_array::GenericArray::clone_from_slice(block);
    match key.len() {
        16 => aes::Aes128::new_from_slice(key).unwrap().encrypt_block(&mut b),
        24 => aes::Aes192::new_from_slice(key).unwrap().encrypt_block(&mut b),
        32 => aes::Aes256::new_from_slice(key).unwrap().encrypt_block(&mut b),
        _ => panic!("bad aes key len"),
    }
    b.into()
}

/// AES CFB128 (RFC 3826). Same routine encrypts and decrypts with the
/// ciphertext feedback taken from the correct side.
fn aes_cfb128(key: &[u8], iv: &[u8; 16], data: &[u8], encrypt: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let ks = aes_encrypt_block(key, &prev);
        let mut block = [0u8; 16];
        for i in 0..chunk.len() {
            block[i] = chunk[i] ^ ks[i];
        }
        out.extend_from_slice(&block[..chunk.len()]);
        if chunk.len() == 16 {
            prev = if encrypt { block } else { chunk.try_into().unwrap() };
        }
    }
    out
}

fn des_cbc(key: &[u8; 8], iv: &[u8; 8], data: &[u8], encrypt: bool) -> Vec<u8> {
    use des::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let cipher = des::Des::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(8) {
        let mut block = [0u8; 8];
        block[..chunk.len()].copy_from_slice(chunk);
        if encrypt {
            for i in 0..8 {
                block[i] ^= prev[i];
            }
            let mut b = des::cipher::generic_array::GenericArray::clone_from_slice(&block);
            cipher.encrypt_block(&mut b);
            prev = b.into();
            out.extend_from_slice(&prev);
        } else {
            let ct = block;
            let mut b = des::cipher::generic_array::GenericArray::clone_from_slice(&block);
            cipher.decrypt_block(&mut b);
            let mut pt: [u8; 8] = b.into();
            for i in 0..8 {
                pt[i] ^= prev[i];
            }
            prev = ct;
            out.extend_from_slice(&pt);
        }
    }
    out
}

/// Encrypt scopedPDU; returns (ciphertext, privacyParameters salt).
fn priv_encrypt(
    cfg: &V3Config,
    key: &[u8],
    boots: i64,
    engine_time: i64,
    salt_counter: &mut u64,
    plaintext: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    *salt_counter = salt_counter.wrapping_add(1);
    match cfg.priv_proto {
        PrivProto::Des => {
            let mut salt = Vec::with_capacity(8);
            salt.extend_from_slice(&(boots as i32).to_be_bytes());
            salt.extend_from_slice(&(*salt_counter as u32).to_be_bytes());
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = key[8 + i] ^ salt[i];
            }
            let mut padded = plaintext.to_vec();
            while padded.len() % 8 != 0 {
                padded.push(0);
            }
            let des_key: [u8; 8] = key[..8].try_into().unwrap();
            (des_cbc(&des_key, &iv, &padded, true), salt)
        }
        PrivProto::Aes128
        | PrivProto::Aes192
        | PrivProto::Aes256
        | PrivProto::Aes192Blumenthal
        | PrivProto::Aes256Blumenthal => {
            let salt = salt_counter.to_be_bytes().to_vec();
            let mut iv = [0u8; 16];
            iv[0..4].copy_from_slice(&(boots as i32).to_be_bytes());
            iv[4..8].copy_from_slice(&(engine_time as i32).to_be_bytes());
            iv[8..16].copy_from_slice(&salt);
            (aes_cfb128(key, &iv, plaintext, true), salt)
        }
        PrivProto::None => (plaintext.to_vec(), Vec::new()),
    }
}

fn priv_decrypt(
    cfg: &V3Config,
    key: &[u8],
    boots: i64,
    engine_time: i64,
    salt: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, V3Error> {
    match cfg.priv_proto {
        PrivProto::Des => {
            if salt.len() != 8 || ciphertext.len() % 8 != 0 {
                return Err(V3Error::Auth(
                    "snmpv3 decryption error: bad DES salt/ciphertext length".into(),
                ));
            }
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = key[8 + i] ^ salt[i];
            }
            let des_key: [u8; 8] = key[..8].try_into().unwrap();
            Ok(des_cbc(&des_key, &iv, ciphertext, false))
        }
        PrivProto::Aes128
        | PrivProto::Aes192
        | PrivProto::Aes256
        | PrivProto::Aes192Blumenthal
        | PrivProto::Aes256Blumenthal => {
            if salt.len() != 8 {
                return Err(V3Error::Auth(
                    "snmpv3 decryption error: bad AES salt length".into(),
                ));
            }
            let mut iv = [0u8; 16];
            iv[0..4].copy_from_slice(&(boots as i32).to_be_bytes());
            iv[4..8].copy_from_slice(&(engine_time as i32).to_be_bytes());
            iv[8..16].copy_from_slice(salt);
            Ok(aes_cfb128(key, &iv, ciphertext, false))
        }
        PrivProto::None => Ok(ciphertext.to_vec()),
    }
}

// ---------- PDU helpers (shared with v2c parsing) ----------
pub fn build_pdu(pdu_tag: u8, req_id: i64, non_rep: i64, max_rep: i64, oids: &[Vec<u32>]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = oid_encode(oid);
        vb.extend(ber_tlv(0x05, &[]));
        varbinds.extend(ber_tlv(0x30, &vb));
    }
    let mut content = Vec::new();
    content.extend(ber_int(req_id));
    content.extend(ber_int(non_rep));
    content.extend(ber_int(max_rep));
    content.extend(ber_tlv(0x30, &varbinds));
    ber_tlv(pdu_tag, &content)
}

/// Parse a PDU at offset; returns (tag, error_status, varbinds).
pub fn parse_pdu(b: &[u8], offset: usize) -> Result<(u8, i64, Vec<(Vec<u32>, SnmpValue)>), String> {
    let (tag, _req, err, vbs) = parse_pdu_full(b, offset)?;
    Ok((tag, err, vbs))
}
/// Parse a PDU; returns (tag, request_id, error_status, varbinds).
pub fn parse_pdu_full(b: &[u8], offset: usize) -> Result<(u8, i64, i64, Vec<(Vec<u32>, SnmpValue)>), String> {
    let (pdu, pcs, _) = ber_read(b, offset).ok_or("snmp malformed pdu")?;
    let mut i = pcs;
    let mut fields = Vec::new();
    for _ in 0..3 {
        let (tag, fcs, ft) = ber_read(b, i).ok_or("snmp malformed pdu field")?;
        fields.push(snmp_parse_value(tag, &b[fcs..i + ft]));
        i += ft;
    }
    let err_status = if let SnmpValue::Int(e) = fields[1] { e } else { 0 };
    let (_, vcs, vtotal) = ber_read(b, i).ok_or("snmp malformed varbinds")?;
    let end = i + vtotal;
    let mut j = vcs;
    let mut out = Vec::new();
    while j < end {
        let (_, vbcs, vbt) = ber_read(b, j).ok_or("snmp malformed varbind")?;
        let (_, ocs, ot) = ber_read(b, vbcs).ok_or("snmp malformed oid")?;
        let oid = oid_decode(&b[ocs..vbcs + ot]);
        let vpos = vbcs + ot;
        let (vtag, vvcs, vt) = ber_read(b, vpos).ok_or("snmp malformed value")?;
        out.push((oid, snmp_parse_value(vtag, &b[vvcs..vpos + vt])));
        j += vbt;
    }
    let req_id = if let SnmpValue::Int(e) = fields[0] { e } else { 0 };
    Ok((pdu, req_id, err_status, out))
}

fn header_len(tlv: &[u8], content_len: usize) -> usize {
    tlv.len() - content_len
}

// ---------- message build / parse ----------
#[derive(Debug)]
pub struct ParsedV3 {
    pub engine: EngineState,
    pub username: String,
    pub flags: u8,
    pub pdu_tag: u8,
    pub error_status: i64,
    pub varbinds: Vec<(Vec<u32>, SnmpValue)>,
    pub context_engine_id: Vec<u8>,
    pub context_name: String,
    pub msg_id: i64,
    pub request_id: i64,
}

/// Build a v3 message. `auth_key`/`priv_key_bytes` are localized keys
/// for `engine.engine_id` (empty when level does not need them).
#[allow(clippy::too_many_arguments)]
pub fn build_message(
    cfg: &V3Config,
    engine: &EngineState,
    auth_key: &[u8],
    priv_key_bytes: &[u8],
    salt_counter: &mut u64,
    msg_id: i64,
    scoped_pdu_plaintext: &[u8],
    reportable: bool,
) -> Vec<u8> {
    let engine_time = engine.projected_time();
    let mut flags = cfg.flags();
    if !reportable {
        flags &= !0x04;
    }
    // msgData
    let (msg_data, priv_params) = if cfg.priv_proto != PrivProto::None {
        let (ct, salt) = priv_encrypt(
            cfg,
            priv_key_bytes,
            engine.boots,
            engine_time,
            salt_counter,
            scoped_pdu_plaintext,
        );
        (ber_tlv(0x04, &ct), salt)
    } else {
        (scoped_pdu_plaintext.to_vec(), Vec::new())
    };
    let auth_params = vec![0u8; cfg.auth.mac_len()];
    // securityParameters SEQ
    let f_engine = ber_tlv(0x04, &engine.engine_id);
    let f_boots = ber_int(engine.boots);
    let f_time = ber_int(engine_time);
    let f_user = ber_tlv(0x04, cfg.username.as_bytes());
    let f_auth = ber_tlv(0x04, &auth_params);
    let f_priv = ber_tlv(0x04, &priv_params);
    let sec_content = [f_engine.as_slice(), &f_boots, &f_time, &f_user, &f_auth, &f_priv].concat();
    let sec_seq = ber_tlv(0x30, &sec_content);
    let sec_params = ber_tlv(0x04, &sec_seq);
    // global data
    let global_content = [
        ber_int(msg_id).as_slice(),
        &ber_int(65507),
        &ber_tlv(0x04, &[flags]),
        &ber_int(3),
    ]
    .concat();
    let global = ber_tlv(0x30, &global_content);
    let version = ber_int(3);
    let body = [version.as_slice(), &global, &sec_params, &msg_data].concat();
    let mut msg = ber_tlv(0x30, &body);
    if cfg.auth != AuthProto::None {
        // offset of authParams content inside msg
        let offset = header_len(&msg, body.len())
            + version.len()
            + global.len()
            + header_len(&sec_params, sec_seq.len())
            + header_len(&sec_seq, sec_content.len())
            + f_engine.len()
            + f_boots.len()
            + f_time.len()
            + f_user.len()
            + header_len(&f_auth, auth_params.len());
        let mac = hmac(cfg.auth, auth_key, &msg);
        msg[offset..offset + cfg.auth.mac_len()].copy_from_slice(&mac[..cfg.auth.mac_len()]);
    }
    msg
}

pub fn scoped_pdu(context_engine_id: &[u8], context_name: &str, pdu: &[u8]) -> Vec<u8> {
    let content = [
        ber_tlv(0x04, context_engine_id).as_slice(),
        &ber_tlv(0x04, context_name.as_bytes()),
        pdu,
    ]
    .concat();
    ber_tlv(0x30, &content)
}

fn read_octet(b: &[u8], i: usize) -> Option<(Vec<u8>, usize)> {
    let (tag, cs, total) = ber_read(b, i)?;
    if tag != 0x04 {
        return None;
    }
    Some((b[cs..i + total].to_vec(), total))
}
fn read_int(b: &[u8], i: usize) -> Option<(i64, usize)> {
    let (tag, cs, total) = ber_read(b, i)?;
    if tag != 0x02 {
        return None;
    }
    match snmp_parse_value(tag, &b[cs..i + total]) {
        SnmpValue::Int(v) => Some((v, total)),
        _ => None,
    }
}

/// Parse + verify + decrypt a v3 message. Keys are derived from cfg
/// passwords localized to the engineID found in the message, so
/// discovery Reports (unknown engine) parse without prior state.
/// A Report PDU arriving noAuth while auth was expected is accepted
/// here and surfaced via pdu_tag=0xa8 for the caller to map; a
/// non-Report unauthenticated response is rejected.
pub fn parse_message(cfg: &V3Config, b: &[u8]) -> Result<ParsedV3, V3Error> {
    let malformed = |m: &str| V3Error::Other(format!("snmpv3 malformed message: {m}"));
    let (_, cs, _) = ber_read(b, 0).ok_or_else(|| malformed("outer"))?;
    let (version, t) = read_int(b, cs).ok_or_else(|| malformed("version"))?;
    if version != 3 {
        return Err(malformed("version != 3"));
    }
    let mut i = cs + t;
    // global data SEQ
    let (_, gcs, gt) = ber_read(b, i).ok_or_else(|| malformed("global"))?;
    let mut j = gcs;
    let (msg_id, t) = read_int(b, j).ok_or_else(|| malformed("msgID"))?;
    j += t;
    let (_max_size, t) = read_int(b, j).ok_or_else(|| malformed("msgMaxSize"))?;
    j += t;
    let (flags_bytes, t) = read_octet(b, j).ok_or_else(|| malformed("msgFlags"))?;
    j += t;
    let flags = flags_bytes.first().copied().unwrap_or(0);
    let (sec_model, _t) = read_int(b, j).ok_or_else(|| malformed("securityModel"))?;
    if sec_model != 3 {
        return Err(malformed("securityModel != 3 (USM)"));
    }
    i += gt;
    // securityParameters OCTET STRING wrapping a SEQ
    let sec_tlv_start = i;
    let (sec_raw, t) = read_octet(b, i).ok_or_else(|| malformed("securityParameters"))?;
    let sec_content_start = sec_tlv_start + (t - sec_raw.len());
    i += t;
    let (_, scs, _) = ber_read(&sec_raw, 0).ok_or_else(|| malformed("secParams seq"))?;
    let mut k = scs;
    let (engine_id, t) = read_octet(&sec_raw, k).ok_or_else(|| malformed("engineID"))?;
    k += t;
    let (boots, t) = read_int(&sec_raw, k).ok_or_else(|| malformed("engineBoots"))?;
    k += t;
    let (etime, t) = read_int(&sec_raw, k).ok_or_else(|| malformed("engineTime"))?;
    k += t;
    let (user_bytes, t) = read_octet(&sec_raw, k).ok_or_else(|| malformed("userName"))?;
    k += t;
    let auth_params_offset_in_sec = k; // offset of authParams TLV in sec_raw
    let (auth_params, t) = read_octet(&sec_raw, k).ok_or_else(|| malformed("authParams"))?;
    k += t;
    let (priv_params, _t) = read_octet(&sec_raw, k).ok_or_else(|| malformed("privParams"))?;
    let engine = EngineState {
        engine_id: engine_id.clone(),
        boots,
        time: etime,
        learned_unix: now(),
    };
    let auth_flag = flags & 0x01 != 0;
    let priv_flag = flags & 0x02 != 0;
    // Verify authentication when present.
    if auth_flag {
        if cfg.auth == AuthProto::None {
            return Err(V3Error::Auth(
                "snmpv3 authentication failure: agent sent auth but config is noAuth".into(),
            ));
        }
        if auth_params.len() != cfg.auth.mac_len() {
            return Err(V3Error::Auth(format!(
                "snmpv3 authentication failure: authParams length {} != expected {} for {}",
                auth_params.len(),
                cfg.auth.mac_len(),
                cfg.auth.name()
            )));
        }
        let auth_content_offset = sec_content_start + auth_params_offset_in_sec
            + (ber_tlv(0x04, &auth_params).len() - auth_params.len());
        let mut zeroed = b.to_vec();
        for x in &mut zeroed[auth_content_offset..auth_content_offset + auth_params.len()] {
            *x = 0;
        }
        let auth_key = localized_key(cfg.auth, &cfg.auth_password, &engine_id);
        let mac = hmac(cfg.auth, &auth_key, &zeroed);
        if mac[..auth_params.len()] != auth_params[..] {
            return Err(V3Error::Auth(
                "snmpv3 authentication failure: wrong digest (check auth protocol/password and engineID)".into(),
            ));
        }
    }
    // msgData
    let (data_tag, dcs, dtotal) = ber_read(b, i).ok_or_else(|| malformed("msgData"))?;
    let scoped_bytes: Vec<u8> = if priv_flag {
        if data_tag != 0x04 {
            return Err(malformed("priv flag set but msgData not encrypted octet string"));
        }
        if cfg.priv_proto == PrivProto::None {
            return Err(V3Error::Auth(
                "snmpv3 decryption error: agent sent priv but config is noPriv".into(),
            ));
        }
        let key = priv_key(cfg.auth, cfg.priv_proto, cfg.effective_priv_password(), &engine_id);
        priv_decrypt(cfg, &key, boots, etime, &priv_params, &b[dcs..i + dtotal])?
    } else {
        if cfg.priv_proto != PrivProto::None && data_tag == 0x30 {
            // Plaintext scopedPDU while authPriv configured: only acceptable
            // for a Report PDU (agent could not encrypt); checked below.
        }
        b[i..i + dtotal].to_vec()
    };
    // scopedPDU SEQ: contextEngineID, contextName, PDU
    let (stag, scs2, _) = ber_read(&scoped_bytes, 0)
        .ok_or_else(|| V3Error::Auth("snmpv3 decryption error: scopedPDU not BER (wrong priv protocol/password?)".into()))?;
    if stag != 0x30 {
        return Err(V3Error::Auth(
            "snmpv3 decryption error: scopedPDU not a sequence (wrong priv protocol/password?)".into(),
        ));
    }
    let (ctx_engine, t) = read_octet(&scoped_bytes, scs2)
        .ok_or_else(|| malformed("contextEngineID"))?;
    let mut p = scs2 + t;
    let (ctx_name, t) = read_octet(&scoped_bytes, p).ok_or_else(|| malformed("contextName"))?;
    p += t;
    let (pdu_tag, request_id, error_status, varbinds) =
        parse_pdu_full(&scoped_bytes, p).map_err(|e| V3Error::Other(format!("snmpv3 {e}")))?;
    // Unauthenticated / unencrypted non-Report response while auth/priv
    // configured must not be trusted as OK data.
    if pdu_tag != 0xa8 {
        if cfg.auth != AuthProto::None && !auth_flag {
            return Err(V3Error::Auth(
                "snmpv3 authentication failure: unauthenticated response to auth request".into(),
            ));
        }
        if cfg.priv_proto != PrivProto::None && !priv_flag {
            return Err(V3Error::Auth(
                "snmpv3 decryption error: plaintext response to authPriv request".into(),
            ));
        }
    }
    Ok(ParsedV3 {
        engine,
        username: String::from_utf8_lossy(&user_bytes).to_string(),
        flags,
        pdu_tag,
        error_status,
        varbinds,
        context_engine_id: ctx_engine,
        context_name: String::from_utf8_lossy(&ctx_name).to_string(),
        msg_id,
        request_id,
    })
}

pub fn report_message(oid: &[u32]) -> String {
    let base = [1, 3, 6, 1, 6, 3, 15, 1, 1];
    if oid.len() >= 10 && oid[..9] == base {
        return match oid[9] {
            1 => "snmpv3 report: unsupported security level (usmStatsUnsupportedSecLevels) - check auth/priv combination on device".into(),
            2 => "snmpv3 report: not in time window (usmStatsNotInTimeWindows) - engine boots/time resync failed".into(),
            3 => "snmpv3 report: unknown user name (usmStatsUnknownUserNames) - check username on device".into(),
            4 => "snmpv3 report: unknown engine ID (usmStatsUnknownEngineIDs)".into(),
            5 => "snmpv3 report: wrong digest (usmStatsWrongDigests) - check auth protocol/password".into(),
            6 => "snmpv3 report: decryption error (usmStatsDecryptionErrors) - check priv protocol/password".into(),
            _ => format!("snmpv3 report: usmStats oid {}", oid.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")),
        };
    }
    format!(
        "snmpv3 report pdu oid {}",
        oid.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".")
    )
}

fn is_report_oid(oid: &[u32], n: u32) -> bool {
    oid.len() >= 10 && oid[..9] == [1, 3, 6, 1, 6, 3, 15, 1, 1] && oid[9] == n
}

// ---------- session ----------
pub struct V3Session {
    pub cfg: V3Config,
    pub engine: EngineState,
    salt_counter: u64,
    msg_id: i64,
}
impl V3Session {
    pub fn new(cfg: V3Config, engine: EngineState) -> V3Session {
        let mut seed = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut seed);
        V3Session {
            cfg,
            engine,
            salt_counter: u64::from_be_bytes(seed),
            msg_id: (now() % 1_000_000_000) + (rand::random::<u16>() as i64),
        }
    }
    fn next_msg_id(&mut self) -> i64 {
        self.msg_id = self.msg_id.wrapping_add(1);
        if self.msg_id <= 0 {
            self.msg_id = 1;
        }
        self.msg_id
    }
    fn keys(&self) -> (Vec<u8>, Vec<u8>) {
        let auth_key = if self.cfg.auth != AuthProto::None {
            localized_key(self.cfg.auth, &self.cfg.auth_password, &self.engine.engine_id)
        } else {
            Vec::new()
        };
        let priv_k = if self.cfg.priv_proto != PrivProto::None {
            priv_key(
                self.cfg.auth,
                self.cfg.priv_proto,
                self.cfg.effective_priv_password(),
                &self.engine.engine_id,
            )
        } else {
            Vec::new()
        };
        (auth_key, priv_k)
    }
    fn exchange(&mut self, sock: &UdpSocket, packet: &[u8], timeout: Duration) -> Result<ParsedV3, V3Error> {
        sock.set_read_timeout(Some(timeout)).ok();
        sock.send(packet)
            .map_err(|e| V3Error::Timeout(format!("snmpv3 send: {e}")))?;
        let mut buf = [0u8; 65535];
        let n = sock
            .recv(&mut buf)
            .map_err(|e| V3Error::Timeout(format!("snmpv3 no response: {e}")))?;
        parse_message(&self.cfg, &buf[..n])
    }
    /// Engine discovery: noAuthNoPriv probe with empty engineID.
    fn discover(&mut self, sock: &UdpSocket, timeout: Duration) -> Result<(), V3Error> {
        let probe_cfg = V3Config {
            username: String::new(),
            auth: AuthProto::None,
            auth_password: String::new(),
            priv_proto: PrivProto::None,
            priv_password: String::new(),
            context_name: String::new(),
        };
        let empty_engine = EngineState::default();
        let pdu = build_pdu(0xa0, self.next_msg_id(), 0, 0, &[vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0]]);
        let scoped = scoped_pdu(&[], "", &pdu);
        let mut salt = self.salt_counter;
        let packet = build_message(
            &probe_cfg,
            &empty_engine,
            &[],
            &[],
            &mut salt,
            self.next_msg_id(),
            &scoped,
            true,
        );
        // Parse with probe cfg (no auth expected on the Report).
        sock.set_read_timeout(Some(timeout)).ok();
        sock.send(&packet)
            .map_err(|e| V3Error::Timeout(format!("snmpv3 discovery send: {e}")))?;
        let mut buf = [0u8; 65535];
        let n = sock
            .recv(&mut buf)
            .map_err(|e| V3Error::Timeout(format!("snmpv3 discovery no response: {e}")))?;
        let parsed = parse_message(&probe_cfg, &buf[..n])?;
        if !parsed.engine.known() {
            return Err(V3Error::Other(
                "snmpv3 discovery: agent response carried no engineID".into(),
            ));
        }
        self.engine = parsed.engine;
        Ok(())
    }
    /// One request with discovery + one resync retry on
    /// notInTimeWindow / unknownEngineIDs.
    pub fn request(
        &mut self,
        host: &str,
        port: u16,
        pdu_tag: u8,
        oids: &[Vec<u32>],
        non_rep: i64,
        max_rep: i64,
        timeout: Duration,
    ) -> Result<Vec<(Vec<u32>, SnmpValue)>, V3Error> {
        self.cfg.validate().map_err(V3Error::Auth)?;
        let addrs = resolve_host(host, port).map_err(V3Error::Other)?;
        let addr = addrs[0];
        let sock = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" })
            .map_err(|e| V3Error::Other(format!("snmpv3 socket: {e}")))?;
        sock.connect(addr)
            .map_err(|e| V3Error::Timeout(format!("snmpv3 connect {addr}: {e}")))?;
        if !self.engine.known() {
            self.discover(&sock, timeout)?;
        }
        for attempt in 0..2 {
            let (auth_key, priv_k) = self.keys();
            let pdu = build_pdu(pdu_tag, self.next_msg_id(), non_rep, max_rep, oids);
            let ctx_engine = self.engine.engine_id.clone();
            let scoped = scoped_pdu(&ctx_engine, &self.cfg.context_name, &pdu);
            let msg_id = self.next_msg_id();
            let packet = build_message(
                &self.cfg,
                &self.engine,
                &auth_key,
                &priv_k,
                &mut self.salt_counter,
                msg_id,
                &scoped,
                true,
            );
            let parsed = self.exchange(&sock, &packet, timeout)?;
            if parsed.pdu_tag == 0xa8 {
                // Report PDU
                let oid = parsed
                    .varbinds
                    .first()
                    .map(|(o, _)| o.clone())
                    .unwrap_or_default();
                let resyncable = is_report_oid(&oid, 2) || is_report_oid(&oid, 4);
                if resyncable && attempt == 0 && parsed.engine.known() {
                    // Adopt agent boots/time (and engineID) and retry once.
                    self.engine = parsed.engine;
                    continue;
                }
                if parsed.engine.known() {
                    self.engine = parsed.engine;
                }
                return Err(V3Error::Report {
                    message: report_message(&oid),
                    oid,
                    engine: self.engine.clone(),
                });
            }
            if parsed.pdu_tag != 0xa2 {
                return Err(V3Error::Other(format!(
                    "snmpv3 unexpected pdu {:#x}",
                    parsed.pdu_tag
                )));
            }
            if parsed.error_status != 0 {
                return Err(V3Error::Other(format!(
                    "snmpv3 error-status {}",
                    parsed.error_status
                )));
            }
            // Refresh cached boots/time from the authenticated response.
            if parsed.engine.known() {
                self.engine = parsed.engine;
            }
            return Ok(parsed.varbinds);
        }
        Err(V3Error::Other("snmpv3 resync retry exhausted".into()))
    }
    pub fn get(
        &mut self,
        host: &str,
        port: u16,
        oids: &[Vec<u32>],
        timeout: Duration,
        retries: u32,
    ) -> Result<Vec<(Vec<u32>, SnmpValue)>, V3Error> {
        let mut last: Option<V3Error> = None;
        for _ in 0..=retries {
            match self.request(host, port, 0xa0, oids, 0, 0, timeout) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let retryable = e.is_timeout();
                    last = Some(e);
                    if !retryable {
                        break;
                    }
                }
            }
        }
        Err(last.unwrap())
    }
    pub fn walk(
        &mut self,
        host: &str,
        port: u16,
        base: &[u32],
        timeout: Duration,
        max_rows: usize,
    ) -> Result<Vec<(Vec<u32>, SnmpValue)>, V3Error> {
        let mut out = Vec::new();
        let mut cur = base.to_vec();
        loop {
            let resp = match self.request(host, port, 0xa5, std::slice::from_ref(&cur), 0, 25, timeout) {
                Ok(r) => r,
                Err(e) if e.is_timeout() => {
                    self.request(host, port, 0xa1, std::slice::from_ref(&cur), 0, 0, timeout)?
                }
                Err(e) => return Err(e),
            };
            if resp.is_empty() {
                break;
            }
            let mut progressed = false;
            for (oid, val) in resp {
                if oid.len() > base.len() && oid[..base.len()] == *base && !matches!(val, SnmpValue::Null) {
                    cur = oid.clone();
                    out.push((oid, val));
                    progressed = true;
                    if out.len() >= max_rows {
                        return Ok(out);
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hexs(b: &[u8]) -> String {
        hex::encode(b)
    }
    #[test]
    fn rfc3414_password_to_key_vectors() {
        // RFC 3414 Appendix A.3, password "maplesyrup",
        // engineID 00:00:00:00:00:00:00:00:00:00:00:02
        let eid = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let ku_md5 = password_to_key(AuthProto::Md5, b"maplesyrup");
        assert_eq!(hexs(&ku_md5), "9faf3283884e92834ebc9847d8edd963");
        assert_eq!(
            hexs(&localize_key(AuthProto::Md5, &ku_md5, &eid)),
            "526f5eed9fcce26f8964c2930787d82b"
        );
        let ku_sha = password_to_key(AuthProto::Sha1, b"maplesyrup");
        assert_eq!(hexs(&ku_sha), "9fb5cc0381497b3793528939ff788d5d79145211");
        assert_eq!(
            hexs(&localize_key(AuthProto::Sha1, &ku_sha, &eid)),
            "6695febc9288e36282235fc7151f128497b38f3f"
        );
    }
    #[test]
    fn sha2_localized_key_vectors() {
        // Same inputs, SHA-2 hashes (RFC 7860 derivation). Expected values
        // computed independently with Python hashlib.
        let eid = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        for (auth, ku, kul) in [
            (AuthProto::Sha224,
             "282a5867ee9aac639ad59df9572c7d3ac0fbc13a905b6df07dbbf00b",
             "0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674"),
            (AuthProto::Sha256,
             "ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac",
             "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"),
            (AuthProto::Sha384,
             "e06eccdf2c68a06ed034723c9c26e0db3b669e1e2efed49150b55377a2e98f383c86fb836857444654b287c93f51ff64",
             "3b298f16164a11184279d5432bf169e2d2a48307de02b3d3f7e2b4f36eb6f0455a53689a3937eea07319a633d2ccba78"),
            (AuthProto::Sha512,
             "7e4396de5aadc77be853819b98c9406265b3a9c37cc3176569847a4e4f6fba63dd3a73d04924d31a63f95a601f9385af6be4ed1b37f87d040f7c6ed6f8d38a91",
             "22a5a36cedfcc085807a128d7bc6c2382167ad6c0dbc5fdff856740f3d84c099ad1ea87a8db096714d9788bd544047c9021e4229ce27e4c0a69250adfcffbb0b"),
        ] {
            let k = password_to_key(auth, b"maplesyrup");
            assert_eq!(hexs(&k), ku, "{auth:?} Ku");
            assert_eq!(hexs(&localize_key(auth, &k, &eid)), kul, "{auth:?} Kul");
            assert_eq!(k.len(), auth.key_len());
        }
        // RFC 7860 MAC truncation lengths
        assert_eq!(AuthProto::Sha224.mac_len(), 16);
        assert_eq!(AuthProto::Sha256.mac_len(), 24);
        assert_eq!(AuthProto::Sha384.mac_len(), 32);
        assert_eq!(AuthProto::Sha512.mac_len(), 48);
        assert_eq!(AuthProto::Md5.mac_len(), 12);
        assert_eq!(AuthProto::Sha1.mac_len(), 12);
    }
    #[test]
    fn priv_key_extension_schemes() {
        let eid = [0x80u8, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04];
        // SHA256 Kul is already 32 bytes: AES256 needs no extension.
        let kul = localized_key(AuthProto::Sha256, "privpassword", &eid);
        assert_eq!(priv_key(AuthProto::Sha256, PrivProto::Aes256, "privpassword", &eid), kul);
        // MD5 Kul 16 < 24/32: Reeder and Blumenthal differ, both right length,
        // both start with Kul.
        for p in [PrivProto::Aes192, PrivProto::Aes256, PrivProto::Aes192Blumenthal, PrivProto::Aes256Blumenthal] {
            let k = priv_key(AuthProto::Md5, p, "privpassword", &eid);
            assert_eq!(k.len(), p.key_len(), "{p:?}");
            assert_eq!(&k[..16], &localized_key(AuthProto::Md5, "privpassword", &eid)[..]);
        }
        assert_ne!(
            priv_key(AuthProto::Md5, PrivProto::Aes256, "privpassword", &eid),
            priv_key(AuthProto::Md5, PrivProto::Aes256Blumenthal, "privpassword", &eid)
        );
        // DES/AES128 = first 16 of Kul
        let kul_sha = localized_key(AuthProto::Sha1, "privpassword", &eid);
        assert_eq!(priv_key(AuthProto::Sha1, PrivProto::Des, "privpassword", &eid), &kul_sha[..16]);
        assert_eq!(priv_key(AuthProto::Sha1, PrivProto::Aes128, "privpassword", &eid), &kul_sha[..16]);
    }
    #[test]
    fn des_cbc_known_vector_and_roundtrip() {
        // FIPS DES example: key 0123456789ABCDEF, "Now is t", IV=0 (ECB block)
        let key: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let ct = des_cbc(&key, &[0u8; 8], b"Now is t", true);
        assert_eq!(hexs(&ct), "3fa40e8a984d4815");
        assert_eq!(des_cbc(&key, &[0u8; 8], &ct, false), b"Now is t");
    }
    #[test]
    fn aes_cfb128_nist_vector_and_roundtrip() {
        // NIST SP 800-38A F.3.13 CFB128-AES128
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap().try_into().unwrap();
        let pt = hex::decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let ct = aes_cfb128(&key, &iv, &pt, true);
        assert_eq!(hexs(&ct), "3b3fd92eb72dad20333449f8e83cfb4a");
        assert_eq!(aes_cfb128(&key, &iv, &ct, false), pt);
        // AES192/256 partial-block roundtrip
        for klen in [24usize, 32] {
            let k = vec![0x42u8; klen];
            let data = b"scoped pdu bytes not multiple of block!!";
            let c = aes_cfb128(&k, &iv, data, true);
            assert_eq!(aes_cfb128(&k, &iv, &c, false), data);
        }
    }
    fn test_cfg(auth: AuthProto, priv_proto: PrivProto) -> V3Config {
        V3Config {
            username: "monitor".into(),
            auth,
            auth_password: "authpassword".into(),
            priv_proto,
            priv_password: "privpassword".into(),
            context_name: String::new(),
        }
    }
    fn test_engine() -> EngineState {
        EngineState {
            engine_id: vec![0x80, 0x00, 0x1f, 0x88, 0x80, 0x01, 0x02, 0x03],
            boots: 3,
            time: 12345,
            learned_unix: now(),
        }
    }
    /// Build an agent-style Response message with the same USM code.
    /// NOTE: shared-code fixture — proves internal consistency only,
    /// not independent interop (see CAPTURE-LOG.md).
    fn agent_response(cfg: &V3Config, engine: &EngineState, varbinds: &[u8]) -> Vec<u8> {
        let mut pdu_content = Vec::new();
        pdu_content.extend(ber_int(77));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_tlv(0x30, varbinds));
        let pdu = ber_tlv(0xa2, &pdu_content);
        let scoped = scoped_pdu(&engine.engine_id, &cfg.context_name, &pdu);
        let auth_key = localized_key(cfg.auth, &cfg.auth_password, &engine.engine_id);
        let priv_k = priv_key(cfg.auth, cfg.priv_proto, cfg.effective_priv_password(), &engine.engine_id);
        let mut salt = 0x0102030405060708u64;
        build_message(cfg, engine, &auth_key, &priv_k, &mut salt, 99, &scoped, false)
    }
    #[test]
    fn message_roundtrip_authpriv_combos() {
        let vb = ber_tlv(0x30, &[oid_encode(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            ber_tlv(0x04, b"FakeSwitch v3")].concat());
        for (auth, priv_proto) in [
            (AuthProto::Sha1, PrivProto::Aes128),
            (AuthProto::Sha256, PrivProto::Aes256),
            (AuthProto::Md5, PrivProto::Des),
            (AuthProto::Sha512, PrivProto::Aes256Blumenthal),
            (AuthProto::Sha224, PrivProto::Aes192),
            (AuthProto::Sha384, PrivProto::None),
            (AuthProto::None, PrivProto::None),
        ] {
            let cfg = test_cfg(auth, priv_proto);
            let engine = test_engine();
            let packet = agent_response(&cfg, &engine, &vb);
            let parsed = parse_message(&cfg, &packet)
                .unwrap_or_else(|e| panic!("{auth:?}/{priv_proto:?}: {}", e.message()));
            assert_eq!(parsed.pdu_tag, 0xa2);
            assert_eq!(parsed.engine.engine_id, engine.engine_id);
            assert_eq!(parsed.engine.boots, 3);
            assert!(matches!(&parsed.varbinds[0].1, SnmpValue::Str(s) if s == "FakeSwitch v3"));
            // Request build also parses (agent-side view, same code)
            let mut session = V3Session::new(cfg.clone(), engine.clone());
            let (ak, pk) = session.keys();
            let pdu = build_pdu(0xa5, 5, 0, 25, &[vec![1, 3, 6, 1, 2, 1, 2, 2, 1]]);
            let scoped = scoped_pdu(&engine.engine_id, "", &pdu);
            let req = build_message(&cfg, &engine, &ak, &pk, &mut session.salt_counter, 5, &scoped, true);
            let parsed_req = parse_message(&cfg, &req).unwrap();
            assert_eq!(parsed_req.pdu_tag, 0xa5);
            assert_eq!(parsed_req.flags & 0x04, 0x04, "reportable flag");
        }
    }
    #[test]
    fn wrong_digest_and_wrong_priv_password_detected() {
        let vb = ber_tlv(0x30, &[oid_encode(&[1, 3, 6, 1, 2, 1, 1, 1, 0]),
            ber_tlv(0x04, b"FakeSwitch")].concat());
        let cfg = test_cfg(AuthProto::Sha1, PrivProto::Aes128);
        let engine = test_engine();
        let mut packet = agent_response(&cfg, &engine, &vb);
        // Tamper last byte (inside encrypted scopedPDU): digest must fail.
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        match parse_message(&cfg, &packet) {
            Err(V3Error::Auth(m)) => assert!(m.contains("wrong digest"), "{m}"),
            other => panic!("expected auth error, got {other:?}"),
        }
        // Wrong auth password on client side
        let good = agent_response(&cfg, &engine, &vb);
        let mut bad_cfg = cfg.clone();
        bad_cfg.auth_password = "wrongpassword".into();
        assert!(matches!(parse_message(&bad_cfg, &good), Err(V3Error::Auth(_))));
        // Wrong priv password (auth ok, decrypt garbage -> scopedPDU error)
        let mut bad_priv = cfg.clone();
        bad_priv.priv_password = "wrongprivpass".into();
        match parse_message(&bad_priv, &good) {
            Err(V3Error::Auth(m)) => assert!(m.contains("decryption"), "{m}"),
            other => panic!("expected decryption error, got {other:?}"),
        }
    }
    #[test]
    fn report_pdu_parse_and_mapping() {
        // Agent Report: unknownUserNames, noAuth, with engine secParams.
        let engine = test_engine();
        let report_cfg = V3Config {
            username: "monitor".into(),
            auth: AuthProto::None,
            auth_password: String::new(),
            priv_proto: PrivProto::None,
            priv_password: String::new(),
            context_name: String::new(),
        };
        let vb = ber_tlv(0x30, &[oid_encode(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0]),
            ber_tlv(0x41, &[0, 0, 0, 1])].concat());
        let mut pdu_content = Vec::new();
        pdu_content.extend(ber_int(7));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_int(0));
        pdu_content.extend(ber_tlv(0x30, &vb));
        let pdu = ber_tlv(0xa8, &pdu_content);
        let scoped = scoped_pdu(&engine.engine_id, "", &pdu);
        let mut salt = 1u64;
        let packet = build_message(&report_cfg, &engine, &[], &[], &mut salt, 7, &scoped, false);
        // Client cfg expects authPriv: Report must still parse for mapping.
        let client_cfg = test_cfg(AuthProto::Sha1, PrivProto::Aes128);
        let parsed = parse_message(&client_cfg, &packet).unwrap();
        assert_eq!(parsed.pdu_tag, 0xa8);
        assert_eq!(parsed.engine.engine_id, engine.engine_id);
        let msg = report_message(&parsed.varbinds[0].0);
        assert!(msg.contains("unknown user"), "{msg}");
        assert!(report_message(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0]).contains("not in time window"));
        assert!(report_message(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0]).contains("wrong digest"));
        assert!(report_message(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0]).contains("decryption error"));
        assert!(report_message(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]).contains("unknown engine"));
        assert!(report_message(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0]).contains("unsupported security level"));
    }
    #[test]
    fn discovery_probe_shape() {
        // Probe: empty engineID/user, noAuth, reportable, GET PDU.
        let probe_cfg = V3Config {
            username: String::new(),
            auth: AuthProto::None,
            auth_password: String::new(),
            priv_proto: PrivProto::None,
            priv_password: String::new(),
            context_name: String::new(),
        };
        let empty = EngineState::default();
        let pdu = build_pdu(0xa0, 1, 0, 0, &[vec![1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0]]);
        let scoped = scoped_pdu(&[], "", &pdu);
        let mut salt = 1u64;
        let packet = build_message(&probe_cfg, &empty, &[], &[], &mut salt, 1, &scoped, true);
        let parsed = parse_message(&probe_cfg, &packet).unwrap();
        assert_eq!(parsed.pdu_tag, 0xa0);
        assert!(parsed.engine.engine_id.is_empty());
        assert_eq!(parsed.flags, 0x04);
    }
    #[test]
    fn config_validation() {
        assert!(test_cfg(AuthProto::Sha1, PrivProto::Aes128).validate().is_ok());
        assert!(test_cfg(AuthProto::None, PrivProto::Aes128).validate().is_err());
        let mut short = test_cfg(AuthProto::Sha1, PrivProto::Aes128);
        short.auth_password = "short".into();
        assert!(short.validate().is_err());
        assert_eq!(AuthProto::parse("SHA-256"), Some(AuthProto::Sha256));
        assert_eq!(AuthProto::parse("sha"), Some(AuthProto::Sha1));
        assert_eq!(PrivProto::parse("aes"), Some(PrivProto::Aes128));
        assert_eq!(PrivProto::parse("aes256-blumenthal"), Some(PrivProto::Aes256Blumenthal));
        assert_eq!(PrivProto::parse("bogus"), None);
    }
    #[test]
    fn engine_time_projection() {
        let mut e = test_engine();
        e.learned_unix = now() - 100;
        assert_eq!(e.projected_time(), e.time + 100);
    }
}
