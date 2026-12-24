//! Zone signing with `hickory-proto` (an implementation independent of
//! `dnscraft-proto`). Signing happens at test time with explicit inception and
//! expiration timestamps, so tests can create expired signatures deterministically.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::crypto::{Digest, EcdsaSigningKey, Ed25519SigningKey, RsaSigningKey};
use hickory_proto::dnssec::rdata::{
    DNSKEY, DNSSECRData, DS, NSEC, NSEC3, NSEC3PARAM, RRSIG, SigInput,
};
use hickory_proto::dnssec::{
    Algorithm, DigestType, DnsSecError, DnsSecResult, Nsec3HashAlgorithm, PublicKeyBuf, SigningKey,
    TBS,
};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use rustls_pki_types::PrivatePkcs8KeyDer;

use crate::TestkitError;
use crate::zone::{DenialChain, Zone};

/// TTL of generated DNSSEC records (the SOA minimum of the testkit zones).
const DNSSEC_TTL: u32 = 60;

/// First embedded RSA-2048 test key (PKCS#8, test-only, not secret).
const RSA_KEY_A: &[u8] = include_bytes!("keys/rsa2048.pk8.der");

/// Second embedded RSA-2048 test key, used as the decoy for "DS without key".
const RSA_KEY_B: &[u8] = include_bytes!("keys/rsa2048b.pk8.der");

fn signing_error(error: impl std::fmt::Display) -> TestkitError {
    TestkitError::Signing(error.to_string())
}

/// Current Unix time in seconds (saturating at `u32::MAX`).
pub fn unix_now() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// Signature algorithm of a [`ZoneKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SigAlgorithm {
    /// ECDSA P-256 with SHA-256 (algorithm 13), the default.
    #[default]
    EcdsaP256Sha256,
    /// ECDSA P-384 with SHA-384 (algorithm 14).
    EcdsaP384Sha384,
    /// RSA with SHA-256 (algorithm 8), 2048-bit embedded test key.
    RsaSha256,
    /// RSA with SHA-512 (algorithm 10), 2048-bit embedded test key.
    RsaSha512,
    /// RSA with SHA-256 (algorithm 8), 1024-bit embedded test key: below
    /// the RFC 8624 validator policy floor of 2048 bits. ring refuses to
    /// sign with such keys, so this uses a small self-contained signer; the
    /// resolver must downgrade zones signed by it to Insecure, never Secure.
    RsaSha256Weak,
    /// Ed25519 (algorithm 15).
    Ed25519,
}

impl SigAlgorithm {
    /// The DNSSEC algorithm number.
    pub fn number(self) -> u8 {
        match self {
            Self::EcdsaP256Sha256 => 13,
            Self::EcdsaP384Sha384 => 14,
            Self::RsaSha256 | Self::RsaSha256Weak => 8,
            Self::RsaSha512 => 10,
            Self::Ed25519 => 15,
        }
    }

    fn hickory(self) -> Algorithm {
        match self {
            Self::EcdsaP256Sha256 => Algorithm::ECDSAP256SHA256,
            Self::EcdsaP384Sha384 => Algorithm::ECDSAP384SHA384,
            Self::RsaSha256 | Self::RsaSha256Weak => Algorithm::RSASHA256,
            Self::RsaSha512 => Algorithm::RSASHA512,
            Self::Ed25519 => Algorithm::ED25519,
        }
    }
}

/// A combined signing key (CSK): one key with the zone and SEP flags (DNSKEY
/// flags 257) that signs every RRset of a zone including the DNSKEY RRset.
pub struct ZoneKey {
    key: Box<dyn SigningKey>,
    dnskey: DNSKEY,
    algorithm: SigAlgorithm,
}

impl std::fmt::Debug for ZoneKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneKey")
            .field("algorithm", &self.algorithm)
            .field("key_tag", &self.key_tag())
            .finish()
    }
}

impl ZoneKey {
    /// Generates a fresh key (ECDSA, Ed25519) or loads the embedded RSA test
    /// key (ring cannot generate RSA keys, so all RSA keys of one run are equal).
    pub fn generate(algorithm: SigAlgorithm) -> Result<Self, TestkitError> {
        Self::build(algorithm, RSA_KEY_A)
    }

    /// Like [`generate`](Self::generate) but guaranteed to differ from the
    /// RSA key of `generate` (used for DS records that match no published key).
    pub fn generate_decoy(algorithm: SigAlgorithm) -> Result<Self, TestkitError> {
        Self::build(algorithm, RSA_KEY_B)
    }

    fn build(algorithm: SigAlgorithm, rsa_der: &'static [u8]) -> Result<Self, TestkitError> {
        let key: Box<dyn SigningKey> = match algorithm {
            SigAlgorithm::EcdsaP256Sha256 | SigAlgorithm::EcdsaP384Sha384 => {
                let alg = algorithm.hickory();
                let der = EcdsaSigningKey::generate_pkcs8(alg).map_err(signing_error)?;
                Box::new(EcdsaSigningKey::from_pkcs8(&der, alg).map_err(signing_error)?)
            }
            SigAlgorithm::Ed25519 => {
                let der = Ed25519SigningKey::generate_pkcs8().map_err(signing_error)?;
                Box::new(Ed25519SigningKey::from_pkcs8(&der).map_err(signing_error)?)
            }
            SigAlgorithm::RsaSha256 | SigAlgorithm::RsaSha512 => Box::new(
                RsaSigningKey::from_pkcs8(&PrivatePkcs8KeyDer::from(rsa_der), algorithm.hickory())
                    .map_err(signing_error)?,
            ),
            SigAlgorithm::RsaSha256Weak => Box::new(WeakRsaSigningKey::new()?),
        };
        let public = key.to_public_key().map_err(signing_error)?;
        let dnskey = DNSKEY::from_key(&public);
        Ok(Self {
            key,
            dnskey,
            algorithm,
        })
    }

    /// The algorithm of the key.
    pub fn algorithm(&self) -> SigAlgorithm {
        self.algorithm
    }

    /// The public DNSKEY data (flags 257).
    pub fn dnskey(&self) -> &DNSKEY {
        &self.dnskey
    }

    /// The key tag of the DNSKEY.
    pub fn key_tag(&self) -> u16 {
        self.dnskey.calculate_key_tag().unwrap_or(0)
    }

    /// The DNSKEY as a record owned by `owner`.
    pub fn dnskey_record(&self, owner: &Name) -> Record {
        Record::from_rdata(
            owner.clone(),
            DNSSEC_TTL,
            RData::DNSSEC(DNSSECRData::DNSKEY(self.dnskey.clone())),
        )
    }

    /// The SHA-256 DS data for this key at zone `owner`.
    pub fn ds(&self, owner: &Name) -> Result<DS, TestkitError> {
        let digest = self
            .dnskey
            .to_digest(owner, DigestType::SHA256)
            .map_err(signing_error)?;
        Ok(DS::new(
            self.key_tag(),
            self.algorithm.hickory(),
            DigestType::SHA256,
            digest.as_ref().to_vec(),
        ))
    }

    /// The SHA-256 DS as a record owned by `owner` (the zone apex).
    pub fn ds_record(&self, owner: &Name) -> Result<Record, TestkitError> {
        Ok(Record::from_rdata(
            owner.clone(),
            DNSSEC_TTL,
            RData::DNSSEC(DNSSECRData::DS(self.ds(owner)?)),
        ))
    }
}

// ---------------------------------------------------------------------------
// 1024-bit RSA signing (test-only)
// ---------------------------------------------------------------------------

/// 1024-bit RSA test modulus (hex, big-endian; test-only, generated with
/// OpenSSL, not secret). ring will not sign with keys below 2048 bits, so a
/// weakly-signed zone needs this small signer.
const WEAK_RSA_N_HEX: &str = "c5a94961b355a46eec14b78b1a6c3fc3ee658666091da5f04ff6276a4eaf28248d1a2ebd283227e554fc1e98bdb0d90e408d113ecfe4afcfe160d865a230b063fb250f2bc00638533f05fefa31eb3c5a73108a6203f5a7a97e5a8c95cd33d65797e2c38012aae5edbaba82c074e8c173d0d5197b5a1ace13b37456220ca0dc4d";

/// Private exponent of the same key.
const WEAK_RSA_D_HEX: &str = "6e804b53e14bf9974147fbac3a6355ea953610c2ae49f2e0bbf322e9dd7f3273eca63c86e717d311f446d65c117ff2787341e9e83194e96ccfd4b2656f1cc51ec3fbabe5796a870102d588723b5b34e5115e7a8872730148caae9f8a432daa019d1dc7ed7235a2884b4323e4fd322dd742c06cf5de92785b8959034de07f3949";

/// Public exponent of the same key (65537).
const WEAK_RSA_E: u32 = 65537;

/// RSA word size in u64 limbs of the 1024-bit test key.
const RSA_LIMBS: usize = 16;

fn bad_hex() -> TestkitError {
    TestkitError::Signing("bad embedded RSA key".to_string())
}

/// `[u64; 16]` little-endian limbs from 256 big-endian hex characters.
fn limbs_from_hex(hex: &str) -> Result<[u64; RSA_LIMBS], TestkitError> {
    if hex.len() != RSA_LIMBS * 16 {
        return Err(bad_hex());
    }
    let mut out = [0u64; RSA_LIMBS];
    for (limb, slot) in out.iter_mut().enumerate() {
        let at = (RSA_LIMBS - 1 - limb) * 16;
        *slot = u64::from_str_radix(&hex[at..at + 16], 16).map_err(|_| bad_hex())?;
    }
    Ok(out)
}

/// Whether `a >= b` (little-endian limbs).
fn cmp_ge(a: &[u64; RSA_LIMBS], b: &[u64; RSA_LIMBS]) -> bool {
    for i in (0..RSA_LIMBS).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// `a - b` (little-endian limbs; caller guarantees `a >= b`).
fn sub_n(a: &[u64; RSA_LIMBS], b: &[u64; RSA_LIMBS]) -> [u64; RSA_LIMBS] {
    let mut out = [0u64; RSA_LIMBS];
    let mut borrow = 0u64;
    for i in 0..RSA_LIMBS {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    out
}

/// Montgomery multiplication `a * b * R^-1 mod n` with `R = 2^1024`
/// (CIOS, HAC algorithm 14.36); `n0inv` is `-n^-1 mod 2^64`.
fn mont_mul(
    a: &[u64; RSA_LIMBS],
    b: &[u64; RSA_LIMBS],
    n: &[u64; RSA_LIMBS],
    n0inv: u64,
) -> [u64; RSA_LIMBS] {
    let mut t = [0u64; RSA_LIMBS + 2];
    for bi in b {
        // t += a * b[i]
        let mut carry = 0u128;
        for j in 0..RSA_LIMBS {
            let sum = u128::from(t[j]) + u128::from(a[j]) * u128::from(*bi) + carry;
            t[j] = sum as u64;
            carry = sum >> 64;
        }
        let sum = u128::from(t[RSA_LIMBS]) + carry;
        t[RSA_LIMBS] = sum as u64;
        t[RSA_LIMBS + 1] = (sum >> 64) as u64;
        // reduce one limb
        let m = t[0].wrapping_mul(n0inv);
        let mut carry = (u128::from(t[0]) + u128::from(m) * u128::from(n[0])) >> 64;
        for j in 1..RSA_LIMBS {
            let sum = u128::from(t[j]) + u128::from(m) * u128::from(n[j]) + carry;
            t[j - 1] = sum as u64;
            carry = sum >> 64;
        }
        let sum = u128::from(t[RSA_LIMBS]) + carry;
        t[RSA_LIMBS - 1] = sum as u64;
        t[RSA_LIMBS] = t[RSA_LIMBS + 1] + ((sum >> 64) as u64);
        t[RSA_LIMBS + 1] = 0;
    }
    let mut out = [0u64; RSA_LIMBS];
    out.copy_from_slice(&t[0..RSA_LIMBS]);
    if t[RSA_LIMBS] != 0 || cmp_ge(&out, n) {
        out = sub_n(&out, n);
    }
    out
}

/// `-n^-1 mod 2^64` by Newton iteration (`n[0]` is odd).
fn mont_n0inv(n: &[u64; RSA_LIMBS]) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// `R^2 mod n` for `R = 2^1024`, by 2048 modular doublings of 1.
fn r2_mod_n(n: &[u64; RSA_LIMBS]) -> [u64; RSA_LIMBS] {
    let mut x = [0u64; RSA_LIMBS];
    x[0] = 1;
    for _ in 0..2048 {
        let mut carry = 0u64;
        for limb in x.iter_mut() {
            let (d, c) = limb.overflowing_add(*limb);
            let (d2, c2) = d.overflowing_add(carry);
            *limb = d2;
            carry = u64::from(c || c2);
        }
        if carry != 0 || cmp_ge(&x, n) {
            x = sub_n(&x, n);
        }
    }
    x
}

/// `m^e mod n` in Montgomery form; `e` is little-endian limbs.
fn mont_mod_exp(
    m: &[u64; RSA_LIMBS],
    e: &[u64],
    n: &[u64; RSA_LIMBS],
    n0inv: u64,
    r2: &[u64; RSA_LIMBS],
) -> [u64; RSA_LIMBS] {
    let mut one = [0u64; RSA_LIMBS];
    one[0] = 1;
    let m_mont = mont_mul(m, r2, n, n0inv);
    let mut result = mont_mul(&one, r2, n, n0inv);
    let mut started = false;
    for limb in e.iter().rev() {
        for bit in (0..64).rev() {
            let set = (limb >> bit) & 1 == 1;
            if !started {
                if !set {
                    continue;
                }
                started = true;
            } else {
                result = mont_mul(&result, &result, n, n0inv);
            }
            if set {
                result = mont_mul(&result, &m_mont, n, n0inv);
            }
        }
    }
    mont_mul(&result, &one, n, n0inv)
}

/// DER DigestInfo prefix for SHA-256 (RSASSA-PKCS1-v1_5).
const SHA256_DIGEST_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// The 128-byte RSASSA-PKCS1-v1_5 encoding of `hash` for a 1024-bit modulus.
fn pkcs1_em(hash: &[u8]) -> Vec<u8> {
    let ps = 128 - 3 - SHA256_DIGEST_INFO.len() - hash.len();
    let mut em = vec![0x00, 0x01];
    em.extend(std::iter::repeat_n(0xff, ps));
    em.push(0x00);
    em.extend_from_slice(SHA256_DIGEST_INFO);
    em.extend_from_slice(hash);
    em
}

/// Little-endian limbs of a big-endian byte slice (padded to 16 limbs).
fn limbs_from_be(bytes: &[u8]) -> [u64; RSA_LIMBS] {
    let mut out = [0u64; RSA_LIMBS];
    for (i, chunk) in bytes.rchunks(8).enumerate() {
        let mut v = 0u64;
        for &b in chunk {
            v = (v << 8) | u64::from(b);
        }
        out[i] = v;
    }
    out
}

/// The 1024-bit test key as limbs.
fn weak_rsa_limbs() -> Result<([u64; RSA_LIMBS], [u64; RSA_LIMBS]), TestkitError> {
    Ok((
        limbs_from_hex(WEAK_RSA_N_HEX)?,
        limbs_from_hex(WEAK_RSA_D_HEX)?,
    ))
}

/// An RSA-SHA256 signing key with a 1024-bit modulus (RFC 8624 policy: weak).
///
/// Signatures are RSASSA-PKCS1-v1_5 over SHA-256, computed with the
/// Montgomery ladder above; the public key is the RFC 3110 form of the
/// embedded key. Test-only: a resolver verifying these signatures must
/// downgrade the zone to Insecure.
struct WeakRsaSigningKey {
    n: [u64; RSA_LIMBS],
    d: [u64; RSA_LIMBS],
    n0inv: u64,
    r2: [u64; RSA_LIMBS],
}

impl WeakRsaSigningKey {
    fn new() -> Result<Self, TestkitError> {
        let (n, d) = weak_rsa_limbs()?;
        Ok(Self {
            n0inv: mont_n0inv(&n),
            r2: r2_mod_n(&n),
            n,
            d,
        })
    }
}

impl SigningKey for WeakRsaSigningKey {
    fn sign(&self, tbs: &TBS) -> DnsSecResult<Vec<u8>> {
        let hash = Digest::new(tbs.as_ref(), DigestType::SHA256)
            .map_err(|e| DnsSecError::Msg(e.to_string()))?;
        let em = pkcs1_em(hash.as_ref());
        let sig = mont_mod_exp(&limbs_from_be(&em), &self.d, &self.n, self.n0inv, &self.r2);
        let mut out = vec![0u8; RSA_LIMBS * 8];
        for (i, limb) in sig.iter().rev().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_be_bytes());
        }
        Ok(out)
    }

    fn to_public_key(&self) -> DnsSecResult<PublicKeyBuf> {
        // RFC 3110: length-prefixed exponent, then the modulus.
        let mut buf = Vec::with_capacity(3 + RSA_LIMBS * 8);
        buf.push(3);
        buf.extend_from_slice(&WEAK_RSA_E.to_be_bytes()[1..]);
        for limb in self.n.iter().rev() {
            buf.extend_from_slice(&limb.to_be_bytes());
        }
        Ok(PublicKeyBuf::new(buf, Algorithm::RSASHA256))
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::RSASHA256
    }
}

/// Which denial-of-existence mechanism a signed zone uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenialMode {
    /// NSEC chain (RFC 4034).
    Nsec,
    /// NSEC3 chain (RFC 5155) with SHA-1.
    Nsec3 {
        /// Salt (RFC 9276 recommends empty; tests often use `aabbccdd`).
        salt: Vec<u8>,
        /// Additional hash iterations (RFC 9276 recommends 0).
        iterations: u16,
        /// Opt-out flag: insecure delegations are left out of the chain.
        opt_out: bool,
    },
}

/// Options of [`sign_zone`].
#[derive(Clone, Debug)]
pub struct SigningOptions {
    /// RRSIG inception (Unix seconds).
    pub inception: u32,
    /// RRSIG expiration (Unix seconds).
    pub expiration: u32,
    /// NSEC or NSEC3.
    pub denial: DenialMode,
    /// If set, the signature of this `(owner, type)` RRset is corrupted.
    pub corrupt_signature_of: Option<(Name, RecordType)>,
}

impl SigningOptions {
    /// Options with the default validity window `now - 1h ..= now + 30d`, NSEC denial.
    pub fn at(now: u32) -> Self {
        Self {
            inception: now.saturating_sub(3600),
            expiration: now.saturating_add(30 * 86400),
            denial: DenialMode::Nsec,
            corrupt_signature_of: None,
        }
    }

    /// Options with the default window relative to the current time.
    pub fn now() -> Self {
        Self::at(unix_now())
    }
}

/// Lowercase base32hex (RFC 4648 extended hex, no padding) as used for NSEC3 owners.
fn base32hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for byte in bytes {
        acc = (acc << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Signs `zone` with `key`: adds the apex DNSKEY, the NSEC or NSEC3 chain (and
/// NSEC3PARAM) and an RRSIG for every authoritative RRset (and DS and NSEC at
/// delegations). NS RRsets at cuts and glue stay unsigned, as RFC 4035 demands.
///
/// DS records for delegated children must be added to `zone` before signing.
/// Wildcard owners are signed with the labels field excluding the `*` label.
pub fn sign_zone(
    zone: Zone,
    key: &ZoneKey,
    options: &SigningOptions,
) -> Result<Zone, TestkitError> {
    let origin = zone.origin().clone();
    let mut records: Vec<Record> = zone.records().to_vec();
    records.push(key.dnskey_record(&origin));

    let cuts: BTreeSet<Name> = records
        .iter()
        .filter(|r| r.record_type() == RecordType::NS && r.name != origin)
        .map(|r| r.name.clone())
        .collect();
    let below_cut = |name: &Name| cuts.iter().any(|c| c != name && c.zone_of(name));

    if let DenialMode::Nsec3 {
        salt,
        iterations,
        opt_out,
    } = &options.denial
    {
        let param = NSEC3PARAM::new(
            Nsec3HashAlgorithm::SHA1,
            *opt_out,
            *iterations,
            salt.clone(),
        );
        records.push(Record::from_rdata(
            origin.clone(),
            DNSSEC_TTL,
            RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)),
        ));
    }

    // Types per authoritative owner name.
    let mut types: BTreeMap<Name, BTreeSet<RecordType>> = BTreeMap::new();
    for r in &records {
        if !below_cut(&r.name) {
            types
                .entry(r.name.clone())
                .or_default()
                .insert(r.record_type());
        }
    }

    let chain = match &options.denial {
        DenialMode::Nsec => {
            let names: Vec<Name> = types.keys().cloned().collect();
            for (i, name) in names.iter().enumerate() {
                let next = names.get(i + 1).unwrap_or(&names[0]).clone();
                let bitmap = types[name]
                    .iter()
                    .copied()
                    .chain([RecordType::NSEC, RecordType::RRSIG]);
                records.push(Record::from_rdata(
                    name.clone(),
                    DNSSEC_TTL,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, bitmap))),
                ));
            }
            DenialChain::Nsec
        }
        DenialMode::Nsec3 {
            salt,
            iterations,
            opt_out,
        } => {
            // Names in the chain: authoritative names plus empty non-terminals;
            // with opt-out, delegations without DS are skipped.
            let mut chain_types: BTreeMap<Name, BTreeSet<RecordType>> = BTreeMap::new();
            for (name, set) in &types {
                let insecure_cut = cuts.contains(name) && !set.contains(&RecordType::DS);
                if !(*opt_out && insecure_cut) {
                    chain_types.insert(name.clone(), set.clone());
                }
                let mut ancestor = name.base_name();
                while ancestor != origin && origin.zone_of(&ancestor) {
                    chain_types.entry(ancestor.clone()).or_default();
                    ancestor = ancestor.base_name();
                }
            }
            let mut hashed: Vec<(Vec<u8>, Name, BTreeSet<RecordType>)> = Vec::new();
            for (name, set) in chain_types {
                let hash = Nsec3HashAlgorithm::SHA1
                    .hash(salt, &name, *iterations)
                    .map_err(signing_error)?
                    .as_ref()
                    .to_vec();
                hashed.push((hash, name, set));
            }
            hashed.sort_by(|a, b| a.0.cmp(&b.0));
            let mut mapping = Vec::new();
            for (i, (hash, _, set)) in hashed.iter().enumerate() {
                let next = hashed.get(i + 1).unwrap_or(&hashed[0]).0.clone();
                let owner = origin
                    .prepend_label(base32hex(hash))
                    .map_err(signing_error)?;
                let mut bitmap: BTreeSet<RecordType> = set.clone();
                if !bitmap.is_empty() {
                    bitmap.insert(RecordType::RRSIG);
                }
                records.push(Record::from_rdata(
                    owner.clone(),
                    DNSSEC_TTL,
                    RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                        Nsec3HashAlgorithm::SHA1,
                        *opt_out,
                        *iterations,
                        salt.clone(),
                        next,
                        bitmap,
                    ))),
                ));
                mapping.push((hash.clone(), owner));
            }
            DenialChain::Nsec3 {
                salt: salt.clone(),
                iterations: *iterations,
                hashes: mapping,
            }
        }
    };

    // Sign every authoritative RRset.
    let mut rrsets: BTreeMap<(Name, RecordType), Vec<usize>> = BTreeMap::new();
    for (i, r) in records.iter().enumerate() {
        let rtype = r.record_type();
        if rtype == RecordType::RRSIG || below_cut(&r.name) {
            continue;
        }
        if rtype == RecordType::NS && cuts.contains(&r.name) {
            continue;
        }
        rrsets.entry((r.name.clone(), rtype)).or_default().push(i);
    }
    let mut sigs = Vec::new();
    for ((name, rtype), indices) in &rrsets {
        let members: Vec<&Record> = indices.iter().map(|i| &records[*i]).collect();
        let ttl = members.first().map_or(DNSSEC_TTL, |r| r.ttl);
        // `Name::num_labels` already excludes a leading `*` label, as RFC 4034 requires.
        let labels = name.num_labels();
        let input = SigInput {
            type_covered: *rtype,
            algorithm: key.algorithm().hickory(),
            num_labels: labels,
            original_ttl: ttl,
            sig_expiration: SerialNumber::new(options.expiration),
            sig_inception: SerialNumber::new(options.inception),
            key_tag: key.key_tag(),
            signer_name: origin.clone(),
        };
        let tbs = TBS::from_input(name, DNSClass::IN, &input, members.iter().copied())
            .map_err(signing_error)?;
        let mut signature = key.key.sign(&tbs).map_err(signing_error)?;
        if options
            .corrupt_signature_of
            .as_ref()
            .is_some_and(|(n, t)| n == name && t == rtype)
            && let Some(byte) = signature.get_mut(0)
        {
            *byte ^= 0xff;
        }
        sigs.push(Record::from_rdata(
            name.clone(),
            ttl,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, signature))),
        ));
    }
    records.extend(sigs);

    let mut signed = records
        .into_iter()
        .fold(Zone::new(&origin.to_ascii())?, Zone::with_record);
    signed = signed.with_chain(chain);
    Ok(signed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// Signing must be a real RSASSA-PKCS1-v1_5 operation: raising the
    /// signature to the public exponent recovers the padded DigestInfo block
    /// over the exact to-be-signed bytes.
    #[test]
    fn weak_rsa_signs_pkcs1_v1_5() {
        let key = WeakRsaSigningKey::new().unwrap();
        let name = Name::from_ascii("www.weak.test.").unwrap();
        let input = SigInput {
            type_covered: RecordType::A,
            algorithm: Algorithm::RSASHA256,
            num_labels: 3,
            original_ttl: 300,
            sig_expiration: SerialNumber::new(u32::MAX - 1),
            sig_inception: SerialNumber::new(0),
            key_tag: 1234,
            signer_name: name.clone(),
        };
        let record = Record::from_rdata(name.clone(), 300, RData::A("192.0.2.1".parse().unwrap()));
        let tbs = TBS::from_input(&name, DNSClass::IN, &input, std::iter::once(&record)).unwrap();
        let sig = key.sign(&tbs).unwrap();
        assert_eq!(sig.len(), 128);
        let em = pkcs1_em(
            Digest::new(tbs.as_ref(), DigestType::SHA256)
                .unwrap()
                .as_ref(),
        );
        let recovered = mont_mod_exp(
            &limbs_from_be(&sig),
            &[u64::from(WEAK_RSA_E)],
            &key.n,
            key.n0inv,
            &key.r2,
        );
        let mut bytes = vec![0u8; 128];
        for (i, limb) in recovered.iter().rev().enumerate() {
            bytes[i * 8..i * 8 + 8].copy_from_slice(&limb.to_be_bytes());
        }
        assert_eq!(bytes, em);
    }

    #[test]
    fn weak_rsa_key_is_1024_bits() {
        let key = WeakRsaSigningKey::new().unwrap();
        let top = key.n[RSA_LIMBS - 1];
        assert_eq!(RSA_LIMBS * 64 - top.leading_zeros() as usize, 1024);
        // RFC 3110 public key: 3-byte exponent, then the modulus.
        let pub_key = key.to_public_key().unwrap().into_inner();
        let bytes = &pub_key;
        assert_eq!(&bytes[..4], &[3, 0x01, 0x00, 0x01]);
    }
}
