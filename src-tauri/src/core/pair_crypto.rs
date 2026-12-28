//! Layer 0 cryptography for `PairBundleV2`: ephemeral X25519 + PIN HMAC-SHA256 + HKDF-SHA256 +
//! ChaCha20-Poly1305 LAN exchange, plus `.zstvbackup` (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305).

use std::num::NonZeroU32;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac, pbkdf2};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::pair_bundle::{
    PairBundleError, PairBundleV2, decode_b64u_fixed, decode_pair_bundle_zlib,
    encode_pair_bundle_zlib,
};

const PAIR_KDF_INFO: &[u8] = b"zastava-pair-v2";
const PAIR_AAD_PREFIX: &[u8] = b"zastava-pair-v2|";
const AEAD_NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;

/// Magic header bytes for `.zstvbackup` files.
pub const ZSTV_MAGIC: &[u8; 4] = b"ZSTV";
/// Binary format version for `.zstvbackup` v2.
pub const ZSTV_VERSION: u8 = 2;
/// Minimum allowed PBKDF2-HMAC-SHA256 iterations for `.zstvbackup`.
pub const ZSTV_MIN_KDF_ITERS: u32 = 210_000;
/// Upper bound on PBKDF2 iterations accepted when reading `.zstvbackup` (DoS guard).
pub const ZSTV_MAX_KDF_ITERS: u32 = 2_000_000;
/// Fixed header size: 4B magic + 1B version + 4B kdf_iters + 16B salt + 12B nonce.
pub const ZSTV_HEADER_LEN: usize = 37;

struct KeyLen32;
impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// Request payload for `POST /pair/v2`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairExchangeRequest {
    pub client_pk_b64u: String,
    pub pin_hmac_b64u: String,
    pub client_nonce_b64u: String,
}

/// Encrypted response payload for `POST /pair/v2`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairExchangeResponse {
    pub aead_nonce_b64u: String,
    pub ciphertext_b64u: String,
}

/// Ephemeral X25519 keypair (single-use; private key is consumed on agreement).
pub struct EphemeralX25519Keypair {
    pub private_key: EphemeralPrivateKey,
    pub public_key: [u8; 32],
}

fn fill_random<const N: usize>() -> Result<[u8; N], PairBundleError> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| PairBundleError::CryptoError("CSPRNG failure"))?;
    Ok(out)
}

/// Generates an unbiased 6-digit ASCII PIN (`"000000".."999999"`) using `SystemRandom`.
pub fn generate_pair_pin() -> Result<Zeroizing<String>, PairBundleError> {
    const LIMIT: u32 = (u32::MAX / 1_000_000) * 1_000_000;
    loop {
        let n = u32::from_be_bytes(fill_random::<4>()?);
        if n < LIMIT {
            return Ok(Zeroizing::new(format!("{:06}", n % 1_000_000)));
        }
    }
}

/// Generates a 16-byte CSPRNG session or client nonce.
pub fn generate_pair_nonce() -> Result<[u8; 16], PairBundleError> {
    fill_random::<16>()
}

/// Generates a single-use ephemeral X25519 keypair.
pub fn generate_ephemeral_x25519() -> Result<EphemeralX25519Keypair, PairBundleError> {
    let private_key = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new())
        .map_err(|_| PairBundleError::CryptoError("X25519 keygen failed"))?;
    let pub_bytes = private_key
        .compute_public_key()
        .map_err(|_| PairBundleError::CryptoError("X25519 public key failed"))?;
    let public_key: [u8; 32] = pub_bytes
        .as_ref()
        .try_into()
        .map_err(|_| PairBundleError::CryptoError("unexpected X25519 public key length"))?;
    Ok(EphemeralX25519Keypair {
        private_key,
        public_key,
    })
}

fn validate_pin_ascii(pin: &str) -> Result<(), PairBundleError> {
    if pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(PairBundleError::InvalidPin)
    }
}

fn pin_hmac_msg(nonce: &[u8; 16], client_pk: &[u8; 32], server_pk: &[u8; 32]) -> [u8; 80] {
    let mut msg = [0u8; 80];
    msg[0..16].copy_from_slice(nonce);
    msg[16..48].copy_from_slice(client_pk);
    msg[48..80].copy_from_slice(server_pk);
    msg
}

/// Computes `HMAC-SHA256(key = pin_ascii, msg = nonce || client_pk || server_pk)`.
pub fn compute_pin_hmac(
    pin_ascii: &str,
    nonce: &[u8; 16],
    client_pk: &[u8; 32],
    server_pk: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, pin_ascii.as_bytes());
    let tag = hmac::sign(&key, &pin_hmac_msg(nonce, client_pk, server_pk));
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time verification of `pin_hmac` via `ring::hmac::verify`.
pub fn verify_pin_hmac(
    pin_ascii: &str,
    nonce: &[u8; 16],
    client_pk: &[u8; 32],
    server_pk: &[u8; 32],
    tag: &[u8; 32],
) -> Result<(), PairBundleError> {
    validate_pin_ascii(pin_ascii)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, pin_ascii.as_bytes());
    hmac::verify(&key, &pin_hmac_msg(nonce, client_pk, server_pk), tag)
        .map_err(|_| PairBundleError::PinVerificationFailed)
}

/// Builds `b"zastava-pair-v2|" || nonce || b"|" || client_nonce || b"|" || exp_unix.to_be_bytes()`.
pub fn build_pair_v2_aad(nonce: &[u8; 16], client_nonce: &[u8; 16], exp_unix: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAIR_AAD_PREFIX.len() + 16 + 1 + 16 + 1 + 8);
    aad.extend_from_slice(PAIR_AAD_PREFIX);
    aad.extend_from_slice(nonce);
    aad.push(b'|');
    aad.extend_from_slice(client_nonce);
    aad.push(b'|');
    aad.extend_from_slice(&exp_unix.to_be_bytes());
    aad
}

fn derive_pair_v2_key(
    shared_secret: &[u8; 32],
    nonce: &[u8; 16],
    pin_ascii: &str,
) -> Result<Zeroizing<[u8; 32]>, PairBundleError> {
    let mut salt_buf = Zeroizing::new(Vec::with_capacity(16 + pin_ascii.len()));
    salt_buf.extend_from_slice(nonce);
    salt_buf.extend_from_slice(pin_ascii.as_bytes());
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf).extract(shared_secret);
    let okm = prk
        .expand(&[PAIR_KDF_INFO], KeyLen32)
        .map_err(|_| PairBundleError::CryptoError("HKDF expand failed"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *key)
        .map_err(|_| PairBundleError::CryptoError("HKDF fill failed"))?;
    Ok(key)
}

fn x25519_agree(
    my_private: EphemeralPrivateKey,
    peer_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PairBundleError> {
    agreement::agree_ephemeral(
        my_private,
        &UnparsedPublicKey::new(&X25519, peer_public),
        |mat| {
            let mut out = Zeroizing::new([0u8; 32]);
            if mat.len() == 32 {
                out.copy_from_slice(mat);
                Ok(out)
            } else {
                Err(PairBundleError::CryptoError(
                    "unexpected shared secret length",
                ))
            }
        },
    )
    .map_err(|_| PairBundleError::CryptoError("X25519 agreement failed"))?
}

fn aead_key(key_bytes: &[u8; 32]) -> Result<LessSafeKey, PairBundleError> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
            .map_err(|_| PairBundleError::CryptoError("AEAD key init failed"))?,
    ))
}

fn aead_seal(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, PairBundleError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN));
    buf.extend_from_slice(plaintext);
    aead_key(key_bytes)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut *buf,
        )
        .map_err(|_| PairBundleError::CryptoError("AEAD encrypt failed"))?;
    Ok(buf.to_vec())
}

fn aead_open(
    key_bytes: &[u8; 32],
    nonce_bytes: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PairBundleError> {
    if ct_and_tag.len() < AEAD_TAG_LEN {
        return Err(PairBundleError::CryptoError(
            "ciphertext shorter than AEAD tag",
        ));
    }
    let mut buf = Zeroizing::new(ct_and_tag.to_vec());
    let plain_len = aead_key(key_bytes)?
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(aad),
            &mut *buf,
        )
        .map_err(|_| PairBundleError::CryptoError("AEAD decrypt/auth failed"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Builds a client `PairExchangeRequest` for `POST /pair/v2`.
pub fn build_pair_exchange_request(
    client_pk: &[u8; 32],
    server_pk: &[u8; 32],
    pin_ascii: &str,
    nonce: &[u8; 16],
    client_nonce: &[u8; 16],
) -> Result<PairExchangeRequest, PairBundleError> {
    validate_pin_ascii(pin_ascii)?;
    let mac = compute_pin_hmac(pin_ascii, nonce, client_pk, server_pk);
    Ok(PairExchangeRequest {
        client_pk_b64u: URL_SAFE_NO_PAD.encode(client_pk),
        pin_hmac_b64u: URL_SAFE_NO_PAD.encode(mac),
        client_nonce_b64u: URL_SAFE_NO_PAD.encode(client_nonce),
    })
}

/// Server side: verifies `pin_hmac` (constant-time), derives AEAD key, and seals compressed `PairBundleV2`.
pub fn seal_pair_exchange_response(
    server_sk: EphemeralPrivateKey,
    server_pk: &[u8; 32],
    pin_ascii: &str,
    nonce: &[u8; 16],
    exp_unix: u64,
    req: &PairExchangeRequest,
    bundle: &PairBundleV2,
) -> Result<PairExchangeResponse, PairBundleError> {
    validate_pin_ascii(pin_ascii)?;
    let client_pk = decode_b64u_fixed::<32>(&req.client_pk_b64u, "client_pk_b64u")?;
    let pin_hmac = decode_b64u_fixed::<32>(&req.pin_hmac_b64u, "pin_hmac_b64u")?;
    let client_nonce = decode_b64u_fixed::<16>(&req.client_nonce_b64u, "client_nonce_b64u")?;
    verify_pin_hmac(pin_ascii, nonce, &client_pk, server_pk, &pin_hmac)?;
    let plaintext = Zeroizing::new(encode_pair_bundle_zlib(bundle)?);
    let shared = x25519_agree(server_sk, &client_pk)?;
    let key = derive_pair_v2_key(&shared, nonce, pin_ascii)?;
    let aead_nonce = fill_random::<AEAD_NONCE_LEN>()?;
    let ct = aead_seal(
        &key,
        &aead_nonce,
        &build_pair_v2_aad(nonce, &client_nonce, exp_unix),
        &plaintext,
    )?;
    Ok(PairExchangeResponse {
        aead_nonce_b64u: URL_SAFE_NO_PAD.encode(aead_nonce),
        ciphertext_b64u: URL_SAFE_NO_PAD.encode(ct),
    })
}

/// Client side: derives AEAD key, opens ciphertext with AAD binding, and decodes `PairBundleV2`.
#[allow(clippy::too_many_arguments)]
pub fn open_pair_exchange_response(
    client_sk: EphemeralPrivateKey,
    server_pk: &[u8; 32],
    pin_ascii: &str,
    nonce: &[u8; 16],
    client_nonce: &[u8; 16],
    exp_unix: u64,
    resp: &PairExchangeResponse,
) -> Result<PairBundleV2, PairBundleError> {
    validate_pin_ascii(pin_ascii)?;
    let aead_nonce = decode_b64u_fixed::<AEAD_NONCE_LEN>(&resp.aead_nonce_b64u, "aead_nonce_b64u")?;
    let ct = URL_SAFE_NO_PAD
        .decode(&resp.ciphertext_b64u)
        .map_err(|_| PairBundleError::InvalidBase64("ciphertext_b64u"))?;
    let shared = x25519_agree(client_sk, server_pk)?;
    let key = derive_pair_v2_key(&shared, nonce, pin_ascii)?;
    let plaintext = aead_open(
        &key,
        &aead_nonce,
        &build_pair_v2_aad(nonce, client_nonce, exp_unix),
        &ct,
    )?;
    decode_pair_bundle_zlib(&plaintext)
}

fn derive_zstv_key(
    pass: &str,
    salt: &[u8; 16],
    iters: u32,
) -> Result<Zeroizing<[u8; 32]>, PairBundleError> {
    if !(ZSTV_MIN_KDF_ITERS..=ZSTV_MAX_KDF_ITERS).contains(&iters) {
        return Err(PairBundleError::InvalidKdfIters(iters));
    }
    let n = NonZeroU32::new(iters).ok_or(PairBundleError::InvalidKdfIters(iters))?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        n,
        salt,
        pass.as_bytes(),
        &mut *key,
    );
    Ok(key)
}

/// Encrypts a validated `PairBundleV2` into the `.zstvbackup` v2 binary format.
pub fn encrypt_zstvbackup(
    bundle: &PairBundleV2,
    passphrase: &str,
    kdf_iters: Option<u32>,
) -> Result<Vec<u8>, PairBundleError> {
    if passphrase.len() < 8 || passphrase.chars().count() < 8 {
        return Err(PairBundleError::InvalidPassphrase);
    }
    let iters = kdf_iters.unwrap_or(ZSTV_MIN_KDF_ITERS);
    let (salt, aead_nonce) = (fill_random::<16>()?, fill_random::<AEAD_NONCE_LEN>()?);
    let key = derive_zstv_key(passphrase, &salt, iters)?;
    let plaintext = Zeroizing::new(encode_pair_bundle_zlib(bundle)?);
    let mut header = [0u8; ZSTV_HEADER_LEN];
    header[0..4].copy_from_slice(ZSTV_MAGIC);
    header[4] = ZSTV_VERSION;
    header[5..9].copy_from_slice(&iters.to_be_bytes());
    header[9..25].copy_from_slice(&salt);
    header[25..37].copy_from_slice(&aead_nonce);
    let ct = aead_seal(&key, &aead_nonce, &header, &plaintext)?;
    let mut out = Vec::with_capacity(ZSTV_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts and validates a `.zstvbackup` v2 file using the user's passphrase.
pub fn decrypt_zstvbackup(bytes: &[u8], passphrase: &str) -> Result<PairBundleV2, PairBundleError> {
    if bytes.len() < ZSTV_HEADER_LEN + AEAD_TAG_LEN {
        return Err(PairBundleError::InvalidBackupHeader("file too short"));
    }
    let header = &bytes[0..ZSTV_HEADER_LEN];
    if &header[0..4] != ZSTV_MAGIC {
        return Err(PairBundleError::InvalidBackupHeader("bad magic"));
    }
    if header[4] != ZSTV_VERSION {
        return Err(PairBundleError::InvalidBackupHeader("unsupported version"));
    }
    let iters = u32::from_be_bytes(header[5..9].try_into().expect("4 bytes"));
    let salt: [u8; 16] = header[9..25].try_into().expect("16 bytes");
    let aead_nonce: [u8; AEAD_NONCE_LEN] = header[25..37].try_into().expect("12 bytes");
    let key = derive_zstv_key(passphrase, &salt, iters)?;
    decode_pair_bundle_zlib(&aead_open(
        &key,
        &aead_nonce,
        header,
        &bytes[ZSTV_HEADER_LEN..],
    )?)
}
