//! Layer 2 Ed25519 signature verification for offline `zastava://supporter/...` tokens.

use ring::signature::{ED25519, UnparsedPublicKey};
use thiserror::Error;

use crate::core::supporter::{SupporterParseError, SupporterPayload, parse_supporter_deep_link};

/// Production Ed25519 public key for `zastava://supporter/...` tokens issued by @zastava_app_bot.
pub const SUPPORTER_ED25519_PUBLIC_KEY: [u8; 32] = [
    0x40, 0x4e, 0x4d, 0x84, 0xae, 0xb7, 0x33, 0x54, 0x26, 0xaf, 0x81, 0x60, 0xe9, 0x47, 0x20, 0x89,
    0x0b, 0x1b, 0x56, 0xda, 0x39, 0x71, 0xc3, 0x5c, 0x8f, 0xfd, 0xbf, 0xb0, 0x25, 0x33, 0x56, 0x16,
];

/// Returns `true` when a non-zero production Ed25519 public key has been provisioned.
pub fn is_supporter_pubkey_configured() -> bool {
    SUPPORTER_ED25519_PUBLIC_KEY != [0u8; 32]
}

/// Errors returned while verifying a `zastava://supporter/...` deep-link token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SupporterVerifyError {
    #[error("Supporter Ed25519 public key is not configured")]
    PubkeyNotConfigured,
    #[error("Supporter token parse error: {0}")]
    Parse(#[from] SupporterParseError),
    #[error("Supporter Ed25519 signature verification failed")]
    InvalidSignature,
}

/// Verifies an offline `zastava://supporter/...` token against the embedded production public key.
/// Fails closed with [`SupporterVerifyError::PubkeyNotConfigured`] until provisioned.
pub fn verify_supporter_deep_link(raw_url: &str) -> Result<SupporterPayload, SupporterVerifyError> {
    verify_supporter_deep_link_with_pubkey(raw_url, &SUPPORTER_ED25519_PUBLIC_KEY)
}

/// Verifies an offline `zastava://supporter/...` token against an explicit 32-byte Ed25519 public key.
pub fn verify_supporter_deep_link_with_pubkey(
    raw_url: &str,
    pubkey: &[u8; 32],
) -> Result<SupporterPayload, SupporterVerifyError> {
    if *pubkey == [0u8; 32] {
        return Err(SupporterVerifyError::PubkeyNotConfigured);
    }

    let parsed = parse_supporter_deep_link(raw_url)?;
    let msg = parsed.signing_message();
    let verifier = UnparsedPublicKey::new(&ED25519, pubkey);
    verifier
        .verify(&msg, &parsed.signature)
        .map_err(|_| SupporterVerifyError::InvalidSignature)?;

    Ok(parsed.payload)
}
