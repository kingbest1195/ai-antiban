//! Layer 2 Ed25519 signature verification for offline `zastava://supporter/...` tokens.

use ring::signature::{ED25519, UnparsedPublicKey};
use thiserror::Error;

use crate::core::supporter::{SupporterParseError, SupporterPayload, parse_supporter_deep_link};

/// PROVISIONING REQUIRED BEFORE v3.3.0 RELEASE: replace with production public key from @zastava_app_bot.
pub const SUPPORTER_ED25519_PUBLIC_KEY: [u8; 32] = [0u8; 32];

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
