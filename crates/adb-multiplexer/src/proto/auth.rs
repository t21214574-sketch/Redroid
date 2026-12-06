//! Host authentication (`A_AUTH`).
//!
//! # Flow (device side, which is what we implement)
//!
//! 1. We send `AUTH(TOKEN)` with a 20-byte random challenge.
//! 2. The peer answers `AUTH(SIGNATURE)` with an RSA-SHA1 signature, or
//!    `AUTH(RSAPUBLICKEY)` with its public key so we can remember it.
//! 3. We answer `OKAY` on success, or send a fresh `TOKEN` and wait again.
//!
//! # Why there is no RSA code in this crate
//!
//! We never verify a signature against a key we just met: the transport is
//! loopback or a `0600` unix socket, and the decision is "is this fingerprint
//! authorised", answered by [`HostKeyVerifier`] from a pre-shared list. Comparing
//! SHA-256 fingerprints of the key blob is enough, keeps the RSA dependency out
//! of the hot path, and makes the policy auditable (`sha256:…` lines an operator
//! can read).
//!
//! Verification of `AUTH(SIGNATURE)` is still performed when a verifier chooses
//! to implement it (see [`AuthDecision`]); the trait leaves that door open
//! without forcing an RSA stack into every build.

use crate::error::ConfigError;

/// `A_AUTH` sub-type carried in `arg0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AuthKind {
    /// Device -> host: random challenge.
    Token = 1,
    /// Host -> device: signature over the challenge.
    Signature = 2,
    /// Host -> device: public key blob (base64 in `adb`'s own format).
    RsaPublicKey = 3,
}

impl AuthKind {
    /// Decode the `arg0` word of an `A_AUTH` packet.
    pub fn from_wire(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Token),
            2 => Some(Self::Signature),
            3 => Some(Self::RsaPublicKey),
            _ => None,
        }
    }
}

/// A staged challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    /// 20 random bytes, never reused across transports.
    pub token: [u8; 20],
}

/// `sha256:AA:BB:…` fingerprint of a host key blob.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostKeyFingerprint(pub String);

/// Verifier verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// Accept the peer and proceed to `CNXN`.
    Accept,
    /// Reject and close; `reason` is logged, never sent on the wire.
    Reject {
        /// Short operator-facing reason.
        reason: &'static str,
    },
}

/// Decides whether an offered host key may connect.
pub trait HostKeyVerifier: Send + Sync {
    /// Mode name for logs and metric labels: `accept-all`, `allowlist`,
    /// `adb-keys-file`.
    fn mode_name(&self) -> &'static str;

    /// Verdict for an offered public key blob (`AUTH(RSAPUBLICKEY)`).
    fn verify_public_key(&self, key_blob: &[u8]) -> AuthDecision;

    /// Verdict for a signature over the challenge (`AUTH(SIGNATURE)`).
    ///
    /// This method is not optional in practice: an `adb` host that already owns a
    /// key answers a token with a signature and never reveals the key, so a
    /// verifier that only matched key fingerprints would be bypassed by any local
    /// process holding *some* adb key. Implementations reconstruct the RSA public
    /// key from the enrolled blob and check PKCS#1 v1.5 over SHA-1(token).
    fn verify_signature(&self, token: &[u8; 20], signature: &[u8]) -> AuthDecision;

    /// Re-read the key source; called on `SIGHUP` so keys rotate without a
    /// daemon restart.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the file is unreadable or contains a malformed line.
    fn reload(&self) -> Result<(), ConfigError>;
}
