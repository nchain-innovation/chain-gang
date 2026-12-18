//! Build and sign transactions
//!
//! # Examples
//!
//! Sign a transaction:
//! [`sighash::sighash`] may return the transaction-independent OTDA sentinel.
//! [`generate_signature`] rejects that digest with `BadArgument`; callers must
//! handle the error instead of signing it, because the signature could be reused
//! for other transactions with the same sentinel.
//!
//! ```rust
//! use chain_gang::messages::{Tx, TxIn};
//! use chain_gang::transaction::generate_signature;
//! use chain_gang::transaction::p2pkh::{create_lock_script, create_unlock_script};
//! use chain_gang::transaction::sighash::{sighash, SigHashCache, SIGHASH_FORKID, SIGHASH_NONE};
//! use chain_gang::util::{hash160};
//!
//! // Use real values here
//! let mut tx = Tx {
//!     inputs: vec![TxIn {
//!         ..Default::default()
//!     }],
//!     ..Default::default()
//! };
//! let private_key = [1; 32];
//! let public_key = [1; 33];
//!
//! let lock_script = create_lock_script(&hash160(&public_key));
//! let mut cache = SigHashCache::new();
//! let sighash_type = SIGHASH_NONE | SIGHASH_FORKID;
//! let sighash = sighash(&tx, 0, &lock_script.0, 0, sighash_type, &mut cache).unwrap();
//! let signature = generate_signature(&private_key, &sighash, sighash_type).unwrap();
//! tx.inputs[0].unlock_script = create_unlock_script(&signature, &public_key);
//! ```

use crate::util::{ecdsa::sign_prehash, ChainGangError, Hash256};
use k256::ecdsa::{signature::SignatureEncoding, Signature};

pub mod p2pkh;
pub mod sighash;

/// Returns true when low-S normalization should be applied before encoding a signature.
///
/// Chronicle signatures (`SIGHASH_CHRONICLE`) may use high-S values per the Chronicle spec.
pub fn uses_low_s_signing(sighash_type: u8) -> bool {
    sighash_type & sighash::SIGHASH_CHRONICLE == 0
}

/// Applies low-S normalization policy and appends the sighash type byte.
fn encode_signature(signature: Signature, sighash_type: u8) -> Vec<u8> {
    let signature = if uses_low_s_signing(sighash_type) {
        signature.normalize_s()
    } else {
        signature
    };
    let mut sig = signature.to_der().to_vec();
    sig.push(sighash_type);
    sig
}

/// Generates a signature for a transaction sighash.
///
/// The same signer as [`crate::util::ecdsa::sign_digest`], with the sighash
/// type byte appended; use that where the byte is added later.
///
/// Rejects the exact OTDA `uint256(1)` sentinel (raw bytes `01` followed by
/// 31 zero bytes), regardless of `sighash_type`. It commits to no transaction
/// fields, so its signature can be reused wherever that sentinel applies.
/// This signing policy does not change consensus digest or verification rules.
///
/// # Errors
///
/// Returns [`ChainGangError::BadArgument`] for the reserved sentinel digest,
/// and `BadArgument("invalid private key")` for a private key that is zero
/// or not below the curve order. Before 0.16.0 an invalid key gave
/// [`ChainGangError::K256EcdsaError`].
pub fn generate_signature(
    private_key: &[u8; 32],
    sighash: &Hash256,
    sighash_type: u8,
) -> Result<Vec<u8>, ChainGangError> {
    let signature = sign_prehash(private_key, &sighash.0)?;
    Ok(encode_signature(signature, sighash_type))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::flip_to_high_s;
    use crate::transaction::sighash::{SIGHASH_ALL, SIGHASH_CHRONICLE, SIGHASH_FORKID};
    use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

    fn signature_has_high_s(der: &[u8]) -> bool {
        let sig = Signature::from_der(der).unwrap();
        sig.normalize_s() != sig
    }

    fn flip_der_to_high_s(der: &[u8]) -> Vec<u8> {
        let sig = Signature::from_der(der).unwrap();
        let low_s = sig.normalize_s();
        assert!(
            !signature_has_high_s(low_s.to_der().as_bytes()),
            "expected low-S input for flip helper"
        );
        let high_sig = flip_to_high_s(&low_s);
        assert!(signature_has_high_s(high_sig.to_der().as_bytes()));
        high_sig.to_der().to_vec()
    }

    #[test]
    fn uses_low_s_signing_without_chronicle() {
        assert!(uses_low_s_signing(SIGHASH_ALL | SIGHASH_FORKID));
    }

    #[test]
    fn uses_low_s_signing_disabled_with_chronicle() {
        assert!(!uses_low_s_signing(
            SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE
        ));
    }

    #[test]
    fn generate_signature_without_chronicle_is_low_s() {
        let key = [2u8; 32];
        let sighash = Hash256([3u8; 32]);
        let sig = generate_signature(&key, &sighash, SIGHASH_ALL | SIGHASH_FORKID).unwrap();
        assert!(!signature_has_high_s(&sig[..sig.len() - 1]));
    }

    #[test]
    fn encode_signature_normalizes_high_s_without_chronicle() {
        let key = [2u8; 32];
        let sighash = Hash256([3u8; 32]);
        let signing_key = SigningKey::from_slice(&key).unwrap();
        let raw: Signature = signing_key.sign_prehash(&sighash.0).unwrap();
        let high_s =
            Signature::from_der(flip_der_to_high_s(raw.to_der().as_bytes()).as_slice()).unwrap();

        let encoded = encode_signature(high_s, SIGHASH_ALL | SIGHASH_FORKID);
        assert!(!signature_has_high_s(&encoded[..encoded.len() - 1]));
    }

    #[test]
    fn encode_signature_preserves_high_s_with_chronicle() {
        let key = [2u8; 32];
        let sighash = Hash256([3u8; 32]);
        let signing_key = SigningKey::from_slice(&key).unwrap();
        let raw: Signature = signing_key.sign_prehash(&sighash.0).unwrap();
        let high_s =
            Signature::from_der(flip_der_to_high_s(raw.to_der().as_bytes()).as_slice()).unwrap();

        let encoded = encode_signature(high_s, SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE);
        assert!(signature_has_high_s(&encoded[..encoded.len() - 1]));
    }

    #[test]
    fn high_s_ecdsa_verifies_with_k256() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let key = [2u8; 32];
        let sighash = Hash256([3u8; 32]);
        let signing_key = SigningKey::from_slice(&key).unwrap();
        let raw: Signature = signing_key.sign_prehash(&sighash.0).unwrap();
        let high_s =
            Signature::from_der(flip_der_to_high_s(raw.to_der().as_bytes()).as_slice()).unwrap();
        let normalized = high_s.normalize_s();
        assert_eq!(normalized, raw);
        assert!(signing_key
            .verifying_key()
            .verify_prehash(&sighash.0, &normalized)
            .is_ok());
        // k256 rejects non-normalized S at verify time; Chronicle nodes accept high-S
        // by verifying the equivalent normalized signature.
        assert!(signing_key
            .verifying_key()
            .verify_prehash(&sighash.0, &high_s)
            .is_err());
    }

    #[test]
    fn generate_signature_chronicle_uses_raw_signer_output() {
        let key = [2u8; 32];
        let sighash = Hash256([3u8; 32]);
        let signing_key = SigningKey::from_slice(&key).unwrap();
        let raw: Signature = signing_key.sign_prehash(&sighash.0).unwrap();
        let chronicle = generate_signature(
            &key,
            &sighash,
            SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE,
        )
        .unwrap();
        let mut expected = raw.to_der().to_vec();
        expected.push(SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE);
        assert_eq!(chronicle, expected);
    }
}
