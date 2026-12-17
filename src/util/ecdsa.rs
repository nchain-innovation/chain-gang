//! secp256k1 ECDSA over a digest or a byte buffer, in plain bytes
//!
//! Keys, digests and signatures go in and come out as bytes, so a caller
//! needs no `k256` dependency of its own and no `k256` version to keep in
//! step with chain-gang's.
//!
//! * Signing uses an RFC 6979 deterministic nonce, so a key and digest give
//!   the same signature here as in go-bk or the node.
//! * Signatures are DER, low-S, with **no sighash-type byte**. For a
//!   transaction input, [`crate::transaction::generate_signature`] appends it.
//! * Verification is strict: a high-S signature does not verify. That is
//!   `k256`'s rule, and the node's `LOW_S` rule; script evaluation, which
//!   may relax it, has its own path in [`crate::script`].
//! * The `_buffer` functions sign and verify `SHA-256(data)`, as go-bk's JSON
//!   envelope and `k256`'s own `Signer`/`Verifier` do. Anything a protocol
//!   does to the data first (the JSON envelope drops backslashes) is the
//!   caller's.
//!
//! ```rust
//! use chain_gang::util::ecdsa::{public_key, sign_buffer, verify_buffer};
//!
//! let private_key = [7u8; 32];
//! let signature = sign_buffer(&private_key, b"hello").unwrap();
//! let public_key = public_key(&private_key).unwrap();
//! assert!(verify_buffer(&public_key, b"hello", &signature));
//! assert!(!verify_buffer(&public_key, b"hullo", &signature));
//! ```

use k256::ecdsa::{
    signature::{
        hazmat::{PrehashSigner, PrehashVerifier},
        SignatureEncoding,
    },
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};

use crate::util::ChainGangError;

/// The OTDA `uint256(1)` constant digest, as raw bytes: `01` then 31 zeros.
///
/// The original sighash algorithm returns it for an input with no paired
/// output. It commits to no transaction, so a signature over it would be valid
/// wherever it recurs. See `docs/otda-constant-digest.md`.
const OTDA_CONSTANT_DIGEST: [u8; 32] = {
    let mut digest = [0u8; 32];
    digest[0] = 1;
    digest
};

/// Signs `digest`, refusing the OTDA constant digest. The one signer behind
/// [`sign_digest`], [`sign_buffer`] and
/// [`crate::transaction::generate_signature`].
pub(crate) fn sign_prehash(
    private_key: &[u8; 32],
    digest: &[u8; 32],
) -> Result<Signature, ChainGangError> {
    if *digest == OTDA_CONSTANT_DIGEST {
        return Err(ChainGangError::BadArgument(
            "refusing to sign an OTDA constant digest".to_string(),
        ));
    }
    Ok(signing_key(private_key)?.sign_prehash(digest)?)
}

/// The signing key for `private_key`, or `BadArgument` when it is zero or not
/// below the curve order. The message names no key material.
fn signing_key(private_key: &[u8; 32]) -> Result<SigningKey, ChainGangError> {
    SigningKey::from_slice(private_key)
        .map_err(|_| ChainGangError::BadArgument("invalid private key".to_string()))
}

/// Signs a 32-byte digest, returning a low-S DER signature with no sighash byte.
///
/// The digest is signed exactly as given: a BSV sighash goes in the order
/// [`crate::transaction::sighash::sighash`] returns it.
///
/// # Errors
///
/// [`ChainGangError::BadArgument`] for the OTDA `uint256(1)` constant digest,
/// which no caller has a reason to sign, and `BadArgument("invalid private
/// key")` for a private key that is zero or not below the curve order.
pub fn sign_digest(private_key: &[u8; 32], digest: &[u8; 32]) -> Result<Vec<u8>, ChainGangError> {
    let signature = sign_prehash(private_key, digest)?;
    Ok(signature.normalize_s().to_der().to_vec())
}

/// Signs `SHA-256(data)`, returning a low-S DER signature.
///
/// # Errors
///
/// As [`sign_digest`].
pub fn sign_buffer(private_key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, ChainGangError> {
    sign_digest(private_key, &sha256(data))
}

/// Whether `der` is a valid low-S signature of `digest` by `public_key`.
///
/// `public_key` is SEC1, compressed (33 bytes, `02` or `03`) or uncompressed
/// (65 bytes, `04`), the node's `IsCompressedOrUncompressedPubKey` rule; any
/// other prefix, such as SEC1's compact `05` or a hybrid `06`/`07` key, is
/// `false`. A key or signature that does not parse is `false`, not an error.
pub fn verify_digest(public_key: &[u8], digest: &[u8; 32], der: &[u8]) -> bool {
    // `from_sec1_bytes` also takes the compact tag `05`, which would make
    // `05 || x` an alias of `02 || x`. Same check as `script::checker`.
    if !matches!(
        (public_key.len(), public_key.first()),
        (33, Some(2 | 3)) | (65, Some(4))
    ) {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(der) else {
        return false;
    };
    verifying_key.verify_prehash(digest, &signature).is_ok()
}

/// Whether `der` is a valid low-S signature of `SHA-256(data)` by `public_key`.
///
/// As [`verify_digest`].
pub fn verify_buffer(public_key: &[u8], data: &[u8], der: &[u8]) -> bool {
    verify_digest(public_key, &sha256(data), der)
}

/// The compressed SEC1 public key (33 bytes) for `private_key`.
///
/// # Errors
///
/// `BadArgument("invalid private key")` for a private key that is zero or not
/// below the curve order.
pub fn public_key(private_key: &[u8; 32]) -> Result<[u8; 33], ChainGangError> {
    let point = signing_key(private_key)?
        .verifying_key()
        .to_sec1_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(point.as_bytes());
    Ok(out)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::flip_to_high_s;
    use k256::ecdsa::signature::{Signer, Verifier};

    // Known answers from go-bk v0.1.6 (`bec.PrivKeyFromBytes`, `Sign`,
    // `Serialise`, `SerialiseCompressed`), for the key SHA-256("chain-gang
    // CS-789 test key"). go-bk signs with an RFC 6979 nonce and low S, so the
    // bytes must match exactly, not just verify. go-bk's
    // `envelope.JSONEnvelope.IsValid` accepted BUFFER_SIG over PAYLOAD.
    const PRIVATE_KEY: &str = "ff119aae3112d1e04705ff3decb2ad0ccd563cd1376b940b7071b26113bf3b67";
    const PUBLIC_KEY: &str = "0301ea9c054ad7b8efb9cfafe1cd39bd1eb6c78b1bd20f8585df1e717e267eba04";
    const PUBLIC_KEY_UNCOMPRESSED: &str = "0401ea9c054ad7b8efb9cfafe1cd39bd1eb6c78b1bd20f8585df1e717e267eba042c0a84ff12ca682eb00f10ba20c8bde69007e3f21a34918f2c3e20cd69b07347";
    const PAYLOAD: &str =
        r#"{"apiVersion":"1.5.0","timestamp":"2026-12-17T00:00:00.000Z","minerId":"go-bk"}"#;
    const BUFFER_SIG: &str = "3044022030022f8c3ed2b1680c431d8aa3baa00ef0d275973484fc47b589e886d78ad6f0022071dc8920b6c549792605fc5cb9372a855ae06641992ce7996d2d604aef9d889a";
    // SHA-256("chain-gang CS-789 digest")
    const DIGEST: &str = "2c493e1b327a010fa0cc6876a1d523e4847ee8f528c223c69c748a33fe250faa";
    const DIGEST_SIG: &str = "3045022100fb15cd5ed0624f0ca6d4a53845a093ace138197aa2d36ebf4696ad632b86ee3502205fd03c2491f969d7bccbde3ef1f5bfe77ec6a5883f226465b6508ed61fdc6481";

    fn bytes32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    fn key() -> [u8; 32] {
        bytes32(PRIVATE_KEY)
    }

    #[test]
    fn public_key_matches_go_bk() {
        assert_eq!(hex::encode(public_key(&key()).unwrap()), PUBLIC_KEY);
    }

    #[test]
    fn sign_digest_matches_go_bk() {
        let sig = sign_digest(&key(), &bytes32(DIGEST)).unwrap();
        assert_eq!(hex::encode(sig), DIGEST_SIG);
    }

    #[test]
    fn sign_buffer_matches_go_bk() {
        let sig = sign_buffer(&key(), PAYLOAD.as_bytes()).unwrap();
        assert_eq!(hex::encode(sig), BUFFER_SIG);
    }

    #[test]
    fn go_bk_signatures_verify() {
        let public = hex::decode(PUBLIC_KEY).unwrap();
        let uncompressed = hex::decode(PUBLIC_KEY_UNCOMPRESSED).unwrap();
        let buffer_sig = hex::decode(BUFFER_SIG).unwrap();
        let digest_sig = hex::decode(DIGEST_SIG).unwrap();
        for key in [&public, &uncompressed] {
            assert!(verify_buffer(key, PAYLOAD.as_bytes(), &buffer_sig));
            assert!(verify_digest(key, &bytes32(DIGEST), &digest_sig));
        }
    }

    #[test]
    fn buffer_is_the_digest_of_its_sha256() {
        let digest = sha256(PAYLOAD.as_bytes());
        assert_eq!(
            sign_buffer(&key(), PAYLOAD.as_bytes()).unwrap(),
            sign_digest(&key(), &digest).unwrap()
        );
    }

    /// What mapi-lite's envelope did with `k256` directly: `try_sign` and
    /// `verify` on the message. The new functions must answer the same.
    #[test]
    fn buffer_functions_match_k256_signer_and_verifier() {
        let signing_key = SigningKey::from_slice(&key()).unwrap();
        let direct: Signature = signing_key.try_sign(PAYLOAD.as_bytes()).unwrap();
        assert_eq!(
            sign_buffer(&key(), PAYLOAD.as_bytes()).unwrap(),
            direct.to_der().as_bytes()
        );
        let public = public_key(&key()).unwrap();
        let high_s = flip_to_high_s(&direct);
        for (sig, data) in [
            (direct, PAYLOAD.as_bytes()),
            (direct, b"other".as_slice()),
            (high_s, PAYLOAD.as_bytes()),
        ] {
            assert_eq!(
                verify_buffer(&public, data, sig.to_der().as_bytes()),
                signing_key.verifying_key().verify(data, &sig).is_ok()
            );
        }
    }

    #[test]
    fn rejects_wrong_data_key_or_digest() {
        let public = hex::decode(PUBLIC_KEY).unwrap();
        let other = public_key(&[7u8; 32]).unwrap();
        let sig = hex::decode(BUFFER_SIG).unwrap();
        assert!(!verify_buffer(&public, b"{}", &sig));
        assert!(!verify_buffer(&other, PAYLOAD.as_bytes(), &sig));
        assert!(!verify_digest(&public, &[9u8; 32], &sig));
    }

    #[test]
    fn rejects_high_s() {
        let low = Signature::from_der(&hex::decode(BUFFER_SIG).unwrap()).unwrap();
        let high = flip_to_high_s(&low);
        let public = hex::decode(PUBLIC_KEY).unwrap();
        assert!(!verify_buffer(
            &public,
            PAYLOAD.as_bytes(),
            high.to_der().as_bytes()
        ));
    }

    #[test]
    fn malformed_input_does_not_verify() {
        let public = hex::decode(PUBLIC_KEY).unwrap();
        let sig = hex::decode(BUFFER_SIG).unwrap();
        assert!(!verify_buffer(&[], PAYLOAD.as_bytes(), &sig));
        assert!(!verify_buffer(&public[..32], PAYLOAD.as_bytes(), &sig));
        assert!(!verify_buffer(&public, PAYLOAD.as_bytes(), &[]));
        assert!(!verify_buffer(
            &public,
            PAYLOAD.as_bytes(),
            &sig[..sig.len() - 1]
        ));
    }

    #[test]
    fn signatures_are_low_s_der_without_a_sighash_byte() {
        for i in 0..32u8 {
            let sig = sign_digest(&key(), &[i; 32]).unwrap();
            let parsed = Signature::from_der(&sig).expect("the whole output is DER");
            assert_eq!(parsed.normalize_s(), parsed);
        }
    }

    #[test]
    fn refuses_the_otda_constant_digest() {
        let mut digest = [0u8; 32];
        digest[0] = 1;
        match sign_digest(&key(), &digest) {
            Err(ChainGangError::BadArgument(message)) => {
                assert!(message.contains("OTDA constant digest"))
            }
            other => panic!("expected BadArgument, got {other:?}"),
        }
        // Display order (the bytes reversed) is an ordinary digest.
        digest.reverse();
        assert!(sign_digest(&key(), &digest).is_ok());
    }

    #[test]
    fn invalid_private_keys_are_errors() {
        // Zero, and the curve order n.
        let order = bytes32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let is_invalid_key = |e: ChainGangError| matches!(e, ChainGangError::BadArgument(ref m) if m == "invalid private key");
        for bad in [[0u8; 32], order] {
            assert!(is_invalid_key(sign_digest(&bad, &[3u8; 32]).unwrap_err()));
            assert!(is_invalid_key(sign_buffer(&bad, b"x").unwrap_err()));
            assert!(is_invalid_key(public_key(&bad).unwrap_err()));
        }
    }

    #[test]
    fn only_02_03_and_04_public_keys_verify() {
        // An even-Y key, so `05 || x` would alias `02 || x` under plain SEC1.
        let mut private_key = key();
        let compressed = loop {
            let k = public_key(&private_key).unwrap();
            if k[0] == 2 {
                break k;
            }
            private_key[31] = private_key[31].wrapping_add(1);
        };
        let digest = [9u8; 32];
        let sig = sign_digest(&private_key, &digest).unwrap();
        let uncompressed = SigningKey::from_slice(&private_key)
            .unwrap()
            .verifying_key()
            .to_sec1_point(false);
        let uncompressed = uncompressed.as_bytes();
        assert!(verify_digest(&compressed, &digest, &sig));
        assert!(verify_digest(uncompressed, &digest, &sig));

        // Every other prefix on the 33-byte form, including compact `05`.
        for prefix in (0..=255u8).filter(|p| *p != 2) {
            let mut alias = compressed;
            alias[0] = prefix;
            assert!(!verify_digest(&alias, &digest, &sig), "prefix {prefix:02x}");
        }
        // Hybrid keys: `06`/`07` with the full point.
        for prefix in [6u8, 7] {
            let mut hybrid = uncompressed.to_vec();
            hybrid[0] = prefix;
            assert!(
                !verify_digest(&hybrid, &digest, &sig),
                "prefix {prefix:02x}"
            );
        }
    }
}
