//! Pay-to-public-key-hash transaction scripts

use crate::script::op_codes::{
    OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_PUSH, OP_PUSHDATA1, OP_PUSHDATA2,
    OP_PUSHDATA4,
};
use crate::script::Script;
use crate::util::{ChainGangError, Hash160};
use std::ops::RangeInclusive;

/// Creates the pubkey script to send to an address
pub fn create_lock_script(address: &Hash160) -> Script {
    let mut script = Script::new();
    script.append(OP_DUP);
    script.append(OP_HASH160);
    script.append_data(&address.0);
    script.append(OP_EQUALVERIFY);
    script.append(OP_CHECKSIG);
    script
}

/// Creates a sigscript to sign a p2pkh transaction. `public_key` is the
/// SEC1 key the address commits to: 33 bytes compressed or 65 uncompressed.
/// Debug builds panic on any other length.
pub fn create_unlock_script(sig: &[u8], public_key: &[u8]) -> Script {
    debug_assert!(
        matches!(public_key.len(), 33 | 65),
        "public key is {} bytes; expected 33 or 65",
        public_key.len()
    );
    let mut unlock_script = Script::new();
    unlock_script.append_data(sig);
    unlock_script.append_data(public_key);
    unlock_script
}

/// Returns whether the lock_script is p2pkh
pub fn check_lock_script(lock_script: &[u8]) -> bool {
    lock_script.len() == 25
        && lock_script[0] == OP_DUP
        && lock_script[1] == OP_HASH160
        && lock_script[2] == OP_PUSH + 20
        && lock_script[23] == OP_EQUALVERIFY
        && lock_script[24] == OP_CHECKSIG
}

/// Lengths of signature, sighash byte included, that the node's
/// `IsValidSignatureEncoding` accepts.
const SIG_LENGTHS: RangeInclusive<usize> = 9..=73;

/// Reads the push at `i`, a direct push or `OP_PUSHDATA1`, 2 or 4, all of
/// which the interpreter accepts. Returns its data and the index after it,
/// or `None` for any other opcode or a push that runs past the end.
fn read_push(script: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let opcode = *script.get(i)?;
    let (start, len) = match opcode {
        1..=75 => (i + 1, usize::from(opcode)),
        OP_PUSHDATA1 => (i + 2, usize::from(*script.get(i + 1)?)),
        OP_PUSHDATA2 => {
            let len = script.get(i + 1..i + 3)?;
            (i + 3, usize::from(u16::from_le_bytes([len[0], len[1]])))
        }
        OP_PUSHDATA4 => {
            let len = script.get(i + 1..i + 5)?;
            let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]);
            (i + 5, usize::try_from(len).ok()?)
        }
        _ => return None,
    };
    let end = start.checked_add(len)?;
    Some((script.get(start..end)?, end))
}

/// Returns the public key a P2PKH unlock script pushes, or `None` if the
/// script does not have the shape [`check_unlock_script`] describes.
fn unlock_script_pubkey(unlock_script: &[u8]) -> Option<&[u8]> {
    let (sig, i) = read_push(unlock_script, 0)?;
    let (pubkey, end) = read_push(unlock_script, i)?;
    let shaped = SIG_LENGTHS.contains(&sig.len())
        && (pubkey.len() == 33 || pubkey.len() == 65)
        && end == unlock_script.len();
    shaped.then_some(pubkey)
}

/// Returns whether the unlock_script is p2pkh
///
/// That is, a push of a 9 to 73-byte signature, the lengths the node accepts
/// for a DER signature and its sighash byte, then a push of a 33 or 65-byte
/// public key, and nothing else. Either push may be direct or use
/// `OP_PUSHDATA1`, 2 or 4. The bytes are not parsed: this checks the script's
/// shape, not that the signature is well formed.
///
/// It used to require a direct push of a 71 to 73-byte signature, so it
/// rejected spends the interpreter accepts: the valid signatures, about 1 in
/// 270, whose `r` or `s` has a leading zero byte, and pushes that are not
/// minimal, which the node's policy allows in a version-2 transaction after
/// Chronicle (#281).
pub fn check_unlock_script(unlock_script: &[u8]) -> bool {
    unlock_script_pubkey(unlock_script).is_some()
}

/// Returns whether the lock_script is a P2PKH send to the provided address
pub fn check_lock_script_addr(hash160: &Hash160, lock_script: &[u8]) -> bool {
    check_lock_script(lock_script) && lock_script[3..23] == hash160.0
}

/// Returns whether the unlock_script is p2pkh and pushes `pubkey`
pub fn check_unlock_script_addr(pubkey: &[u8], unlock_script: &[u8]) -> bool {
    unlock_script_pubkey(unlock_script) == Some(pubkey)
}

/// Returns the public key this unlock_script was sent from
pub fn extract_pubkey(unlock_script: &[u8]) -> Result<Vec<u8>, ChainGangError> {
    unlock_script_pubkey(unlock_script)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| ChainGangError::BadData("Script is not a sigscript for P2PKH".to_string()))
}

/// Returns the address this lock_script sends to
pub fn extract_pubkeyhash(lock_script: &[u8]) -> Result<Hash160, ChainGangError> {
    if check_lock_script(lock_script) {
        let mut hash160 = Hash160([0; 20]);
        hash160.0.clone_from_slice(&lock_script[3..23]);
        Ok(hash160)
    } else {
        Err(ChainGangError::BadData(
            "Script is not a standard P2PKH".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::op_codes::{OP_0, OP_1};

    #[test]
    fn check_lock_script_test() {
        let mut s = Script::new();
        assert!(!check_lock_script(&s.0));
        s.append(OP_DUP);
        s.append(OP_HASH160);
        s.append_data(&Hash160([1; 20]).0);
        s.append(OP_EQUALVERIFY);
        s.append(OP_CHECKSIG);
        assert!(check_lock_script(&s.0));
        s.append(OP_1);
        assert!(!check_lock_script(&s.0));
    }

    #[test]
    fn check_unlock_script_test() {
        assert!(!check_unlock_script(&Script::new().0));

        let mut sig71pkh33 = Script::new();
        sig71pkh33.append_data(&[0; 71]);
        assert!(!check_unlock_script(&sig71pkh33.0));
        sig71pkh33.append_data(&[0; 33]);
        assert!(check_unlock_script(&sig71pkh33.0));
        sig71pkh33.append(OP_1);
        assert!(!check_unlock_script(&sig71pkh33.0));

        let mut sig73pkh65 = Script::new();
        sig73pkh65.append_data(&[0; 73]);
        sig73pkh65.append_data(&[0; 65]);
        assert!(check_unlock_script(&sig73pkh65.0));

        // The node's DER length range, sighash byte included.
        for (sig_len, expected) in [(8, false), (9, true), (70, true), (73, true), (74, false)] {
            let mut script = Script::new();
            script.append_data(&vec![0x30; sig_len]);
            script.append_data(&[2; 33]);
            assert_eq!(check_unlock_script(&script.0), expected, "{sig_len}");
            assert_eq!(extract_pubkey(&script.0).is_ok(), expected, "{sig_len}");
        }

        let mut sig72pkh30 = Script::new();
        sig72pkh30.append_data(&[0; 72]);
        sig72pkh30.append_data(&[0; 30]);
        assert!(!check_unlock_script(&sig72pkh30.0));
    }

    #[test]
    fn check_lock_script_addr_test() {
        let s = create_lock_script(&Hash160([5; 20]));
        assert!(check_lock_script_addr(&Hash160([5; 20]), &s.0));
    }

    #[test]
    fn check_unlock_script_addr_test() {
        let mut s = Script::new();
        s.append_data(&[5; 71]);
        s.append_data(&[6; 65]);
        assert!(check_unlock_script_addr(&[6; 65], &s.0));
        assert!(!check_unlock_script_addr(&[7; 65], &s.0));
    }

    /// `data` pushed with `opcode`, which is `OP_PUSHDATA1`, 2 or 4.
    fn pushdata(opcode: u8, data: &[u8]) -> Vec<u8> {
        let len = data.len() as u32;
        let mut push = vec![opcode];
        match opcode {
            OP_PUSHDATA1 => push.push(len as u8),
            OP_PUSHDATA2 => push.extend((len as u16).to_le_bytes()),
            _ => push.extend(len.to_le_bytes()),
        }
        push.extend(data);
        push
    }

    /// The interpreter accepts a push of any form, and after Chronicle the
    /// node's policy does too for a version-2 transaction, so a P2PKH spend
    /// may push its signature or key with OP_PUSHDATA1, 2 or 4. The helpers
    /// took only direct pushes, and read the key as everything after its
    /// push opcode (#281).
    #[test]
    fn unlock_script_pushes_of_any_form() {
        let sig = [0x30; 70];
        let key = [2; 33];
        let direct = |data: &[u8]| {
            let mut script = Script::new();
            script.append_data(data);
            script.0
        };
        for opcode in [OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4] {
            let forms = [
                [pushdata(opcode, &sig), direct(&key)].concat(),
                [direct(&sig), pushdata(opcode, &key)].concat(),
                [pushdata(opcode, &sig), pushdata(opcode, &key)].concat(),
            ];
            for script in forms {
                assert!(check_unlock_script(&script), "{script:02x?}");
                assert!(check_unlock_script_addr(&key, &script));
                assert_eq!(extract_pubkey(&script).unwrap(), key);
            }
        }
    }

    /// Shapes that are not a P2PKH spend, whatever their push forms.
    #[test]
    fn unlock_script_rejects_other_shapes() {
        let sig = [0x30; 70];
        let key = [2; 33];
        let rejected = [
            // An empty signature.
            [vec![OP_0], pushdata(OP_PUSHDATA1, &key)].concat(),
            // A key push that runs past the end of the script.
            [vec![70], sig.to_vec(), vec![33], key[..10].to_vec()].concat(),
            [
                pushdata(OP_PUSHDATA1, &sig),
                vec![OP_PUSHDATA1, 33],
                key[..10].to_vec(),
            ]
            .concat(),
            // A key push that declares more bytes than the script has, where
            // the bytes that are there have a valid key length: 65 declared
            // with 33 present, and 66 declared with 65 present.
            [vec![70], sig.to_vec(), vec![65], key.to_vec()].concat(),
            [
                pushdata(OP_PUSHDATA1, &sig),
                vec![OP_PUSHDATA1, 65],
                key.to_vec(),
            ]
            .concat(),
            [
                pushdata(OP_PUSHDATA1, &sig),
                vec![OP_PUSHDATA1, 66],
                [4; 65].to_vec(),
            ]
            .concat(),
            // A PUSHDATA length field cut short.
            [pushdata(OP_PUSHDATA1, &sig), vec![OP_PUSHDATA2, 33]].concat(),
            // Signature or key of the wrong length.
            [
                pushdata(OP_PUSHDATA1, &[0x30; 74]),
                pushdata(OP_PUSHDATA1, &key),
            ]
            .concat(),
            [
                pushdata(OP_PUSHDATA1, &sig),
                pushdata(OP_PUSHDATA1, &[2; 34]),
            ]
            .concat(),
            [
                pushdata(OP_PUSHDATA1, &sig),
                pushdata(OP_PUSHDATA1, &[4; 66]),
            ]
            .concat(),
            // Anything after the key.
            [
                pushdata(OP_PUSHDATA1, &sig),
                pushdata(OP_PUSHDATA1, &key),
                vec![OP_1],
            ]
            .concat(),
        ];
        for script in rejected {
            assert!(!check_unlock_script(&script), "{script:02x?}");
            assert!(!check_unlock_script_addr(&key, &script), "{script:02x?}");
            assert!(extract_pubkey(&script).is_err(), "{script:02x?}");
        }
    }
}
