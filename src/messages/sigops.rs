//! Signature-operation counting before Genesis, as bitcoin-sv v1.2.3's
//! `CScript::GetSigOpCount` (`src/script/script.cpp`) and
//! `GetSigOpCountWithoutP2SH` / `GetP2SHSigOpCount` (`src/validation.cpp`)
//!
//! After Genesis the node counts no sigops when validating blocks, so only
//! the pre-Genesis rules are here.

use crate::messages::{Tx, TxOut};
use crate::script::next_op_cursor;
use crate::script::op_codes::{
    OP_1, OP_16, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY,
    OP_ENDIF, OP_EQUAL, OP_HASH160, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4,
    OP_RETURN, OP_VERIF, OP_VERNOTIF,
};

/// The most sigops a transaction may have before Genesis (the node's
/// `MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS`)
pub const MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS: u64 = 20_000;

/// The most sigops a block may have before Genesis, per started megabyte of
/// its serialized size (the node's `MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS`)
pub const MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS: u64 = 20_000;

/// What a bare `OP_CHECKMULTISIG` counts for before Genesis (the node's
/// `MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS`)
const MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS: u64 = 20;

/// The opcode the node's instruction iterator gives a byte it cannot read,
/// and the byte `0xff` itself
const OP_INVALIDOPCODE: u8 = 0xff;

/// The block sigop limit before Genesis for a block of `block_size` bytes:
/// 20,000 for each started megabyte (the node's
/// `GetMaxBlockSigOpsConsensusBeforeGenesis`)
pub fn max_block_sigops_before_genesis(block_size: usize) -> u64 {
    let megabytes = (block_size as u64).saturating_sub(1) / 1_000_000 + 1;
    megabytes.saturating_mul(MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS)
}

/// One instruction: its opcode and the data it pushes, or `None` where the
/// node's iterator would give `OP_INVALIDOPCODE` and stop (a truncated push,
/// or the byte `0xff`)
fn instructions(script: &[u8]) -> impl Iterator<Item = Option<(u8, &[u8])>> {
    let mut i = 0;
    std::iter::from_fn(move || {
        let &opcode = script.get(i)?;
        let start = i;
        match next_op_cursor(i, script) {
            Ok(next) if opcode != OP_INVALIDOPCODE => {
                i = next;
                let header = match opcode {
                    1..=75 => 1,
                    OP_PUSHDATA1 => 2,
                    OP_PUSHDATA2 => 3,
                    OP_PUSHDATA4 => 5,
                    _ => next - start,
                };
                Some(Some((opcode, &script[start + header..next])))
            }
            _ => {
                i = script.len();
                Some(None)
            }
        }
    })
}

/// The sigops in a script as the node counts them outside a redeem script
/// (`GetSigOpCount(false, ...)` before Genesis): each `OP_CHECKSIG` is one,
/// and each `OP_CHECKMULTISIG` is 20 whatever the key count. Counting stops
/// at an instruction that cannot be read.
pub fn legacy_sigops(script: &[u8]) -> u64 {
    let mut n = 0;
    for instruction in instructions(script) {
        let Some((opcode, _)) = instruction else {
            break;
        };
        match opcode {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => n += 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                n += MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS
            }
            _ => {}
        }
    }
    n
}

/// The sigops in a P2SH redeem script (`GetSigOpCount(true, ...)`): an
/// `OP_CHECKMULTISIG` right after `OP_1` to `OP_16` counts that many, and
/// counting stops at an `OP_RETURN` outside any `IF`. `None` for an
/// `OP_ENDIF` with no `IF` open, which the node reports as a sigop count
/// error.
pub fn accurate_sigops(script: &[u8]) -> Option<u64> {
    let mut n = 0;
    let mut scope: i64 = 0;
    let mut last: Option<u8> = None;
    for instruction in instructions(script) {
        let Some((opcode, _)) = instruction else {
            break;
        };
        match opcode {
            OP_RETURN if scope == 0 => break,
            OP_IF | OP_NOTIF | OP_VERIF | OP_VERNOTIF => scope += 1,
            OP_ENDIF => {
                scope -= 1;
                if scope < 0 {
                    return None;
                }
            }
            OP_CHECKSIG | OP_CHECKSIGVERIFY => n += 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => {
                n += match last {
                    Some(k @ OP_1..=OP_16) => u64::from(k - OP_1 + 1),
                    _ => MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS,
                }
            }
            _ => {}
        }
        last = Some(opcode);
    }
    Some(n)
}

/// Whether `script` is the P2SH template `OP_HASH160 <20 bytes> OP_EQUAL`
fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[0] == OP_HASH160 && script[1] == 20 && script[22] == OP_EQUAL
}

/// The sigops of a transaction's own scripts, its inputs' unlock scripts and
/// its outputs' lock scripts (the node's `GetSigOpCountWithoutP2SH`)
pub fn tx_legacy_sigops(tx: &Tx) -> u64 {
    let unlock: u64 = tx
        .inputs
        .iter()
        .map(|input| legacy_sigops(&input.unlock_script.0))
        .sum();
    let lock: u64 = tx
        .outputs
        .iter()
        .map(|output| legacy_sigops(&output.lock_script.0))
        .sum();
    unlock + lock
}

/// The sigops in the redeem script an input runs, if the output it spends is
/// P2SH (the node's `GetP2SHSigOpCount`, for one input): the redeem script
/// is the last item the unlock script pushes, and an unlock script that is
/// not push-only (any opcode above `OP_16`) or cannot be read counts 0.
/// `None` for a sigop count error in the redeem script.
pub fn p2sh_sigops(spent: &TxOut, unlock_script: &[u8]) -> Option<u64> {
    if !is_p2sh(&spent.lock_script.0) {
        return Some(0);
    }
    let mut redeem: &[u8] = &[];
    for instruction in instructions(unlock_script) {
        match instruction {
            Some((opcode, data)) if opcode <= OP_16 => redeem = data,
            _ => return Some(0),
        }
    }
    accurate_sigops(redeem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::op_codes::{OP_0, OP_2, OP_3, OP_DUP, OP_ELSE, OP_NOP};
    use crate::script::Script;

    #[test]
    fn legacy_counts_checksig_1_and_checkmultisig_20() {
        assert_eq!(legacy_sigops(&[]), 0);
        assert_eq!(legacy_sigops(&[OP_CHECKSIG, OP_CHECKSIGVERIFY]), 2);
        assert_eq!(
            legacy_sigops(&[OP_2, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY]),
            40
        );
        // Pushed bytes are data, not opcodes.
        assert_eq!(legacy_sigops(&[2, OP_CHECKSIG, OP_CHECKSIG]), 0);
        assert_eq!(
            legacy_sigops(&[OP_PUSHDATA1, 1, OP_CHECKSIG, OP_CHECKSIG]),
            1
        );
        // Legacy counting does not stop at OP_RETURN.
        assert_eq!(legacy_sigops(&[OP_RETURN, OP_CHECKSIG]), 1);
    }

    #[test]
    fn counting_stops_where_the_script_cannot_be_read() {
        // A push longer than what remains
        assert_eq!(legacy_sigops(&[OP_CHECKSIG, 5, OP_CHECKSIG]), 1);
        assert_eq!(
            legacy_sigops(&[OP_CHECKSIG, OP_PUSHDATA2, 1, OP_CHECKSIG]),
            1
        );
        // A length field cut short
        assert_eq!(legacy_sigops(&[OP_CHECKSIG, OP_PUSHDATA4, 1, 0]), 1);
        // The byte 0xff
        assert_eq!(legacy_sigops(&[OP_CHECKSIG, 0xff, OP_CHECKSIG]), 1);
        assert_eq!(accurate_sigops(&[OP_CHECKSIG, 0xff, OP_CHECKSIG]), Some(1));
    }

    #[test]
    fn accurate_reads_the_key_count_before_checkmultisig() {
        assert_eq!(accurate_sigops(&[OP_1, OP_CHECKMULTISIG]), Some(1));
        assert_eq!(accurate_sigops(&[OP_16, OP_CHECKMULTISIGVERIFY]), Some(16));
        // Anything else before it counts 20, including OP_0 and a push.
        assert_eq!(accurate_sigops(&[OP_0, OP_CHECKMULTISIG]), Some(20));
        assert_eq!(accurate_sigops(&[1, 3, OP_CHECKMULTISIG]), Some(20));
        assert_eq!(accurate_sigops(&[OP_CHECKMULTISIG]), Some(20));
        // Only the opcode right before it counts.
        assert_eq!(accurate_sigops(&[OP_3, OP_DUP, OP_CHECKMULTISIG]), Some(20));
    }

    #[test]
    fn accurate_stops_at_a_top_level_op_return() {
        assert_eq!(
            accurate_sigops(&[OP_CHECKSIG, OP_RETURN, OP_CHECKSIG]),
            Some(1)
        );
        // Inside an IF it does not stop.
        assert_eq!(
            accurate_sigops(&[
                OP_IF,
                OP_RETURN,
                OP_ELSE,
                OP_CHECKSIG,
                OP_ENDIF,
                OP_CHECKSIG
            ]),
            Some(2)
        );
        for open in [OP_NOTIF, OP_VERIF, OP_VERNOTIF] {
            assert_eq!(
                accurate_sigops(&[open, OP_RETURN, OP_ENDIF, OP_CHECKSIG]),
                Some(1),
                "{open:#x}"
            );
        }
    }

    #[test]
    fn an_unmatched_endif_is_an_error() {
        assert_eq!(accurate_sigops(&[OP_ENDIF]), None);
        assert_eq!(accurate_sigops(&[OP_IF, OP_ENDIF, OP_ENDIF]), None);
        assert_eq!(accurate_sigops(&[OP_IF, OP_ENDIF, OP_NOP]), Some(0));
    }

    fn p2sh_out(redeem: &[u8]) -> TxOut {
        let mut lock = Script(vec![OP_HASH160, 20]);
        lock.append_slice(&crate::util::hash160(redeem).0);
        lock.append(OP_EQUAL);
        TxOut {
            satoshis: 0,
            lock_script: lock,
        }
    }

    #[test]
    fn p2sh_counts_the_last_push_of_the_unlock_script() {
        let redeem = [OP_2, OP_CHECKMULTISIG, OP_CHECKSIG];
        let out = p2sh_out(&redeem);
        let mut unlock = Script::new();
        unlock.append_data(&[OP_CHECKSIG; 5]);
        unlock.append_data(&redeem);
        assert_eq!(p2sh_sigops(&out, &unlock.0), Some(3));
        // OP_1 to OP_16 and OP_0 are push-only and push no redeem bytes.
        assert_eq!(p2sh_sigops(&out, &[OP_0]), Some(0));
        let mut then_n = unlock.clone();
        then_n.append(OP_16);
        assert_eq!(p2sh_sigops(&out, &then_n.0), Some(0));
        // An unlock script that is not push-only, or cannot be read, counts 0.
        let mut not_push = unlock.clone();
        not_push.append(OP_NOP);
        assert_eq!(p2sh_sigops(&out, &not_push.0), Some(0));
        let mut nop_first = Script(vec![OP_NOP]);
        nop_first.append_data(&redeem);
        assert_eq!(p2sh_sigops(&out, &nop_first.0), Some(0));
        let mut truncated = unlock.clone();
        truncated.append(5);
        assert_eq!(p2sh_sigops(&out, &truncated.0), Some(0));
        // An error in the redeem script is reported.
        let mut bad = Script::new();
        bad.append_data(&[OP_ENDIF]);
        assert_eq!(p2sh_sigops(&p2sh_out(&[OP_ENDIF]), &bad.0), None);
    }

    #[test]
    fn only_p2sh_outputs_count_a_redeem_script() {
        let mut unlock = Script::new();
        unlock.append_data(&[OP_CHECKSIG]);
        let mut lock = p2sh_out(&[OP_CHECKSIG]);
        assert_eq!(p2sh_sigops(&lock, &unlock.0), Some(1));
        for (i, byte) in [(0, OP_DUP), (1, 21), (22, OP_DUP)] {
            let mut other = lock.clone();
            other.lock_script.0[i] = byte;
            assert_eq!(p2sh_sigops(&other, &unlock.0), Some(0), "byte {i}");
        }
        lock.lock_script.0.push(OP_NOP);
        assert_eq!(p2sh_sigops(&lock, &unlock.0), Some(0), "24 bytes");
    }

    #[test]
    fn the_block_limit_is_per_started_megabyte() {
        assert_eq!(max_block_sigops_before_genesis(1), 20_000);
        assert_eq!(max_block_sigops_before_genesis(1_000_000), 20_000);
        assert_eq!(max_block_sigops_before_genesis(1_000_001), 40_000);
        assert_eq!(max_block_sigops_before_genesis(2_000_000), 40_000);
        assert_eq!(max_block_sigops_before_genesis(2_000_001), 60_000);
    }
}
