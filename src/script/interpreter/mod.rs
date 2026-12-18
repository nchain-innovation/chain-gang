//! Bitcoin script interpreter (evaluation engine).

mod eval;
mod memory;
mod multisig;
mod push;
mod rules;
mod script_code;
mod signature;

#[cfg(test)]
mod tests;

pub(crate) use push::next_op_cursor;
pub use push::{is_push_only, next_op};
pub use rules::{max_script_num_length, uses_relaxed_malleability, uses_two_phase_eval};
pub use script_code::{TwoPhaseEvalContext, TwoPhasePhase};

pub use eval::core_eval;
use eval::core_eval_with_memory_baseline;
use memory::stack_usage;
pub use memory::{
    DEFAULT_STACK_MEMORY_USAGE_CONSENSUS, DEFAULT_STACK_MEMORY_USAGE_POLICY, STACK_ELEMENT_OVERHEAD,
};

// Stack capacity defaults, which may exceeded
pub(crate) const STACK_CAPACITY: usize = 100;
pub(crate) const ALT_STACK_CAPACITY: usize = 10;

/// The node's limit on a stack element before Genesis, in bytes
/// (`MAX_SCRIPT_ELEMENT_SIZE_BEFORE_GENESIS`).
pub(crate) const MAX_SCRIPT_ELEMENT_SIZE_PREGENESIS: usize = 520;

/// The node's limit on the items on the stack and alt stack together, before
/// Genesis (`MAX_STACK_ELEMENTS_BEFORE_GENESIS`).
pub(crate) const MAX_STACK_ELEMENTS_PREGENESIS: usize = 1_000;

/// The node's limit on a script before Genesis, in bytes
/// (`MAX_SCRIPT_SIZE_BEFORE_GENESIS`).
pub(crate) const MAX_SCRIPT_SIZE_PREGENESIS: usize = 10_000;

/// The node's limit on a script after Genesis, in bytes
/// (`MAX_SCRIPT_SIZE_AFTER_GENESIS`, 4 GB less one byte): its consensus
/// limit, and the cap on its policy limit.
pub const MAX_SCRIPT_SIZE_AFTER_GENESIS: u64 = u32::MAX as u64;

/// The node's default limit on a script in policy mode after Genesis, in
/// bytes (`DEFAULT_MAX_SCRIPT_SIZE_POLICY_AFTER_GENESIS`, `-maxscriptsizepolicy`)
pub const DEFAULT_MAX_SCRIPT_SIZE_POLICY: u64 = 500_000;

/// The node's limit on the keys of an `OP_CHECKMULTISIG` before Genesis
/// (`MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS`).
pub(crate) const MAX_PUBKEYS_PER_MULTISIG_PREGENESIS: i32 = 20;

/// The node's limit on the opcodes in a script before Genesis
/// (`MAX_OPS_PER_SCRIPT_BEFORE_GENESIS`).
pub(crate) const MAX_OPS_PER_SCRIPT_PREGENESIS: usize = 500;

/// Execute the script with genesis rules
pub const NO_FLAGS: u32 = 0x00;

/// Flag to execute the script with pre-genesis rules
pub const PREGENESIS_RULES: u32 = 0x01;

/// Flag to apply consensus rules only, skipping the node's policy rules.
///
/// Without it, non-malleable transactions (version 1, or any version before
/// Chronicle) are also held to three rules the node applies to its mempool
/// but not to blocks: minimal pushes and minimal number encoding
/// (`MINIMALDATA`), an empty `OP_CHECKMULTISIG` dummy (`NULLDUMMY`), and a clean
/// stack (`CLEANSTACK`). They are in the node's `STANDARD_SCRIPT_VERIFY_FLAGS`
/// and in neither mandatory set: "scripts violating these flags may still be
/// present in valid blocks and we must accept those blocks". Checking a block
/// needs this flag; checking a transaction before broadcast usually does not,
/// since the node's mempool would reject a policy failure anyway (#205).
pub const CONSENSUS_ONLY: u32 = 0x02;

/// Discourage executing upgradeable NOPs, independent of other policy rules.
pub const DISCOURAGE_UPGRADABLE_NOPS: u32 = 0x04;

/// Select an explicit upgradeable-NOP policy rather than the default.
/// Combine with [`DISCOURAGE_UPGRADABLE_NOPS`] to enable the policy.
///
/// Without this flag, the restored opcodes on a pre-Chronicle output are
/// rejected unless [`CONSENSUS_ONLY`] is set, while NOP1, NOP9, NOP10 and CLTV
/// and CSV run as NOPs are rejected only under [`DISCOURAGE_UPGRADABLE_NOPS`].
/// `Tx` validation always sets this flag, choosing the node's default when the
/// caller does not: reject all of them in policy mode, none in consensus mode.
pub const EXPLICIT_UPGRADABLE_NOPS_POLICY: u32 = 0x08;

use crate::script::stack::Stack;
use crate::script::Checker;
use crate::util::ChainGangError;

use crate::script::stack::decode_bool;
use rules::{enforces_policy_rules, validate_final_stack};

/// Evaluates a spend of a pre-Genesis P2SH output, as the node's `VerifyScript`
/// does it (BIP-16).
///
/// The unlocking script runs first, and the stack it leaves is kept. The
/// locking script, `OP_HASH160 <h> OP_EQUAL`, then runs on it and must leave
/// true, which only proves the last push hashes to `<h>`. That last push is the
/// redeem script: the kept stack is restored, the redeem script popped from its
/// top, and run against what remains, and it is that run which must leave true.
/// The unlocking script must be push-only, so the stack it leaves is just its
/// pushes.
///
/// Each script runs on its own, as the node runs each in its own `EvalScript`:
/// its own `OP_CODESEPARATOR` position, its own alt stack, its own branch
/// balance. A `CHECKSIG` in the redeem script therefore signs the redeem script.
/// The final-stack checks apply once, after the redeem script, as the node's
/// `CLEANSTACK` does; checked after the locking script they would see the
/// redeem script's inputs still on the stack.
///
/// Before this, chain-gang ran only the unlocking and locking scripts, so a
/// pre-Genesis P2SH spend passed as long as it pushed a script with the right
/// hash, whatever that script did (#201).
pub(crate) fn eval_p2sh<T: Checker>(
    unlock_script: &[u8],
    lock_script: &[u8],
    checker: &mut T,
    flags: u32,
) -> Result<(), ChainGangError> {
    if !is_push_only(unlock_script) {
        return Err(ChainGangError::ScriptError(
            "P2SH unlocking script must be push-only".to_string(),
        ));
    }
    let (after_unlock, _, _) =
        core_eval(unlock_script, checker, flags, None, None, None, None, None)?;

    let (stack, _, _) = core_eval(
        lock_script,
        checker,
        flags,
        None,
        None,
        Some(after_unlock.clone()),
        None,
        None,
    )?;
    if !stack.last().is_some_and(|top| decode_bool(top)) {
        return Err(ChainGangError::ScriptError(
            "P2SH script hash does not match".to_string(),
        ));
    }

    let mut stack = after_unlock;
    // Non-empty: the locking script hashed its top item and matched.
    let redeem_script = stack.pop().ok_or_else(|| {
        ChainGangError::ScriptError("P2SH unlocking script pushes nothing".to_string())
    })?;
    let (stack, _, _) = core_eval(
        &redeem_script,
        checker,
        flags,
        None,
        None,
        Some(stack),
        None,
        None,
    )?;
    validate_final_stack(&stack, enforces_policy_rules(checker, flags))
}

/// Executes a script
pub fn eval<T: Checker>(script: &[u8], checker: &mut T, flags: u32) -> Result<(), ChainGangError> {
    match core_eval(script, checker, flags, None, None, None, None, None) {
        Ok((stack, _alt_stack, _script_counter)) => {
            validate_final_stack(&stack, enforces_policy_rules(checker, flags))
        }
        Err(x) => Err(x),
    }
}

/// Evaluates a transaction input as the node's `VerifyScript` does: the
/// unlocking script runs on its own, then the locking script runs on the stack
/// it leaves.
///
/// Each script is evaluated separately, with its own alt stack and its own
/// branch balance, so neither can reach into the other: a push that runs past
/// the end of the unlocking script fails there rather than taking bytes from
/// the locking script, and an `IF` opened in one cannot close in the other.
///
/// `Tx::validate` used to evaluate `unlock OP_CODESEPARATOR lock` as one
/// script instead. Together with `is_push_only` accepting truncated pushes,
/// that let an unlocking script made of one push opcode and no data take the
/// separator and the whole locking script as its data and leave a true value,
/// so any output could be spent without a signature (for a P2PKH output the
/// unlocking script is the single byte `0x1a`). The node rejects that spend.
///
/// For `tx.version > 1` under Chronicle, use [`eval_two_phase`], whose
/// unlocking-phase `CHECKSIG` signs through the locking script.
pub fn eval_unlock_then_lock<T: Checker>(
    unlock: &[u8],
    lock: &[u8],
    checker: &mut T,
    flags: u32,
) -> Result<(), ChainGangError> {
    let (stack, alt_stack, _) = core_eval(unlock, checker, flags, None, None, None, None, None)?;
    let (stack, _, _) = core_eval_with_memory_baseline(
        lock,
        checker,
        flags,
        None,
        None,
        Some(stack),
        None,
        None,
        stack_usage(&alt_stack),
    )?;
    validate_final_stack(&stack, enforces_policy_rules(checker, flags))
}

/// Evaluates unlock and lock scripts in separate phases (Chronicle, `tx.version > 1`).
///
/// The main stack is carried from unlock to lock; conditional and alt stacks are cleared
/// between phases. As in the node, what the unlocking script left on its alt
/// stack still counts towards the stack memory limit while the locking script
/// runs. CHECKSIG scriptCode in the unlock phase spans from the last
/// OP_CODESEPARATOR in the unlock script through the end of the lock script.
pub fn eval_two_phase<T: Checker>(
    unlock: &[u8],
    lock: &[u8],
    checker: &mut T,
    flags: u32,
) -> Result<(), ChainGangError> {
    eval_two_phase_with_stack(unlock, lock, checker, flags).map(|_| ())
}

/// Like [`eval_two_phase`], but returns the final main and alt stacks after validation.
pub fn eval_two_phase_with_stack<T: Checker>(
    unlock: &[u8],
    lock: &[u8],
    checker: &mut T,
    flags: u32,
) -> Result<(Stack, Stack), ChainGangError> {
    let (stack, alt_stack, _) = two_phase_stacks(unlock, lock, checker, flags, None)?;
    check_final_stack(&stack, checker, flags)?;
    Ok((stack, alt_stack))
}

/// The two phases of [`eval_two_phase`], without its final-stack check. The
/// locking phase stops at byte offset `break_at` of the locking script, if
/// given, and the offset it stopped at is returned with the stacks.
pub(crate) fn two_phase_stacks<T: Checker>(
    unlock: &[u8],
    lock: &[u8],
    checker: &mut T,
    flags: u32,
    break_at: Option<usize>,
) -> Result<(Stack, Stack, Option<usize>), ChainGangError> {
    let ctx_unlock = TwoPhaseEvalContext {
        lock_script: lock,
        phase: TwoPhasePhase::Unlock,
    };
    let (stack, unlock_alt_stack, _) = core_eval(
        unlock,
        checker,
        flags,
        None,
        None,
        None,
        None,
        Some(&ctx_unlock),
    )?;

    let ctx_lock = TwoPhaseEvalContext {
        lock_script: lock,
        phase: TwoPhasePhase::Lock,
    };
    core_eval_with_memory_baseline(
        lock,
        checker,
        flags,
        None,
        break_at,
        Some(stack),
        None,
        Some(&ctx_lock),
        stack_usage(&unlock_alt_stack),
    )
}

/// Whether evaluation of a `len`-byte script stopped at `break_at` before its
/// end, given the offset the interpreter returned (`stopped_at`).
///
/// A post-Genesis `OP_RETURN` outside an `IF` also ends evaluation before
/// the script's last byte, and the interpreter returns its offset. That is
/// the end of the script, not a stop. The interpreter checks the break before
/// each opcode, so an `OP_RETURN` it ran is below `break_at`, and a stop at
/// the break is at or past it (#337 review).
pub(crate) fn stopped_at_break(
    stopped_at: Option<usize>,
    break_at: Option<usize>,
    len: usize,
) -> bool {
    match (stopped_at, break_at) {
        (Some(at), Some(break_at)) => at >= break_at && at < len,
        _ => false,
    }
}

/// The checks a script's final stack must pass: not empty, true on top, and,
/// where `checker` and `flags` apply the policy rules, nothing else on it.
pub(crate) fn check_final_stack<T: Checker>(
    stack: &Stack,
    checker: &T,
    flags: u32,
) -> Result<(), ChainGangError> {
    validate_final_stack(stack, enforces_policy_rules(checker, flags))
}
