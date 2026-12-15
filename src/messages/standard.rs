//! The node's standardness policy for a transaction, as its `IsStandardTx`
//! and `AcceptToMemoryPool` apply it (bitcoin-sv v1.2.3
//! `src/script/standard.cpp`, `src/validation.cpp`)

use crate::messages::{Payload, Tx, TxOut};
use crate::script::is_push_only;
use crate::script::op_codes::{
    OP_0, OP_1, OP_16, OP_CHECKMULTISIG, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160,
    OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN,
};
use crate::util::ChainGangError;

/// The largest standard transaction before Genesis, in bytes, as the node's
/// `MAX_TX_SIZE_POLICY_BEFORE_GENESIS`
pub const MAX_TX_SIZE_POLICY_BEFORE_GENESIS: u64 = 99_999;
/// The node's default largest standard transaction after Genesis, in bytes:
/// `DEFAULT_MAX_TX_SIZE_POLICY_AFTER_GENESIS`, `-maxtxsizepolicy`
pub const DEFAULT_MAX_TX_SIZE_POLICY_AFTER_GENESIS: u64 = 10_000_000;
/// The largest transaction after Genesis, in bytes, as the node's
/// `MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS`
const MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS: u64 = 1_000_000_000;
/// The largest standard unlocking script before Genesis, in bytes
pub const MAX_SCRIPT_SIG_SIZE_POLICY_BEFORE_GENESIS: usize = 1650;
/// The most keys in a standard bare multisig output
pub const MAX_STANDARD_MULTISIG_KEYS: i64 = 3;
/// The least a spendable output may hold and be standard, in satoshis: the
/// node's dust threshold, now fixed at 1 satoshi (`CTxOut::GetDustThreshold`)
pub const DUST_THRESHOLD: i64 = 1;
/// The largest script before Genesis, beyond which an output is unspendable
const MAX_SCRIPT_SIZE_BEFORE_GENESIS: usize = 10_000;

/// The node's standardness settings, each defaulting to its default
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StandardPolicy {
    /// The largest standard transaction after Genesis, in bytes
    /// (`-maxtxsizepolicy`). Before Genesis it is
    /// [`MAX_TX_SIZE_POLICY_BEFORE_GENESIS`] whatever this is.
    pub max_tx_size: u64,
    /// Whether data-carrier outputs (`OP_FALSE OP_RETURN ...`) are standard
    /// (`-datacarrier`)
    pub data_carrier: bool,
    /// The most bytes of data-carrier output scripts a standard transaction
    /// may have, over all its outputs (`-datacarriersize`)
    pub data_carrier_size: u64,
    /// Whether bare multisig outputs are standard (`-permitbaremultisig`)
    pub permit_bare_multisig: bool,
    /// Whether, after Genesis, a transaction whose only fault is a
    /// non-standard output script is accepted (`-acceptnonstdoutputs`)
    pub accept_non_standard_outputs: bool,
}

impl Default for StandardPolicy {
    fn default() -> Self {
        StandardPolicy {
            max_tx_size: DEFAULT_MAX_TX_SIZE_POLICY_AFTER_GENESIS,
            data_carrier: true,
            data_carrier_size: u64::from(u32::MAX),
            permit_bare_multisig: true,
            accept_non_standard_outputs: true,
        }
    }
}

impl StandardPolicy {
    /// Sets [`StandardPolicy::max_tx_size`]. As the node's setting, 0 is the
    /// consensus limit of 1 GB.
    ///
    /// The node refuses to start with `-maxtxsizepolicy` below 99,999 bytes
    /// or above the 1 GB consensus limit. This accepts any value, so a policy
    /// set outside that range is one no node runs.
    pub fn with_max_tx_size(mut self, max_tx_size: u64) -> Self {
        self.max_tx_size = if max_tx_size == 0 {
            MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS
        } else {
            max_tx_size
        };
        self
    }

    /// Sets [`StandardPolicy::data_carrier`] and
    /// [`StandardPolicy::data_carrier_size`]
    pub fn with_data_carrier(mut self, data_carrier: bool, data_carrier_size: u64) -> Self {
        self.data_carrier = data_carrier;
        self.data_carrier_size = data_carrier_size;
        self
    }

    /// Sets [`StandardPolicy::permit_bare_multisig`]
    pub fn with_permit_bare_multisig(mut self, permit: bool) -> Self {
        self.permit_bare_multisig = permit;
        self
    }

    /// Sets [`StandardPolicy::accept_non_standard_outputs`]
    pub fn with_accept_non_standard_outputs(mut self, accept: bool) -> Self {
        self.accept_non_standard_outputs = accept;
        self
    }
}

/// The kind of an output script, as the node's `Solver` finds it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputType {
    /// `<pubkey> OP_CHECKSIG`
    PubKey,
    /// `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`
    PubKeyHash,
    /// `OP_HASH160 <20 bytes> OP_EQUAL`, before Genesis only
    ScriptHash,
    /// `<m> <pubkey>... <n> OP_CHECKMULTISIG`
    MultiSig,
    /// `OP_FALSE OP_RETURN` (or, before Genesis, `OP_RETURN`) and pushes
    NullData,
    /// Anything else
    NonStandard,
}

/// The next operation from `pc`: its opcode and the data it pushes, as the
/// node's `GetOp`. `None` at a truncated push.
fn get_op<'a>(script: &'a [u8], pc: &mut usize) -> Option<(u8, &'a [u8])> {
    let op = *script.get(*pc)?;
    *pc += 1;
    let len = match op {
        1..=75 => usize::from(op),
        OP_PUSHDATA1 => {
            let n = *script.get(*pc)?;
            *pc += 1;
            usize::from(n)
        }
        OP_PUSHDATA2 => {
            let b = script.get(*pc..*pc + 2)?;
            *pc += 2;
            usize::from(u16::from_le_bytes([b[0], b[1]]))
        }
        OP_PUSHDATA4 => {
            let b = script.get(*pc..*pc + 4)?;
            *pc += 4;
            usize::try_from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok()?
        }
        _ => return Some((op, &[])),
    };
    let data = script.get(*pc..pc.checked_add(len)?)?;
    *pc += len;
    Some((op, data))
}

/// Whether `bytes` is a minimally encoded script number of at most 4 bytes
fn is_minimal_small_number(bytes: &[u8]) -> bool {
    if bytes.len() > 4 {
        return false;
    }
    match bytes.split_last() {
        None => true,
        Some((&last, rest)) => last & 0x7f != 0 || rest.last().is_some_and(|b| b & 0x80 != 0),
    }
}

/// Decodes a script number of at most 4 bytes
fn small_number(bytes: &[u8]) -> i64 {
    let Some((&last, _)) = bytes.split_last() else {
        return 0;
    };
    let mut value: i64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        value |= i64::from(*b) << (8 * i);
    }
    if last & 0x80 != 0 {
        -(value & !(0x80i64 << (8 * (bytes.len() - 1))))
    } else {
        value
    }
}

#[derive(Clone, Copy)]
enum Template {
    PubKey,
    PubKeyHash,
    MultiSig,
}

/// One token of a template, as the node's pseudo-opcodes
#[derive(Clone, Copy, PartialEq)]
enum Token {
    Op(u8),
    PubKey,
    PubKeys,
    PubKeyHash,
    SmallInteger,
}

/// Matches `script` against one template, as the node's `Solver` loop.
/// `Some(solutions)` on a match.
fn match_template(script: &[u8], template: &[Token], genesis: bool) -> Option<Vec<Vec<u8>>> {
    let mut solutions: Vec<Vec<u8>> = Vec::new();
    let mut pc = 0;
    let mut t = 0;
    loop {
        if pc == script.len() && t == template.len() {
            return Some(solutions);
        }
        let (mut op, mut data) = get_op(script, &mut pc)?;
        let mut token = *template.get(t)?;
        t += 1;
        if token == Token::PubKeys {
            while (33..=65).contains(&data.len()) {
                solutions.push(data.to_vec());
                // At the end of the script the node breaks out with the last
                // push still in hand and the template not advanced: no match.
                (op, data) = get_op(script, &mut pc)?;
            }
            token = *template.get(t)?;
            t += 1;
        }
        match token {
            Token::PubKey => {
                if !(33..=65).contains(&data.len()) {
                    return None;
                }
                solutions.push(data.to_vec());
            }
            Token::PubKeyHash => {
                if data.len() != 20 {
                    return None;
                }
                solutions.push(data.to_vec());
            }
            Token::SmallInteger => {
                if op == OP_0 || (genesis && !data.is_empty()) {
                    if data.len() > 4 {
                        return None;
                    }
                    solutions.push(data.to_vec());
                } else if (OP_1..=OP_16).contains(&op) {
                    solutions.push(vec![op - OP_1 + 1]);
                } else {
                    return None;
                }
            }
            Token::Op(expected) => {
                if op != expected || !data.is_empty() {
                    return None;
                }
            }
            Token::PubKeys => return None,
        }
    }
}

/// The kind of `script`, as the node's `Solver` finds it, and whether it is
/// standard as its `IsStandardOutput` decides with `policy`
fn solve(script: &[u8], genesis: bool, policy: &StandardPolicy) -> (OutputType, bool) {
    // P2SH: exactly OP_HASH160 <20> OP_EQUAL, and only before Genesis
    if script.len() == 23 && script[0] == OP_HASH160 && script[1] == 20 && script[22] == OP_EQUAL {
        return if genesis {
            (OutputType::NonStandard, false)
        } else {
            (OutputType::ScriptHash, true)
        };
    }
    let offset = if !genesis && script.first() == Some(&OP_RETURN) {
        Some(1)
    } else if script.len() > 1 && script[0] == OP_0 && script[1] == OP_RETURN {
        Some(2)
    } else {
        None
    };
    if let Some(offset) = offset {
        if is_push_only(&script[offset..]) {
            return (OutputType::NullData, policy.data_carrier);
        }
    }
    let templates: [(Template, &[Token]); 3] = [
        (Template::PubKey, &[Token::PubKey, Token::Op(OP_CHECKSIG)]),
        (
            Template::PubKeyHash,
            &[
                Token::Op(OP_DUP),
                Token::Op(OP_HASH160),
                Token::PubKeyHash,
                Token::Op(OP_EQUALVERIFY),
                Token::Op(OP_CHECKSIG),
            ],
        ),
        (
            Template::MultiSig,
            &[
                Token::SmallInteger,
                Token::PubKeys,
                Token::SmallInteger,
                Token::Op(OP_CHECKMULTISIG),
            ],
        ),
    ];
    for (template, tokens) in templates {
        let Some(solutions) = match_template(script, tokens, genesis) else {
            continue;
        };
        return match template {
            Template::PubKey => (OutputType::PubKey, true),
            Template::PubKeyHash => (OutputType::PubKeyHash, true),
            Template::MultiSig => {
                let (first, last) = (&solutions[0], &solutions[solutions.len() - 1]);
                if !is_minimal_small_number(first) || !is_minimal_small_number(last) {
                    return (OutputType::NonStandard, false);
                }
                let (m, n) = (small_number(first), small_number(last));
                let keys = solutions.len() as i64 - 2;
                // The node leaves the type as multisig when these fail
                let valid = m >= 1 && n >= 1 && m <= n && keys == n;
                (
                    OutputType::MultiSig,
                    valid && n <= MAX_STANDARD_MULTISIG_KEYS,
                )
            }
        };
    }
    (OutputType::NonStandard, false)
}

/// The kind of an output script, as the node's `Solver` finds it. A P2SH
/// script is [`OutputType::NonStandard`] after Genesis, as is a bare
/// `OP_RETURN` one.
pub fn output_type(script: &[u8], use_genesis_rules: bool) -> OutputType {
    solve(script, use_genesis_rules, &StandardPolicy::default()).0
}

/// Whether `out` is dust: below [`DUST_THRESHOLD`] and spendable
fn is_dust(out: &TxOut, genesis: bool) -> bool {
    let script = &out.lock_script.0;
    let false_return = script.len() > 1 && script[0] == OP_0 && script[1] == OP_RETURN;
    let unspendable = if genesis {
        false_return
    } else {
        script.first() == Some(&OP_RETURN)
            || false_return
            || script.len() > MAX_SCRIPT_SIZE_BEFORE_GENESIS
    };
    !unspendable && out.satoshis < DUST_THRESHOLD
}

fn non_standard(reason: &str) -> ChainGangError {
    ChainGangError::BadData(format!("Non-standard transaction ({reason})"))
}

impl Tx {
    /// Checks the transaction against the node's standardness policy, as its
    /// mempool applies it to a transaction for the next block, with
    /// `use_genesis_rules` and `chronicle_active` that block's era.
    ///
    /// This is the node's `IsStandardTx`, in its order, and the error
    /// carries its reject reason in brackets:
    ///
    /// - before Chronicle, a version of 1 or 2 (`version`);
    /// - a size of at most [`MAX_TX_SIZE_POLICY_BEFORE_GENESIS`] before
    ///   Genesis, or [`StandardPolicy::max_tx_size`] after (`tx-size`);
    /// - before Genesis, unlocking scripts of at most
    ///   [`MAX_SCRIPT_SIG_SIZE_POLICY_BEFORE_GENESIS`] bytes
    ///   (`scriptsig-size`), and before Chronicle, push-only ones
    ///   (`scriptsig-not-pushonly`);
    /// - for each output: a bare multisig one only if
    ///   [`StandardPolicy::permit_bare_multisig`] (`bare-multisig`), and
    ///   other than a data-carrier one, at least [`DUST_THRESHOLD`] unless
    ///   provably unspendable (`dust`);
    /// - data-carrier output scripts of at most
    ///   [`StandardPolicy::data_carrier_size`] bytes in all
    ///   (`datacarrier-size-exceeded`);
    /// - each output script a standard one: P2PK, P2PKH, up to 3-key bare
    ///   multisig, data carrier, or before Genesis P2SH (`scriptpubkey`).
    ///   After Genesis, the node accepts a transaction whose only fault is
    ///   this one, by default ([`StandardPolicy::accept_non_standard_outputs`]).
    ///   A P2SH output created after Genesis passes here with that default:
    ///   it is [`Tx::validate`] that rejects it, as the node rejects it
    ///   (`bad-txns-vout-p2sh`) whatever its standardness settings.
    ///
    /// The node applies this only where it requires standard transactions:
    /// by default on mainnet, and not on testnet, STN or regtest
    /// (`-acceptnonstdtxn`). Before Genesis its mainnet mempool also requires
    /// standard inputs (`bad-txns-nonstandard-inputs`), which needs the spent
    /// outputs and is not checked here.
    pub fn check_standard(
        &self,
        use_genesis_rules: bool,
        chronicle_active: bool,
        policy: &StandardPolicy,
    ) -> Result<(), ChainGangError> {
        let genesis = use_genesis_rules;
        let version = self.version as i32;
        if !chronicle_active && !(1..=2).contains(&version) {
            return Err(non_standard("version"));
        }
        let max_size = if genesis {
            policy.max_tx_size
        } else {
            MAX_TX_SIZE_POLICY_BEFORE_GENESIS
        };
        if self.size() as u64 > max_size {
            return Err(non_standard("tx-size"));
        }
        for input in self.inputs.iter() {
            let script = &input.unlock_script.0;
            if !genesis && script.len() > MAX_SCRIPT_SIG_SIZE_POLICY_BEFORE_GENESIS {
                return Err(non_standard("scriptsig-size"));
            }
            if !chronicle_active && !is_push_only(script) {
                return Err(non_standard("scriptsig-not-pushonly"));
            }
        }
        let mut data_size: u64 = 0;
        let mut non_standard_output = false;
        for out in self.outputs.iter() {
            let (kind, standard) = solve(&out.lock_script.0, genesis, policy);
            if !standard {
                non_standard_output = true;
            }
            if kind == OutputType::NullData {
                data_size += out.lock_script.0.len() as u64;
            } else if kind == OutputType::MultiSig && !policy.permit_bare_multisig {
                return Err(non_standard("bare-multisig"));
            } else if is_dust(out, genesis) {
                return Err(non_standard("dust"));
            }
        }
        if data_size > policy.data_carrier_size {
            return Err(non_standard("datacarrier-size-exceeded"));
        }
        if non_standard_output && !(genesis && policy.accept_non_standard_outputs) {
            return Err(non_standard("scriptpubkey"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{OutPoint, TxIn};
    use crate::script::op_codes::{OP_2, OP_3, OP_4, OP_ADD, OP_NOP, OP_TRUE};
    use crate::script::Script;
    use crate::util::Hash256;

    const KEY: [u8; 33] = [2; 33];

    fn p2pkh() -> Vec<u8> {
        let mut s = vec![OP_DUP, OP_HASH160, 20];
        s.extend([7; 20]);
        s.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
        s
    }

    fn p2sh() -> Vec<u8> {
        let mut s = vec![OP_HASH160, 20];
        s.extend([7; 20]);
        s.push(OP_EQUAL);
        s
    }

    fn multisig(m: u8, n: u8) -> Vec<u8> {
        let mut s = vec![m];
        for _ in 0..(n - OP_1 + 1) {
            s.push(33);
            s.extend(KEY);
        }
        s.extend([n, OP_CHECKMULTISIG]);
        s
    }

    fn tx(unlock: Vec<u8>, outputs: Vec<(i64, Vec<u8>)>) -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([1; 32]),
                    index: 0,
                },
                unlock_script: Script(unlock),
                sequence: 0xffff_ffff,
            }],
            outputs: outputs
                .into_iter()
                .map(|(satoshis, lock)| TxOut {
                    satoshis,
                    lock_script: Script(lock),
                })
                .collect(),
            lock_time: 0,
        }
    }

    fn reason(t: &Tx, genesis: bool, chronicle: bool, policy: &StandardPolicy) -> Option<String> {
        t.check_standard(genesis, chronicle, policy).err().map(|e| {
            let s = e.to_string();
            s[s.find('(').unwrap() + 1..s.rfind(')').unwrap()].to_string()
        })
    }

    fn default_reason(t: &Tx, genesis: bool) -> Option<String> {
        reason(t, genesis, false, &StandardPolicy::default())
    }

    #[test]
    fn the_templates_are_the_nodes() {
        let mut p2pk = vec![33];
        p2pk.extend(KEY);
        p2pk.push(OP_CHECKSIG);
        let mut p2pk65 = vec![65];
        p2pk65.extend([4; 65]);
        p2pk65.push(OP_CHECKSIG);
        let mut p2pk66 = vec![66];
        p2pk66.extend([4; 66]);
        p2pk66.push(OP_CHECKSIG);
        let mut p2pk32 = vec![32];
        p2pk32.extend([2; 32]);
        p2pk32.push(OP_CHECKSIG);
        // A PUSHDATA1 push of a key matches too, as GetOp reads any push
        let mut p2pk_pushdata = vec![OP_PUSHDATA1, 33];
        p2pk_pushdata.extend(KEY);
        p2pk_pushdata.push(OP_CHECKSIG);
        let mut p2pkh_19 = vec![OP_DUP, OP_HASH160, 19];
        p2pkh_19.extend([7; 19]);
        p2pkh_19.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
        for (script, genesis, kind) in [
            (p2pk.clone(), true, OutputType::PubKey),
            (p2pk65, true, OutputType::PubKey),
            (p2pk66, true, OutputType::NonStandard),
            (p2pk32, true, OutputType::NonStandard),
            (p2pk_pushdata, true, OutputType::PubKey),
            (p2pkh(), true, OutputType::PubKeyHash),
            (p2pkh_19, true, OutputType::NonStandard),
            (
                [p2pkh(), vec![OP_NOP]].concat(),
                true,
                OutputType::NonStandard,
            ),
            (p2sh(), false, OutputType::ScriptHash),
            (p2sh(), true, OutputType::NonStandard),
            (multisig(OP_1, OP_2), true, OutputType::MultiSig),
            (multisig(OP_2, OP_1), true, OutputType::MultiSig),
            (vec![OP_0, OP_RETURN], true, OutputType::NullData),
            (
                vec![OP_0, OP_RETURN, 3, 1, 2, 3, OP_16],
                true,
                OutputType::NullData,
            ),
            (vec![OP_0, OP_RETURN, OP_ADD], true, OutputType::NonStandard),
            (vec![OP_RETURN, 1, 1], false, OutputType::NullData),
            (vec![OP_RETURN, 1, 1], true, OutputType::NonStandard),
            (vec![OP_TRUE], true, OutputType::NonStandard),
            (vec![], true, OutputType::NonStandard),
            // A truncated push
            (vec![OP_0, OP_RETURN, 5, 1], true, OutputType::NonStandard),
        ] {
            assert_eq!(output_type(&script, genesis), kind, "{script:02x?}");
        }
    }

    #[test]
    fn multisig_counts_are_read_as_the_node_reads_them() {
        // After Genesis the counts may be pushed numbers, minimally encoded
        let mut pushed = vec![1, 1];
        pushed.extend([33]);
        pushed.extend(KEY);
        pushed.extend([1, 1, OP_CHECKMULTISIG]);
        assert_eq!(output_type(&pushed, true), OutputType::MultiSig);
        assert_eq!(output_type(&pushed, false), OutputType::NonStandard);
        let mut padded = vec![2, 1, 0];
        padded.extend([33]);
        padded.extend(KEY);
        padded.extend([1, 1, OP_CHECKMULTISIG]);
        assert_eq!(output_type(&padded, true), OutputType::NonStandard);
    }

    #[test]
    fn a_standard_transaction_passes() {
        let t = tx(
            vec![1, 1],
            vec![(1, p2pkh()), (0, vec![OP_0, OP_RETURN, 1, 1])],
        );
        assert_eq!(default_reason(&t, true), None);
        assert_eq!(default_reason(&t, false), None);
    }

    #[test]
    fn the_version_must_be_1_or_2_before_chronicle() {
        let policy = StandardPolicy::default();
        for (version, chronicle, ok) in [
            (1, false, true),
            (2, false, true),
            (0, false, false),
            (3, false, false),
            (0x8000_0001, false, false),
            (3, true, true),
            (0, true, true),
        ] {
            let mut t = tx(vec![], vec![(1, p2pkh())]);
            t.version = version;
            let r = reason(&t, true, chronicle, &policy);
            assert_eq!(
                r.is_none(),
                ok,
                "version {version:#x} chronicle {chronicle}: {r:?}"
            );
            if !ok {
                assert_eq!(r.as_deref(), Some("version"));
            }
        }
    }

    #[test]
    fn the_size_limit_is_the_eras() {
        // One output padded to make the transaction exactly `size` bytes
        let sized = |size: usize| {
            // A push-only data-carrier output, then trimmed by however much
            // its length prefix grew
            let make = |len: usize| {
                let mut script = vec![OP_0, OP_RETURN];
                script.resize(len, OP_1);
                tx(vec![], vec![(0, script)])
            };
            let first = make(size);
            let t = make(size - (first.size() - size));
            assert_eq!(t.size(), size);
            t
        };
        assert_eq!(default_reason(&sized(99_999), false), None);
        assert_eq!(
            default_reason(&sized(100_000), false).as_deref(),
            Some("tx-size")
        );
        assert_eq!(default_reason(&sized(100_000), true), None);
        let small = StandardPolicy::default().with_max_tx_size(100_000);
        assert_eq!(reason(&sized(100_000), true, false, &small), None);
        assert_eq!(
            reason(&sized(100_001), true, false, &small).as_deref(),
            Some("tx-size")
        );
        // 0 is the consensus limit, as the node's setting
        assert_eq!(
            StandardPolicy::default().with_max_tx_size(0).max_tx_size,
            1_000_000_000
        );
    }

    #[test]
    fn unlocking_scripts_are_limited_before_genesis_and_push_only_before_chronicle() {
        let policy = StandardPolicy::default();
        let big = |len: usize| {
            let mut s = vec![OP_PUSHDATA2];
            s.extend(u16::try_from(len - 3).unwrap().to_le_bytes());
            s.resize(len, 0);
            tx(s, vec![(1, p2pkh())])
        };
        assert_eq!(default_reason(&big(1650), false), None);
        assert_eq!(
            default_reason(&big(1651), false).as_deref(),
            Some("scriptsig-size")
        );
        assert_eq!(default_reason(&big(1651), true), None);
        let t = tx(vec![OP_1, OP_NOP], vec![(1, p2pkh())]);
        assert_eq!(
            reason(&t, true, false, &policy).as_deref(),
            Some("scriptsig-not-pushonly")
        );
        assert_eq!(reason(&t, true, true, &policy), None);
    }

    #[test]
    fn spendable_outputs_must_hold_a_satoshi() {
        let t = tx(vec![], vec![(0, p2pkh())]);
        assert_eq!(default_reason(&t, true).as_deref(), Some("dust"));
        // A non-standard output is dust too
        let t = tx(vec![], vec![(0, vec![OP_TRUE])]);
        assert_eq!(default_reason(&t, true).as_deref(), Some("dust"));
        // Provably unspendable ones may hold nothing. Before Genesis a bare
        // OP_RETURN is unspendable; after it, only OP_FALSE OP_RETURN.
        for (script, genesis, ok) in [
            (vec![OP_0, OP_RETURN, OP_ADD], true, true),
            (vec![OP_RETURN, OP_ADD], false, true),
            (vec![OP_RETURN, OP_ADD], true, false),
        ] {
            let t = tx(vec![], vec![(0, script.clone())]);
            let r = default_reason(&t, genesis);
            assert_eq!(
                r.as_deref() == Some("dust"),
                !ok,
                "{script:02x?} {genesis}: {r:?}"
            );
        }
        // Before Genesis a script over 10,000 bytes is unspendable
        let t = tx(vec![], vec![(0, vec![OP_NOP; 10_001])]);
        assert_ne!(default_reason(&t, false).as_deref(), Some("dust"));
        let t = tx(vec![], vec![(0, vec![OP_NOP; 10_000])]);
        assert_eq!(default_reason(&t, false).as_deref(), Some("dust"));
    }

    #[test]
    fn bare_multisig_and_data_carriers_follow_the_settings() {
        let t = tx(vec![], vec![(1, multisig(OP_1, OP_3))]);
        assert_eq!(default_reason(&t, true), None);
        let no_bare = StandardPolicy::default().with_permit_bare_multisig(false);
        assert_eq!(
            reason(&t, true, false, &no_bare).as_deref(),
            Some("bare-multisig")
        );
        // More than 3 keys is non-standard, an invalid one too
        for script in [multisig(OP_1, OP_4), multisig(OP_3, OP_2)] {
            let t = tx(vec![], vec![(1, script)]);
            assert_eq!(default_reason(&t, false).as_deref(), Some("scriptpubkey"));
            assert_eq!(
                reason(&t, false, false, &no_bare).as_deref(),
                Some("bare-multisig")
            );
        }

        let data = tx(
            vec![],
            vec![
                (0, vec![OP_0, OP_RETURN, 1, 1]),
                (0, vec![OP_0, OP_RETURN, 1, 1]),
            ],
        );
        assert_eq!(default_reason(&data, true), None);
        let eight = StandardPolicy::default().with_data_carrier(true, 8);
        assert_eq!(reason(&data, true, false, &eight), None);
        let seven = StandardPolicy::default().with_data_carrier(true, 7);
        assert_eq!(
            reason(&data, true, false, &seven).as_deref(),
            Some("datacarrier-size-exceeded")
        );
        let off = StandardPolicy::default().with_data_carrier(false, 100);
        assert_eq!(
            reason(&data, false, false, &off).as_deref(),
            Some("scriptpubkey")
        );
    }

    #[test]
    fn after_genesis_a_non_standard_output_alone_is_accepted() {
        let t = tx(vec![], vec![(1, vec![OP_TRUE])]);
        assert_eq!(default_reason(&t, false).as_deref(), Some("scriptpubkey"));
        assert_eq!(default_reason(&t, true), None);
        let strict = StandardPolicy::default().with_accept_non_standard_outputs(false);
        assert_eq!(
            reason(&t, true, false, &strict).as_deref(),
            Some("scriptpubkey")
        );
        // P2SH is non-standard after Genesis
        let t = tx(vec![], vec![(1, p2sh())]);
        assert_eq!(default_reason(&t, false), None);
        assert_eq!(
            reason(&t, true, false, &strict).as_deref(),
            Some("scriptpubkey")
        );
    }

    #[test]
    fn small_numbers_decode_as_script_numbers() {
        for (bytes, value, minimal) in [
            (vec![], 0, true),
            (vec![1], 1, true),
            (vec![0x81], -1, true),
            (vec![0x80], 0, false),
            (vec![0], 0, false),
            (vec![0xff, 0], 255, true),
            (vec![1, 0], 1, false),
            (vec![1, 2, 3, 4, 5], 0, false),
        ] {
            assert_eq!(is_minimal_small_number(&bytes), minimal, "{bytes:02x?}");
            if minimal {
                assert_eq!(small_number(&bytes), value, "{bytes:02x?}");
            }
        }
    }
}
