use crate::chronicle::{activation_height, ChronicleValidationContext};
use crate::messages::message::Payload;
use crate::messages::{OutPoint, TxIn, TxOut, COINBASE_OUTPOINT_HASH, COINBASE_OUTPOINT_INDEX};
use crate::network::Network;
use crate::script::{
    check_final_stack, eval_p2sh, eval_two_phase, eval_unlock_then_lock, is_push_only, op_codes,
    stopped_at_break, two_phase_stacks, uses_relaxed_malleability, ContextualTransactionChecker,
    Stack, TransactionChecker, CONSENSUS_ONLY, DISCOURAGE_UPGRADABLE_NOPS,
    EXPLICIT_UPGRADABLE_NOPS_POLICY, NO_FLAGS, PREGENESIS_RULES,
};
use crate::transaction::sighash::SigHashCache;
use crate::util::{bounded_capacity, sha256d, var_int, ChainGangError, Hash256, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use linked_hash_map::LinkedHashMap;
use op_codes::{OP_EQUAL, OP_HASH160};
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::io::{Read, Write};

/// Maximum number of satoshis possible
pub const MAX_SATOSHIS: i64 = 21_000_000 * 100_000_000;

/// The node's `MoneyRange`: 0 to `MAX_SATOSHIS` inclusive.
pub(crate) fn money_range(satoshis: i64) -> bool {
    (0..=MAX_SATOSHIS).contains(&satoshis)
}

/// Sums output values as the node's `CheckTransactionCommon` does: each value
/// must be in range, and so must the running total after every addition.
/// Because both are at most `MAX_SATOSHIS` before an addition, the sum cannot
/// overflow `i64`; the addition is checked anyway, so that reordering or
/// dropping a check gives an error rather than a wrap or a panic.
pub(crate) fn total_output_value(outputs: &[TxOut]) -> Result<i64, ChainGangError> {
    let mut total = 0i64;
    for tx_out in outputs {
        if tx_out.satoshis < 0 {
            return Err(ChainGangError::BadData(
                "tx_out satoshis negative (bad-txns-vout-negative)".to_string(),
            ));
        }
        if tx_out.satoshis > MAX_SATOSHIS {
            return Err(ChainGangError::BadData(
                "tx_out satoshis exceed max satoshis (bad-txns-vout-toolarge)".to_string(),
            ));
        }
        total = match total.checked_add(tx_out.satoshis) {
            Some(sum) if money_range(sum) => sum,
            _ => {
                return Err(ChainGangError::BadData(
                    "Total out exceeds max satoshis (bad-txns-txouttotal-toolarge)".to_string(),
                ))
            }
        };
    }
    Ok(total)
}

/// Bitcoin transaction
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct Tx {
    /// Transaction version
    pub version: u32,
    /// Transaction inputs
    pub inputs: Vec<TxIn>,
    /// Transaction outputs
    pub outputs: Vec<TxOut>,
    /// The block number or timestamp at which this transaction is unlocked
    /// Stateless transaction validation accepts the full unsigned range.
    /// Contextual finality depends on chain height, time and input sequences.
    pub lock_time: u32,
}

enum ValidationEra<'a> {
    AssumeActive,
    AtHeight(u64, Network),
    Explicit(&'a ChronicleValidationContext<'a>),
}

impl Tx {
    /// Calculates the hash of the transaction also known as the txid
    pub fn hash(&self) -> Hash256 {
        let mut b = Vec::with_capacity(self.size());
        self.write(&mut b).unwrap();
        sha256d(&b)
    }

    /// This is stateless value/script validation, not full node admission. It
    /// does not decide contextual finality, coinbase maturity, fee policy,
    /// mempool conflicts or non-final-pool replacement. Even a non-final
    /// transaction can pass here and be valid for the node's non-final pool.
    ///
    /// Validates a non-coinbase transaction assuming Chronicle is active and
    /// post-Genesis outputs were created after Chronicle. Malleability still
    /// depends on the signed transaction version. For historical or mixed-era
    /// outputs, use `validate_with_chronicle_context`.
    ///
    /// Checks values/inputs and scripts, plus selected script policy rules for
    /// non-malleable transactions (minimal pushes and numbers, an empty
    /// multisig dummy, a clean stack), and rejects upgradable NOPs as the
    /// node's standard flags do (NOP1, NOP9, NOP10, CLTV and CSV run as NOPs,
    /// and the restored opcodes on a pre-Chronicle output). That is the right
    /// check before broadcast, since the node rejects a policy failure there
    /// anyway. A transaction in a block is held to consensus only; use
    /// [`Tx::validate_consensus`] for that.
    ///
    /// Policy mode also limits each post-Genesis script it runs to the
    /// node's default `-maxscriptsizepolicy`, 500 kB, as the node's mempool
    /// does; a larger script fails here though a block may contain it. Use
    /// [`Tx::validate_with_chronicle_context`] with
    /// [`ChronicleValidationContext::with_script_size_policy_limit`] for
    /// another limit.
    ///
    /// [`ChronicleValidationContext::with_script_size_policy_limit`]: crate::chronicle::ChronicleValidationContext::with_script_size_policy_limit
    pub fn validate(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::AssumeActive,
            false,
            None,
        )
    }

    /// As [`Tx::validate`], but consensus rules only: what a block containing
    /// this transaction is held to.
    ///
    /// The node's policy rules (`MINIMALDATA`, `NULLDUMMY`, `CLEANSTACK`) are
    /// in its standard flags and in neither mandatory set, so a valid block can
    /// contain a transaction that breaks them (#205).
    pub fn validate_consensus(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::AssumeActive,
            true,
            None,
        )
    }

    /// Validates a non-coinbase transaction with BSV Chronicle activation height enforcement.
    /// Output creation heights are unavailable here: post-Genesis outputs are
    /// assumed to belong to the current era. Use `validate_with_chronicle_context`
    /// for historical or mixed-era outputs.
    ///
    /// Policy rules included, as [`Tx::validate`]; see
    /// [`Tx::validate_at_height_consensus`] for consensus only.
    ///
    /// The rules are BSV's, so a BTC or BCH `network` is refused with
    /// `BadArgument` (#318).
    pub fn validate_at_height(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        block_height: u64,
        network: Network,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::AtHeight(block_height, network),
            false,
            None,
        )
    }

    /// As [`Tx::validate_at_height`], but consensus rules only. This is what
    /// [`Block::validate`](crate::messages::Block::validate) uses. A BTC or
    /// BCH `network` is refused.
    pub fn validate_at_height_consensus(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        block_height: u64,
        network: Network,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::AtHeight(block_height, network),
            true,
            None,
        )
    }

    /// Validate with explicit activation and output creation heights. Use this
    /// for historical/mixed-era spends or non-default private-chain activation.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_with_chronicle_context(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: &ChronicleValidationContext<'_>,
        consensus_only: bool,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::Explicit(context),
            consensus_only,
            None,
        )
    }

    /// Validate with a separately selected upgradeable-NOP policy.
    ///
    /// Output-era assumptions are the same as [`Tx::validate`]. Other policy
    /// rules continue to be selected by `consensus_only`. The other validate
    /// functions follow the node: upgradable NOPs (NOP1, NOP9, NOP10, CLTV and
    /// CSV run as NOPs, and the restored opcodes on a pre-Chronicle output)
    /// are rejected in policy mode and allowed in consensus mode.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_with_nop_policy(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        consensus_only: bool,
        discourage_upgradable_nops: bool,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::AssumeActive,
            consensus_only,
            Some(discourage_upgradable_nops),
        )
    }

    /// Validate with explicit output eras and upgradeable-NOP policy.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_with_chronicle_context_and_nop_policy(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: &ChronicleValidationContext<'_>,
        consensus_only: bool,
        discourage_upgradable_nops: bool,
    ) -> Result<(), ChainGangError> {
        self.validate_with_context(
            require_sighash_forkid,
            use_genesis_rules,
            utxos,
            pregenesis_outputs,
            ValidationEra::Explicit(context),
            consensus_only,
            Some(discourage_upgradable_nops),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_with_context(
        &self,
        require_sighash_forkid: bool,
        use_genesis_rules: bool,
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        era: ValidationEra<'_>,
        consensus_only: bool,
        discourage_upgradable_nops: Option<bool>,
    ) -> Result<(), ChainGangError> {
        // Unless the caller chose, follow the node: its standard (policy)
        // flags include DISCOURAGE_UPGRADABLE_NOPS, which rejects NOP1, NOP9,
        // NOP10, CLTV and CSV run as NOPs, and the restored opcodes on a
        // pre-Chronicle output alike; its mandatory (consensus) flags do not.
        let discourage_upgradable_nops = discourage_upgradable_nops.unwrap_or(!consensus_only);
        if let ValidationEra::AtHeight(_, network) = era {
            network.require_bsv_rules("Transaction validation")?;
        }
        // Make sure neither in or out lists are empty
        if self.inputs.is_empty() {
            return Err(ChainGangError::BadData("inputs empty".to_string()));
        }
        if self.outputs.is_empty() {
            return Err(ChainGangError::BadData("outputs empty".to_string()));
        }

        // Each output value, as well as the total, must be in legal money range
        let total_out = total_output_value(&self.outputs)?;

        // No input may spend the null (coinbase) outpoint, and each outpoint
        // may be spent once. Otherwise a repeated outpoint's value is counted
        // once per input below, and two inputs spending the same output can
        // fund twice its value (#273). Both are checked input by input, in the
        // node's order (CheckRegularTransaction: bad-txns-prevout-null, then
        // bad-txns-inputs-duplicate), in consensus and policy alike, so the
        // first offending input decides which error is reported.
        let mut spent = HashSet::with_capacity(self.inputs.len());
        for tx_in in self.inputs.iter() {
            if tx_in.prev_output.hash == COINBASE_OUTPOINT_HASH
                && tx_in.prev_output.index == COINBASE_OUTPOINT_INDEX
            {
                return Err(ChainGangError::BadData("Unexpected coinbase".to_string()));
            }
            if !spent.insert(&tx_in.prev_output) {
                return Err(ChainGangError::BadData(format!(
                    "Duplicate input (bad-txns-inputs-duplicate): {}:{}",
                    tx_in.prev_output.hash.encode(),
                    tx_in.prev_output.index
                )));
            }
        }

        // As in the node's `CheckTxInputs`: first every input must be in the
        // utxo set (`HaveInputs`), and only then are values checked, so a
        // missing input is reported ahead of an out-of-range one.
        let mut spent = Vec::with_capacity(self.inputs.len());
        for tx_in in self.inputs.iter() {
            let Some(tx_out) = utxos.get(&tx_in.prev_output) else {
                return Err(ChainGangError::BadData("utxo not found".to_string()));
            };
            spent.push(tx_out);
        }

        // Each input value and the running total must be in legal money range.
        // As both are at most `MAX_SATOSHIS` before an addition, the sum
        // cannot overflow `i64`; the addition is checked anyway, so that a
        // reordered or dropped check gives an error, not a wrap or a panic.
        let mut total_in = 0i64;
        for tx_out in spent {
            if !money_range(tx_out.satoshis) {
                return Err(ChainGangError::BadData(
                    "Input value out of range (bad-txns-inputvalues-outofrange)".to_string(),
                ));
            }
            total_in = match total_in.checked_add(tx_out.satoshis) {
                Some(sum) if money_range(sum) => sum,
                _ => {
                    return Err(ChainGangError::BadData(
                        "Total in exceeds max satoshis (bad-txns-inputvalues-outofrange)"
                            .to_string(),
                    ))
                }
            };
        }

        // Check inputs spent > outputs received
        if total_in < total_out {
            return Err(ChainGangError::BadData(
                "Output total exceeds input".to_string(),
            ));
        }

        // Verify each script
        let mut sighash_cache = SigHashCache::new();
        let (active, explicit_context) = match era {
            ValidationEra::AssumeActive => (true, None),
            ValidationEra::AtHeight(height, network) => (
                activation_height(network).is_some_and(|activation| height >= activation),
                None,
            ),
            ValidationEra::Explicit(ctx) => (ctx.block_height >= ctx.activation_height, Some(ctx)),
        };
        // BIP16, as the node's SCRIPT_VERIFY_P2SH: from the block after the
        // network's p2sh_height, as the node tests the previous block's height
        // (#309). Without a height, assume a block after activation. Policy
        // mode always applies it, as the node's mempool does: P2SH is among
        // its mandatory script flags whatever the height.
        let p2sh_active = !consensus_only
            || match era {
                ValidationEra::AssumeActive => true,
                ValidationEra::AtHeight(height, network) => {
                    i64::try_from(height).unwrap_or(i64::MAX) > i64::from(network.p2sh_height())
                }
                ValidationEra::Explicit(ctx) => ctx.p2sh_active,
            };
        let number_policy_limit = explicit_context.and_then(|ctx| ctx.script_num_policy_limit);
        if !consensus_only && number_policy_limit.is_some_and(|limit| limit != 0 && limit < 4) {
            return Err(ChainGangError::BadArgument(
                "numeric policy limit below 4".to_string(),
            ));
        }
        // The inner signature checker uses this only for high-S acceptance.
        let script_version = if active { self.version } else { 1 };
        for input in 0..self.inputs.len() {
            let tx_in = &self.inputs[input];
            let tx_out = utxos.get(&tx_in.prev_output).unwrap();
            let is_pregenesis_input = pregenesis_outputs.contains(&tx_in.prev_output);
            let pregenesis_utxo = !use_genesis_rules || is_pregenesis_input;
            let p2sh_spend = p2sh_active && pregenesis_utxo && is_p2sh(&tx_out.lock_script.0);

            if push_only_required(use_genesis_rules, p2sh_spend, script_version)
                && !is_push_only(&tx_in.unlock_script.0)
            {
                return Err(ChainGangError::BadData(
                    "Unlock script must be push-only".to_string(),
                ));
            }

            let post_chronicle_utxo = if let Some(ctx) = explicit_context {
                let height = ctx.utxo_heights.get(&tx_in.prev_output).ok_or_else(|| {
                    ChainGangError::BadArgument("missing UTXO creation height".to_string())
                })?;
                if *height > ctx.block_height {
                    return Err(ChainGangError::BadArgument(
                        "UTXO creation height exceeds spending height".to_string(),
                    ));
                }
                !pregenesis_utxo && *height >= ctx.activation_height
            } else {
                // Compatibility APIs lack creation heights. Documented assumption:
                // post-Genesis UTXOs use the current era. Explicit API avoids it.
                !pregenesis_utxo && active
            };
            let mut tx_checker = self.input_checker(
                input,
                tx_out.satoshis,
                &mut sighash_cache,
                require_sighash_forkid,
                script_version,
                active,
                post_chronicle_utxo,
                explicit_context,
            );
            let flags = input_flags(pregenesis_utxo, consensus_only, discourage_upgradable_nops);

            if p2sh_spend {
                // Once active, BIP-16 gives a pre-Genesis P2SH output its
                // meaning, in any era: the redeem script it commits to has to
                // run too. Before it, the output is an ordinary script. The
                // unlocking script is push-only, so two-phase evaluation has
                // nothing to add here.
                eval_p2sh(
                    &tx_in.unlock_script.0,
                    &tx_out.lock_script.0,
                    &mut tx_checker,
                    flags,
                )?;
            } else if active {
                eval_two_phase(
                    &tx_in.unlock_script.0,
                    &tx_out.lock_script.0,
                    &mut tx_checker,
                    flags,
                )?;
            } else {
                eval_unlock_then_lock(
                    &tx_in.unlock_script.0,
                    &tx_out.lock_script.0,
                    &mut tx_checker,
                    flags,
                )?;
            }
        }

        // Once Genesis is active, creating a P2SH output is invalid: the node
        // rejects the transaction as "bad-txns-vout-p2sh" (REJECT_INVALID).
        // This used to look for a 22-byte script with no push of 20, which no
        // real P2SH output is, so it never fired (#202).
        if use_genesis_rules && self.outputs.iter().any(|o| is_p2sh(&o.lock_script.0)) {
            return Err(ChainGangError::BadData("P2SH sunsetted".to_string()));
        }

        Ok(())
    }

    /// Evaluates input `input`'s scripts as [`Tx::validate`] does, given the
    /// output it spends, and returns what they leave on the stacks.
    ///
    /// This is the script part of [`Tx::validate`], one input at a time, for
    /// inspecting a spend: the same checker, so each `OP_CHECKSIG` hashes the
    /// transaction for its own signature's sighash type, the same flags (the
    /// policy rules, Genesis and Chronicle active, `SIGHASH_FORKID`
    /// required), the push-only rule, and two-phase evaluation. Values,
    /// locktimes and the other transaction checks are not made.
    ///
    /// The locking script stops at byte offset `break_at`, if given. Script
    /// errors are returned as errors; the final-stack checks are not, but are
    /// reported in [`InputEvaluation::final_stack`]. So `Ok` does not mean
    /// the input is valid: [`InputEvaluation::is_valid`] says whether it is.
    pub fn eval_input(
        &self,
        input: usize,
        prev_out: &TxOut,
        break_at: Option<usize>,
    ) -> Result<InputEvaluation, ChainGangError> {
        let Some(tx_in) = self.inputs.get(input) else {
            return Err(ChainGangError::BadArgument(format!(
                "input {input} of a transaction with {} inputs",
                self.inputs.len()
            )));
        };
        if self.coinbase() {
            return Err(ChainGangError::BadArgument(
                "a coinbase input has no output to spend".to_string(),
            ));
        }
        // Tx::validate's choices: ValidationEra::AssumeActive, Genesis rules,
        // policy mode, an output made after Chronicle and not P2SH-spent.
        let script_version = self.version;
        if push_only_required(true, false, script_version) && !is_push_only(&tx_in.unlock_script.0)
        {
            return Err(ChainGangError::BadData(
                "Unlock script must be push-only".to_string(),
            ));
        }
        let mut sighash_cache = SigHashCache::new();
        let mut checker = self.input_checker(
            input,
            prev_out.satoshis,
            &mut sighash_cache,
            true,
            script_version,
            true,
            true,
            None,
        );
        let flags = input_flags(false, false, true);
        let lock = &prev_out.lock_script.0;
        let (stack, alt_stack, stopped_at) =
            two_phase_stacks(&tx_in.unlock_script.0, lock, &mut checker, flags, break_at)?;
        let final_stack = if stopped_at_break(stopped_at, break_at, lock.len()) {
            None
        } else {
            Some(check_final_stack(&stack, &checker, flags))
        };
        Ok(InputEvaluation {
            stack,
            alt_stack,
            stopped_at,
            final_stack,
        })
    }

    /// The checker the validate functions evaluate input `input` with.
    #[allow(clippy::too_many_arguments)]
    fn input_checker<'a>(
        &'a self,
        input: usize,
        satoshis: i64,
        sig_hash_cache: &'a mut SigHashCache,
        require_sighash_forkid: bool,
        script_version: u32,
        active: bool,
        post_chronicle_utxo: bool,
        explicit_context: Option<&ChronicleValidationContext<'_>>,
    ) -> ContextualTransactionChecker<'a> {
        let inner = TransactionChecker {
            tx: self,
            sig_hash_cache,
            input,
            satoshis,
            require_sighash_forkid,
            // The inner checker uses this override for low-S policy.
            // The outer checker exposes the actual signed version to opcodes.
            script_tx_version: Some(if uses_relaxed_malleability(script_version) {
                script_version
            } else {
                1
            }),
        };
        ContextualTransactionChecker {
            inner,
            active,
            post_chronicle_utxo,
            number_policy_limit: explicit_context.and_then(|ctx| ctx.script_num_policy_limit),
            stack_memory_policy_limit: explicit_context
                .and_then(|ctx| ctx.stack_memory_policy_limit),
            stack_memory_consensus_limit: explicit_context
                .and_then(|ctx| ctx.stack_memory_consensus_limit),
            script_size_policy_limit: explicit_context.and_then(|ctx| ctx.script_size_policy_limit),
        }
    }

    /// Returns whether the transaction is the block reward
    pub fn coinbase(&self) -> bool {
        self.inputs.len() == 1
            && self.inputs[0].prev_output.hash == COINBASE_OUTPOINT_HASH
            && self.inputs[0].prev_output.index == COINBASE_OUTPOINT_INDEX
    }

    /// Return tx as a hex string
    pub fn as_hexstr(&self) -> String {
        let mut buff = Vec::with_capacity(self.size());
        self.write(&mut buff).unwrap();
        hex::encode(&buff)
    }
}

impl Serializable<Tx> for Tx {
    fn read(reader: &mut dyn Read) -> Result<Tx, ChainGangError> {
        let version = reader.read_i32::<LittleEndian>()?;
        let version = version as u32;
        let n_inputs = var_int::read(reader)?;
        let mut inputs = Vec::with_capacity(bounded_capacity(n_inputs));
        for _i in 0..n_inputs {
            inputs.push(TxIn::read(reader)?);
        }
        let n_outputs = var_int::read(reader)?;
        let mut outputs = Vec::with_capacity(bounded_capacity(n_outputs));
        for _i in 0..n_outputs {
            outputs.push(TxOut::read(reader)?);
        }
        let lock_time = reader.read_u32::<LittleEndian>()?;
        Ok(Tx {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        writer.write_u32::<LittleEndian>(self.version)?;
        var_int::write(self.inputs.len() as u64, writer)?;
        for tx_in in self.inputs.iter() {
            tx_in.write(writer)?;
        }
        var_int::write(self.outputs.len() as u64, writer)?;
        for tx_out in self.outputs.iter() {
            tx_out.write(writer)?;
        }
        writer.write_u32::<LittleEndian>(self.lock_time)?;
        Ok(())
    }
}

impl serde::Serialize for Tx {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::util::serde_bytes::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Tx {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::util::serde_bytes::deserialize(deserializer)
    }
}

impl Payload<Tx> for Tx {
    fn size(&self) -> usize {
        let mut size = 8;
        size += var_int::size(self.inputs.len() as u64);
        for tx_in in self.inputs.iter() {
            size += tx_in.size();
        }
        size += var_int::size(self.outputs.len() as u64);
        for tx_out in self.outputs.iter() {
            size += tx_out.size();
        }
        size
    }
}

impl fmt::Debug for Tx {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let inputs_str = format!("[<{} inputs>]", self.inputs.len());
        let outputs_str = format!("[<{} outputs>]", self.outputs.len());

        f.debug_struct("Tx")
            .field("version", &self.version)
            .field(
                "inputs",
                if self.inputs.len() <= 3 {
                    &self.inputs
                } else {
                    &inputs_str
                },
            )
            .field(
                "outputs",
                if self.outputs.len() <= 3 {
                    &self.outputs
                } else {
                    &outputs_str
                },
            )
            .field("lock_time", &self.lock_time)
            .finish()
    }
}

/// What [`Tx::eval_input`] leaves after evaluating an input's scripts
///
/// `eval_input` returns `Ok` when the scripts ran without error, even if
/// the final stack then fails [`Tx::validate`]'s checks: use
/// [`InputEvaluation::is_valid`] for the verdict.
#[derive(Debug)]
#[non_exhaustive]
#[must_use = "an input whose scripts ran may still fail its final-stack checks; see `is_valid`"]
pub struct InputEvaluation {
    /// The main stack
    pub stack: Stack,
    /// The alt stack, as the locking script left it
    pub alt_stack: Stack,
    /// Where in the locking script evaluation stopped, when it was given a
    /// `break_at`
    pub stopped_at: Option<usize>,
    /// The final-stack checks [`Tx::validate`] makes: not empty, true on top
    /// and, for a version 1 transaction, nothing else on the stack. `None`
    /// when evaluation stopped before the end of the locking script.
    pub final_stack: Option<Result<(), ChainGangError>>,
}

impl InputEvaluation {
    /// Whether the input is valid as [`Tx::validate`] judges its scripts:
    /// they ran to the end of the locking script and the final stack passed
    /// its checks. False when evaluation stopped at `break_at`, as the input
    /// has not been checked then.
    pub fn is_valid(&self) -> bool {
        matches!(self.final_stack, Some(Ok(())))
    }
}

/// The script flags the validate functions evaluate an input with
fn input_flags(
    pregenesis_utxo: bool,
    consensus_only: bool,
    discourage_upgradable_nops: bool,
) -> u32 {
    let era_flags = if pregenesis_utxo {
        PREGENESIS_RULES
    } else {
        NO_FLAGS
    };
    let mut flags = if consensus_only {
        era_flags | CONSENSUS_ONLY
    } else {
        era_flags
    };
    // Transaction validation always settles the NOP policy, so the
    // interpreter never falls back to its own default here.
    flags |= EXPLICIT_UPGRADABLE_NOPS_POLICY;
    if discourage_upgradable_nops {
        flags |= DISCOURAGE_UPGRADABLE_NOPS;
    }
    flags
}

/// Whether an input's unlocking script must be push-only, as the node's
/// `VerifyScript` decides it (#199).
///
/// Two separate rules, keyed on different things:
///
/// - The general rule (`SIGPUSHONLY`) follows the era the transaction is
///   validated in, not the age of what it spends. The node sets the flag per
///   input when Genesis is active for the block (`InputScriptVerifyFlags`), and
///   then requires push-only unless Chronicle is active and the transaction is
///   malleable (version > 1). Before Genesis there is no general rule at all.
/// - The P2SH rule (BIP-16) follows the age of the output: once BIP-16 is
///   active, spending a P2SH output created before Genesis (`p2sh_spend`)
///   needs a push-only unlocking script, in any era and whatever the version.
///
/// This used to apply the general rule in every era, so it rejected pre-Genesis
/// spends the node accepts and mines.
fn push_only_required(genesis_active: bool, p2sh_spend: bool, script_version: u32) -> bool {
    (genesis_active && !uses_relaxed_malleability(script_version)) || p2sh_spend
}

/// `OP_HASH160 <20 bytes> OP_EQUAL`, the shape BIP-16 gives P2SH meaning. The
/// node's `CScript::IsPayToScriptHash`.
fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[0] == OP_HASH160 && script[1] == 20 && script[22] == OP_EQUAL
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::OutPoint;
    use crate::script::Script;
    use crate::util::Hash256;
    use std::io::Cursor;

    /// A transaction whose input count is written `fd 01 00` instead of `01`
    /// is malformed to the node, and would hash to a different txid than its
    /// re-serialisation (#316).
    #[test]
    fn a_non_canonical_count_is_rejected() {
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint::default(),
                unlock_script: Script::new(),
                sequence: 0,
            }],
            outputs: vec![TxOut {
                satoshis: 0,
                lock_script: Script::new(),
            }],
            lock_time: 0,
        };
        let mut canonical = Vec::new();
        tx.write(&mut canonical).unwrap();
        assert_eq!(Tx::read(&mut Cursor::new(&canonical)).unwrap(), tx);
        let mut stretched = canonical.clone();
        stretched.splice(4..5, [0xfd, 0x01, 0x00]);
        match Tx::read(&mut Cursor::new(&stretched)) {
            Err(ChainGangError::IoError(e)) => {
                assert!(e.to_string().contains("non-canonical"), "{e}")
            }
            other => panic!("expected a non-canonical error, got {other:?}"),
        }
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let t = Tx {
            version: 1,
            inputs: vec![
                TxIn {
                    prev_output: OutPoint {
                        hash: Hash256([9; 32]),
                        index: 9,
                    },
                    unlock_script: Script(vec![1, 3, 5, 7, 9]),
                    sequence: 100,
                },
                TxIn {
                    prev_output: OutPoint {
                        hash: Hash256([0; 32]),
                        index: 8,
                    },
                    unlock_script: Script(vec![3; 333]),
                    sequence: 22,
                },
            ],
            outputs: vec![
                TxOut {
                    satoshis: 99,
                    lock_script: Script(vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 100, 99, 98, 97, 96]),
                },
                TxOut {
                    satoshis: 199,
                    lock_script: Script(vec![56, 78, 90, 90, 78, 56]),
                },
            ],
            lock_time: 1000,
        };
        t.write(&mut v).unwrap();
        assert!(v.len() == t.size());
        assert!(Tx::read(&mut Cursor::new(&v)).unwrap() == t);
    }

    #[test]
    fn hash() {
        // The coinbase from block 2
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([0; 32]),
                    index: 4294967295,
                },
                unlock_script: Script(vec![4, 255, 255, 0, 29, 1, 11]),
                sequence: 4294967295,
            }],
            outputs: vec![TxOut {
                satoshis: 5000000000,
                lock_script: Script(vec![
                    65, 4, 114, 17, 168, 36, 245, 91, 80, 82, 40, 228, 195, 213, 25, 76, 31, 207,
                    170, 21, 164, 86, 171, 223, 55, 249, 185, 217, 122, 64, 64, 175, 192, 115, 222,
                    230, 200, 144, 100, 152, 79, 3, 56, 82, 55, 217, 33, 103, 193, 62, 35, 100, 70,
                    180, 23, 171, 121, 160, 252, 174, 65, 42, 227, 49, 107, 119, 172,
                ]),
            }],
            lock_time: 0,
        };
        let h = "9b0fc92260312ce44e74ef369f5c66bbb85848f2eddd5a7a1cde251e54ccfdd5";
        assert!(tx.hash() == Hash256::decode(h).unwrap());
        assert!(tx.coinbase());
    }

    /// An unsigned spend: the unlocking script is a single push opcode with no
    /// data after it. It used to take `OP_CODESEPARATOR` and the whole locking
    /// script as its data and leave a true value, so any output could be spent
    /// without a signature, whatever its locking script. The node rejects it.
    #[test]
    fn truncated_push_cannot_spend_any_output() {
        use op_codes::*;
        let pk: Vec<u8> = [vec![2], vec![0x22; 32]].concat();
        let p2pkh = [
            vec![OP_DUP, OP_HASH160, 20],
            vec![0x11; 20],
            vec![OP_EQUALVERIFY, OP_CHECKSIG],
        ];
        let p2pk = [vec![33], pk.clone(), vec![OP_CHECKSIG]];
        let multisig = [
            vec![OP_1, 33],
            pk.clone(),
            vec![33],
            pk,
            vec![OP_2, OP_CHECKMULTISIG],
        ];
        let long = [vec![OP_NOP; 299], vec![OP_CHECKSIG]];
        let utxo = OutPoint {
            hash: Hash256([5; 32]),
            index: 0,
        };
        let mut pregenesis = HashSet::new();
        pregenesis.insert(utxo.clone());

        for lock in [
            p2pkh.concat(),
            p2pk.concat(),
            multisig.concat(),
            long.concat(),
        ] {
            // The data is OP_CODESEPARATOR and the lock: one byte more than the
            // lock. Each push opcode that can carry that length is tried.
            let n = lock.len() + 1;
            let mut unlocks = vec![
                vec![OP_PUSHDATA2, n as u8, (n >> 8) as u8],
                vec![OP_PUSHDATA4, n as u8, (n >> 8) as u8, 0, 0],
            ];
            if n <= 255 {
                unlocks.push(vec![OP_PUSHDATA1, n as u8]);
            }
            if n <= 75 {
                unlocks.push(vec![n as u8]);
            }
            let mut utxos = LinkedHashMap::new();
            utxos.insert(
                utxo.clone(),
                TxOut {
                    satoshis: 100_000,
                    lock_script: Script(lock.clone()),
                },
            );
            for unlock in unlocks {
                for version in [1, 2] {
                    let tx = Tx {
                        version,
                        inputs: vec![TxIn {
                            prev_output: utxo.clone(),
                            unlock_script: Script(unlock.clone()),
                            sequence: 0xffffffff,
                        }],
                        outputs: vec![TxOut {
                            satoshis: 90_000,
                            lock_script: Script(vec![]),
                        }],
                        lock_time: 0,
                    };
                    for (genesis, pregenesis_outputs) in [
                        (true, &HashSet::new()),
                        (true, &pregenesis),
                        (false, &HashSet::new()),
                    ] {
                        for forkid in [true, false] {
                            assert!(
                                tx.validate(forkid, genesis, &utxos, pregenesis_outputs)
                                    .is_err(),
                                "unlock {unlock:02x?} spent a {}-byte lock (version {version}, genesis {genesis})",
                                lock.len()
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn validate() {
        let utxo = (
            OutPoint {
                hash: Hash256([5; 32]),
                index: 3,
            },
            TxOut {
                satoshis: 100,
                lock_script: Script(vec![]),
            },
        );
        let mut utxos = LinkedHashMap::new();
        utxos.insert(utxo.0.clone(), utxo.1.clone());

        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev_output: utxo.0.clone(),
                unlock_script: Script(vec![op_codes::OP_1]),
                sequence: 0,
            }],
            outputs: vec![
                TxOut {
                    satoshis: 10,
                    lock_script: Script(vec![]),
                },
                TxOut {
                    satoshis: 20,
                    lock_script: Script(vec![]),
                },
            ],
            lock_time: 0,
        };
        assert!(tx.validate(true, true, &utxos, &HashSet::new()).is_ok());

        let mut tx_test = tx.clone();
        tx_test.inputs = vec![];
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.outputs = vec![];
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.outputs[0].satoshis = -1;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.outputs[0].satoshis = 0;
        tx_test.outputs[0].satoshis = 0;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_ok());

        let mut tx_test = tx.clone();
        tx_test.outputs[0].satoshis = MAX_SATOSHIS;
        tx_test.outputs[1].satoshis = MAX_SATOSHIS;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.outputs[1].satoshis = MAX_SATOSHIS + 1;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.inputs[0].prev_output.hash = COINBASE_OUTPOINT_HASH;
        tx_test.inputs[0].prev_output.index = COINBASE_OUTPOINT_INDEX;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.lock_time = u32::MAX;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_ok());

        let mut tx_test = tx.clone();
        tx_test.inputs[0].prev_output.hash = Hash256([8; 32]);
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut utxos_clone = utxos.clone();
        let prev_output = &tx.inputs[0].prev_output;
        utxos_clone.get_mut(prev_output).unwrap().satoshis = -1;
        assert!(tx
            .validate(true, true, &utxos_clone, &HashSet::new())
            .is_err());

        let mut utxos_clone = utxos.clone();
        let prev_output = &tx.inputs[0].prev_output;
        utxos_clone.get_mut(prev_output).unwrap().satoshis = MAX_SATOSHIS + 1;
        assert!(tx
            .validate(true, true, &utxos_clone, &HashSet::new())
            .is_err());

        let mut tx_test = tx.clone();
        tx_test.outputs[0].satoshis = 100;
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_err());

        let mut utxos_clone = utxos.clone();
        let prev_output = &tx.inputs[0].prev_output;
        utxos_clone.get_mut(prev_output).unwrap().lock_script = Script(vec![op_codes::OP_0]);
        assert!(tx
            .validate(true, true, &utxos_clone, &HashSet::new())
            .is_err());

        // A P2SH output: allowed before Genesis, rejected from it on.
        let mut tx_test = tx.clone();
        let mut p2sh = vec![OP_HASH160, 20];
        p2sh.extend_from_slice(&[0x5a; 20]);
        p2sh.push(OP_EQUAL);
        tx_test.outputs[0].lock_script = Script(p2sh);
        assert!(tx_test
            .validate(true, false, &utxos, &HashSet::new())
            .is_ok());
        match tx_test.validate(true, true, &utxos, &HashSet::new()) {
            Err(e) if e.to_string().contains("P2SH sunsetted") => {}
            other => panic!("expected a P2SH-output rejection, got {other:?}"),
        }

        // The 22-byte shape this check used to look for has no push of 20, so
        // it is not P2SH and is not rejected (#202).
        let mut tx_test = tx.clone();
        tx_test.outputs[0].lock_script = Script(vec![
            OP_HASH160, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, OP_EQUAL,
        ]);
        assert!(tx_test
            .validate(true, true, &utxos, &HashSet::new())
            .is_ok());
    }

    /// Spends `lock_script` with `unlock_script` and validates the spend.
    ///
    /// `genesis_active` is the era the transaction is validated in;
    /// `pregenesis_utxo` marks the output being spent as created before Genesis.
    fn validate_spend(
        lock_script: Vec<u8>,
        unlock_script: Vec<u8>,
        version: u32,
        genesis_active: bool,
        pregenesis_utxo: bool,
    ) -> Result<(), ChainGangError> {
        let outpoint = OutPoint {
            hash: Hash256([7; 32]),
            index: 0,
        };
        let mut utxos = LinkedHashMap::new();
        utxos.insert(
            outpoint.clone(),
            TxOut {
                satoshis: 100,
                lock_script: Script(lock_script),
            },
        );
        let mut pregenesis = HashSet::new();
        if pregenesis_utxo {
            pregenesis.insert(outpoint.clone());
        }
        let tx = Tx {
            version,
            inputs: vec![TxIn {
                prev_output: outpoint,
                unlock_script: Script(unlock_script),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 90,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        };
        tx.validate(true, genesis_active, &utxos, &pregenesis)
    }

    fn assert_push_only_rejected(result: Result<(), ChainGangError>) {
        match result {
            Err(e) if e.to_string().contains("push-only") => {}
            other => panic!("expected a push-only rejection, got {other:?}"),
        }
    }

    /// A non-push unlocking script, and a lock that is satisfied by it.
    const NOT_PUSH_ONLY: [u8; 2] = [op_codes::OP_1, op_codes::OP_DROP];

    /// `OP_HASH160 <hash160(OP_1)> OP_EQUAL`, with the redeem script it hashes.
    fn p2sh_of_op_1() -> (Vec<u8>, Vec<u8>) {
        let redeem = vec![op_codes::OP_1];
        let mut lock = vec![OP_HASH160, 20];
        lock.extend_from_slice(&crate::util::hash160(&redeem).0);
        lock.push(OP_EQUAL);
        (lock, redeem)
    }

    /// Before Genesis there is no general push-only rule. A bitcoin-sv regtest
    /// node accepted and mined exactly this spend; chain-gang used to reject it
    /// (#199).
    #[test]
    fn pregenesis_era_does_not_require_push_only() {
        validate_spend(vec![op_codes::OP_1], NOT_PUSH_ONLY.to_vec(), 1, false, true).unwrap();
    }

    /// Spending a pre-Genesis P2SH output needs a push-only unlocking script
    /// (BIP-16), even before Genesis, when nothing else does.
    #[test]
    fn pregenesis_p2sh_spend_requires_push_only() {
        let (lock, redeem) = p2sh_of_op_1();
        let mut unlock = vec![redeem.len() as u8];
        unlock.extend_from_slice(&redeem);
        // Pushing the redeem script satisfies the hash check.
        validate_spend(lock.clone(), unlock.clone(), 1, false, true).unwrap();
        // The same, plus a non-push opcode that leaves the stack alone.
        unlock.push(op_codes::OP_NOP);
        assert_push_only_rejected(validate_spend(lock, unlock, 1, false, true));
    }

    /// BIP16 is active from the block after the network's p2sh_height, as the
    /// node tests the previous block's height (#309). Before it, a P2SH output
    /// is an ordinary script: its redeem script does not run, and its
    /// unlocking script need not be push-only.
    #[test]
    fn p2sh_is_active_from_the_block_after_the_p2sh_height() {
        use crate::chronicle::ChronicleValidationContext;
        use crate::network::Network;
        // A redeem script that fails when run: OP_0 leaves false.
        let redeem = vec![op_codes::OP_0];
        let mut lock = vec![OP_HASH160, 20];
        lock.extend_from_slice(&crate::util::hash160(&redeem).0);
        lock.push(OP_EQUAL);
        let pushed = [vec![redeem.len() as u8], redeem.clone()].concat();
        let not_push_only = [vec![op_codes::OP_NOP], pushed.clone()].concat();
        let outpoint = OutPoint {
            hash: Hash256([7; 32]),
            index: 0,
        };
        let utxos = LinkedHashMap::from_iter([(
            outpoint.clone(),
            TxOut {
                satoshis: 100,
                lock_script: Script(lock),
            },
        )]);
        let spend = |unlock: &[u8]| Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: outpoint.clone(),
                unlock_script: Script(unlock.to_vec()),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 50,
                lock_script: Script(vec![op_codes::OP_1]),
            }],
            lock_time: 0,
        };
        let none = HashSet::new();
        for network in [
            Network::BSV_Mainnet,
            Network::BSV_Testnet,
            Network::BSV_Regtest,
        ] {
            let p2sh_height = network.p2sh_height() as u64;
            let at = |unlock: &[u8], height: u64| {
                spend(unlock)
                    .validate_at_height_consensus(false, false, &utxos, &none, height, network)
            };
            for unlock in [&pushed, &not_push_only] {
                at(unlock, p2sh_height).unwrap();
            }
            // Policy mode applies BIP16 at any height, as the node's mempool
            // does.
            assert!(
                spend(&pushed)
                    .validate_at_height(false, false, &utxos, &none, p2sh_height, network)
                    .is_err(),
                "{network:?}: policy mode runs the redeem script"
            );
            assert!(
                at(&pushed, p2sh_height + 1).is_err(),
                "{network:?}: redeem script runs"
            );
            assert_push_only_rejected(at(&not_push_only, p2sh_height + 1));
        }
        // Without a height, BIP16 is taken to be active.
        assert!(spend(&pushed)
            .validate_consensus(false, false, &utxos, &none)
            .is_err());
        // The explicit context says either way, active by default.
        let heights = std::collections::HashMap::from([(outpoint.clone(), 0)]);
        let context = ChronicleValidationContext::new(1, 1_000, &heights, None);
        assert!(context.p2sh_active);
        let explicit = |context: &ChronicleValidationContext, unlock: &[u8]| {
            spend(unlock)
                .validate_with_chronicle_context(false, false, &utxos, &none, context, true)
        };
        assert!(explicit(&context, &pushed).is_err());
        let context = context.with_p2sh_active(false);
        explicit(&context, &pushed).unwrap();
        explicit(&context, &not_push_only).unwrap();
    }

    /// The general rule follows the era, not the output's age: once Genesis is
    /// active, spending an output created before it still needs a push-only
    /// unlocking script. (Keying the rule on the output's age, as #199 first
    /// suggested, would have relaxed this.)
    #[test]
    fn genesis_era_requires_push_only_for_pregenesis_outputs_too() {
        assert_push_only_rejected(validate_spend(
            vec![op_codes::OP_1],
            NOT_PUSH_ONLY.to_vec(),
            1,
            true,
            true,
        ));
        assert_push_only_rejected(validate_spend(
            vec![op_codes::OP_1],
            NOT_PUSH_ONLY.to_vec(),
            1,
            true,
            false,
        ));
    }

    /// Under Chronicle a malleable (version > 1) transaction is exempt from the
    /// general rule, but not from BIP-16's: the P2SH rule ignores the version.
    #[test]
    fn chronicle_malleability_does_not_exempt_pregenesis_p2sh() {
        validate_spend(vec![op_codes::OP_1], NOT_PUSH_ONLY.to_vec(), 2, true, false).unwrap();

        let (lock, redeem) = p2sh_of_op_1();
        let mut unlock = vec![redeem.len() as u8];
        unlock.extend_from_slice(&redeem);
        unlock.push(op_codes::OP_NOP);
        assert_push_only_rejected(validate_spend(lock, unlock, 2, true, true));
    }

    /// `is_p2sh` is the node's 23-byte template, and nothing shorter or longer.
    #[test]
    fn is_p2sh_matches_the_bip16_template() {
        let (lock, _) = p2sh_of_op_1();
        assert!(is_p2sh(&lock));
        assert!(!is_p2sh(&lock[..22]));
        let mut longer = lock.clone();
        longer.push(op_codes::OP_NOP);
        assert!(!is_p2sh(&longer));
        let mut no_push = lock.clone();
        no_push.remove(1);
        assert!(!is_p2sh(&no_push), "the push of 20 is part of the template");
    }

    /// `OP_HASH160 <hash160(redeem)> OP_EQUAL`.
    fn p2sh_lock(redeem: &[u8]) -> Vec<u8> {
        let mut lock = vec![OP_HASH160, 20];
        lock.extend_from_slice(&crate::util::hash160(redeem).0);
        lock.push(OP_EQUAL);
        lock
    }

    /// An unlocking script pushing `items` and then the redeem script.
    fn p2sh_unlock(items: &[&[u8]], redeem: &[u8]) -> Vec<u8> {
        let mut unlock = Script::new();
        for item in items {
            unlock.append_data(item);
        }
        unlock.append_data(redeem);
        unlock.0
    }

    fn assert_rejected_for(result: Result<(), ChainGangError>, reason: &str) {
        match result {
            Err(e) if e.to_string().contains(reason) => {}
            other => panic!("expected a rejection for {reason:?}, got {other:?}"),
        }
    }

    /// The redeem script of a pre-Genesis P2SH output runs, and has to succeed
    /// (#201). Before, only `OP_HASH160 <h> OP_EQUAL` ran, so any script with
    /// the right hash passed, whatever it did.
    #[test]
    fn p2sh_redeem_script_is_run() {
        let failing = [op_codes::OP_1, op_codes::OP_NOT];
        assert_rejected_for(
            validate_spend(
                p2sh_lock(&failing),
                p2sh_unlock(&[], &failing),
                1,
                false,
                true,
            ),
            "Top of stack is false",
        );

        let returns = [op_codes::OP_RETURN];
        assert_rejected_for(
            validate_spend(
                p2sh_lock(&returns),
                p2sh_unlock(&[], &returns),
                1,
                false,
                true,
            ),
            "Hit OP_RETURN",
        );

        let succeeds = [op_codes::OP_1];
        validate_spend(
            p2sh_lock(&succeeds),
            p2sh_unlock(&[], &succeeds),
            1,
            false,
            true,
        )
        .unwrap();
    }

    /// The redeem script runs against the stack the unlocking script left
    /// below it.
    #[test]
    fn p2sh_redeem_script_consumes_the_items_below_it() {
        let redeem = [op_codes::OP_ADD, op_codes::OP_5, op_codes::OP_EQUAL];
        let lock = p2sh_lock(&redeem);
        let mut unlock = vec![op_codes::OP_2, op_codes::OP_3];
        unlock.extend(p2sh_unlock(&[], &redeem));
        validate_spend(lock.clone(), unlock, 1, false, true).unwrap();

        let mut unlock = vec![op_codes::OP_2, op_codes::OP_2];
        unlock.extend(p2sh_unlock(&[], &redeem));
        assert_rejected_for(
            validate_spend(lock, unlock, 1, false, true),
            "Top of stack is false",
        );
    }

    /// A CHECKSIG in the redeem script verifies a signature over the redeem
    /// script, the way a P2SH spend is signed.
    ///
    /// It also shows the final-stack checks wait for the redeem script: after
    /// the locking script the stack still holds the signature under the
    /// result, which a version 1 transaction's clean-stack rule would reject
    /// if it were applied there.
    #[test]
    fn p2sh_checksig_redeem_script_verifies_its_signature() {
        use crate::transaction::generate_signature;
        use crate::transaction::sighash::{sighash, SigHashCache, SIGHASH_ALL, SIGHASH_FORKID};
        use k256::ecdsa::SigningKey;

        let key = [31; 32];
        let other = [32; 32];
        let pubkey: Vec<u8> = SigningKey::from_slice(&key)
            .unwrap()
            .verifying_key()
            .to_sec1_bytes()
            .to_vec();
        let mut redeem = Script::new();
        redeem.append_data(&pubkey);
        redeem.append(op_codes::OP_CHECKSIG);
        let lock = p2sh_lock(&redeem.0);

        // The spending transaction validate_spend builds, to sign it here.
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([7; 32]),
                    index: 0,
                },
                unlock_script: Script(vec![]),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 90,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        };
        let sighash_type = SIGHASH_ALL | SIGHASH_FORKID;
        let hash = sighash(
            &tx,
            0,
            &redeem.0,
            100,
            sighash_type,
            &mut SigHashCache::new(),
        )
        .unwrap();

        let good = generate_signature(&key, &hash, sighash_type).unwrap();
        validate_spend(
            lock.clone(),
            p2sh_unlock(&[&good], &redeem.0),
            1,
            false,
            true,
        )
        .unwrap();

        let wrong = generate_signature(&other, &hash, sighash_type).unwrap();
        assert_rejected_for(
            validate_spend(lock, p2sh_unlock(&[&wrong], &redeem.0), 1, false, true),
            "NULLFAIL",
        );
    }

    /// P2SH meaning belongs to the output, so a pre-Genesis P2SH output spent
    /// after Genesis still runs its redeem script; an output created after
    /// Genesis is just `OP_HASH160 <h> OP_EQUAL`, as the node treats it.
    #[test]
    fn p2sh_meaning_follows_the_output_not_the_era() {
        let failing = [op_codes::OP_1, op_codes::OP_NOT];
        let (lock, unlock) = (p2sh_lock(&failing), p2sh_unlock(&[], &failing));

        assert_rejected_for(
            validate_spend(lock.clone(), unlock.clone(), 1, true, true),
            "Top of stack is false",
        );
        validate_spend(lock, unlock, 1, true, false).unwrap();
    }

    #[test]
    fn validate_at_height_gates_chronicle() {
        use crate::chronicle::CHRONICLE_ACTIVATION_MAINNET;
        use crate::network::Network;

        let utxo = (
            OutPoint {
                hash: Hash256([6; 32]),
                index: 0,
            },
            TxOut {
                satoshis: 100,
                lock_script: Script(vec![op_codes::OP_5, op_codes::OP_EQUAL]),
            },
        );
        let mut utxos = LinkedHashMap::new();
        utxos.insert(utxo.0.clone(), utxo.1.clone());

        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev_output: utxo.0.clone(),
                unlock_script: Script(vec![op_codes::OP_2, op_codes::OP_3, op_codes::OP_ADD]),
                sequence: 0,
            }],
            outputs: vec![TxOut {
                satoshis: 90,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        };

        assert!(tx.validate(true, true, &utxos, &HashSet::new()).is_ok());
        assert!(tx
            .validate_at_height(
                true,
                true,
                &utxos,
                &HashSet::new(),
                CHRONICLE_ACTIVATION_MAINNET,
                Network::BSV_Mainnet,
            )
            .is_ok());
        assert!(tx
            .validate_at_height(
                true,
                true,
                &utxos,
                &HashSet::new(),
                CHRONICLE_ACTIVATION_MAINNET - 1,
                Network::BSV_Mainnet,
            )
            .is_err());
    }

    #[test]
    fn serde_bytes_match_serializable() {
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: Hash256([9; 32]),
                    index: 9,
                },
                unlock_script: Script(vec![1, 3, 5, 7, 9]),
                sequence: 100,
            }],
            outputs: vec![TxOut {
                satoshis: 99,
                lock_script: Script(vec![1, 2, 3, 4, 5]),
            }],
            lock_time: 1000,
        };

        // The serde representation is exactly the raw wire-format bytes.
        let mut wire = Vec::new();
        tx.write(&mut wire).unwrap();
        let json = serde_json::to_string(&tx).unwrap();
        let encoded: Vec<u8> = serde_json::from_str(&json).unwrap();
        assert_eq!(encoded, wire);

        // ... and it round-trips back to an identical Tx.
        let decoded: Tx = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, tx);
    }

    /// `Tx::eval_input` (#29): one input's scripts, as `Tx::validate` runs them
    mod eval_input {
        use super::*;
        use crate::script::{ZChecker, NO_FLAGS};
        use crate::transaction::generate_signature;
        use crate::transaction::sighash::{
            sighash, SigHashCache, SIGHASH_ALL, SIGHASH_FORKID, SIGHASH_SINGLE,
        };
        use k256::ecdsa::SigningKey;

        const KEY: [u8; 32] = [41; 32];
        const ALL: u8 = SIGHASH_ALL | SIGHASH_FORKID;
        const SINGLE: u8 = SIGHASH_SINGLE | SIGHASH_FORKID;
        const AMOUNT: i64 = 1000;

        fn outpoint() -> OutPoint {
            OutPoint {
                hash: Hash256([9; 32]),
                index: 0,
            }
        }

        /// `<pk> OP_CHECKSIGVERIFY <pk> OP_CHECKSIG`: two signatures by one key
        fn two_sig_lock() -> Script {
            let pubkey = SigningKey::from_slice(&KEY)
                .unwrap()
                .verifying_key()
                .to_sec1_bytes()
                .to_vec();
            let mut lock = Script::new();
            lock.append_data(&pubkey);
            lock.append(op_codes::OP_CHECKSIGVERIFY);
            lock.append_data(&pubkey);
            lock.append(op_codes::OP_CHECKSIG);
            lock
        }

        fn prev_out() -> TxOut {
            TxOut {
                satoshis: AMOUNT,
                lock_script: two_sig_lock(),
            }
        }

        fn unsigned(version: u32) -> Tx {
            Tx {
                version,
                inputs: vec![TxIn {
                    prev_output: outpoint(),
                    unlock_script: Script::new(),
                    sequence: 0xffffffff,
                }],
                outputs: vec![
                    TxOut {
                        satoshis: 600,
                        lock_script: Script(vec![op_codes::OP_1]),
                    },
                    TxOut {
                        satoshis: 300,
                        lock_script: Script(vec![op_codes::OP_2]),
                    },
                ],
                lock_time: 0,
            }
        }

        fn digest(tx: &Tx, sighash_type: u8) -> Hash256 {
            sighash(
                tx,
                0,
                &two_sig_lock().0,
                AMOUNT,
                sighash_type,
                &mut SigHashCache::new(),
            )
            .unwrap()
        }

        /// `tx` with an unlocking script of `extra` pushes, then a
        /// SINGLE|FORKID signature for the OP_CHECKSIG and an ALL|FORKID one
        /// for the OP_CHECKSIGVERIFY, which runs first.
        fn signed(version: u32, extra: &[&[u8]]) -> Tx {
            let mut tx = unsigned(version);
            let all = generate_signature(&KEY, &digest(&tx, ALL), ALL).unwrap();
            let single = generate_signature(&KEY, &digest(&tx, SINGLE), SINGLE).unwrap();
            let mut unlock = Script::new();
            for data in extra {
                unlock.append_data(data);
            }
            unlock.append_data(&single);
            unlock.append_data(&all);
            tx.inputs[0].unlock_script = unlock;
            tx
        }

        fn validate(tx: &Tx) -> Result<(), ChainGangError> {
            let mut utxos = LinkedHashMap::new();
            utxos.insert(outpoint(), prev_out());
            tx.validate(true, true, &utxos, &HashSet::new())
        }

        /// What `Tx::validate` says, from `eval_input`: a script error, or
        /// the final-stack checks
        fn verdict(tx: &Tx) -> Result<(), ChainGangError> {
            let evaluation = tx.eval_input(0, &prev_out(), None)?;
            assert_eq!(evaluation.stopped_at, None);
            evaluation.final_stack.expect("ran to the end")
        }

        fn agree(tx: &Tx) -> bool {
            let ours = verdict(tx);
            let validate = validate(tx);
            assert_eq!(
                ours.is_ok(),
                validate.is_ok(),
                "eval_input {ours:?}, validate {validate:?}"
            );
            ours.is_ok()
        }

        #[test]
        fn each_checksig_hashes_for_its_own_sighash_type() {
            let tx = signed(1, &[]);
            let evaluation = tx.eval_input(0, &prev_out(), None).unwrap();
            assert_eq!(evaluation.stack, vec![vec![1]]);
            assert!(evaluation.alt_stack.is_empty());
            assert!(agree(&tx));

            // One message for every signature, as Context(script, z) gives,
            // cannot pass: the SINGLE signature is not over the ALL digest.
            let mut checker = ZChecker {
                z: digest(&tx, ALL),
            };
            let one_z = eval_unlock_then_lock(
                &tx.inputs[0].unlock_script.0,
                &two_sig_lock().0,
                &mut checker,
                NO_FLAGS,
            );
            assert!(one_z.is_err(), "{one_z:?}");
        }

        #[test]
        fn a_change_the_signatures_do_not_cover_fails_as_in_validate() {
            // ALL covers every output; SINGLE only the one at the input's index.
            let mut tx = signed(1, &[]);
            tx.outputs[1].satoshis -= 1;
            assert!(!agree(&tx));
            let mut tx = signed(1, &[]);
            tx.outputs[0].satoshis -= 1;
            assert!(!agree(&tx));
        }

        #[test]
        fn version_2_runs_two_phase_without_the_clean_stack_rule() {
            // An extra item under the result breaks the clean-stack rule,
            // which a version 1 transaction is held to and version 2 is not.
            let tx = signed(1, &[&[7, 7]]);
            let result = verdict(&tx);
            assert!(matches!(&result, Err(e) if e.to_string().contains("Clean stack")));
            assert!(!agree(&tx));

            let tx = signed(2, &[&[7, 7]]);
            let evaluation = tx.eval_input(0, &prev_out(), None).unwrap();
            assert_eq!(evaluation.stack, vec![vec![7, 7], vec![1]]);
            assert!(agree(&tx));
        }

        #[test]
        fn break_at_stops_in_the_locking_script() {
            let tx = signed(1, &[]);
            // Before the locking script: what the unlocking script left
            let start = tx.eval_input(0, &prev_out(), Some(0)).unwrap();
            assert_eq!(start.stopped_at, Some(0));
            assert_eq!(start.stack.len(), 2);
            assert!(start.final_stack.is_none());
            // After <pk> OP_CHECKSIGVERIFY: the SINGLE signature is left
            let after_first = 35;
            let mid = tx.eval_input(0, &prev_out(), Some(after_first)).unwrap();
            assert_eq!(mid.stopped_at, Some(after_first));
            assert_eq!(mid.stack, start.stack[..1].to_vec());
            assert!(mid.final_stack.is_none());
            // A break at or past the end runs it all
            let lock_len = two_sig_lock().0.len();
            let end = tx.eval_input(0, &prev_out(), Some(lock_len)).unwrap();
            assert_eq!(end.stopped_at, Some(lock_len));
            assert!(matches!(end.final_stack, Some(Ok(()))));
        }

        /// A post-Genesis OP_RETURN ends the locking script early. With a
        /// break past it, that is the end, not a stop, so the final stack is
        /// checked as validate checks it (#337 review).
        #[test]
        fn a_break_past_an_op_return_runs_to_the_end() {
            let tx = Tx {
                inputs: vec![TxIn {
                    prev_output: outpoint(),
                    unlock_script: Script::new(),
                    sequence: 0xffffffff,
                }],
                ..unsigned(1)
            };
            let spends = |lock: Vec<u8>| TxOut {
                satoshis: AMOUNT,
                lock_script: Script(lock),
            };
            // OP_1 OP_RETURN <07>: passes; OP_0 OP_RETURN: fails
            let pass = spends(vec![op_codes::OP_1, op_codes::OP_RETURN, 1, 7]);
            let fail = spends(vec![op_codes::OP_0, op_codes::OP_RETURN, 1, 7]);
            for break_at in [None, Some(2), Some(4), Some(100)] {
                let e = tx.eval_input(0, &pass, break_at).unwrap();
                assert!(matches!(e.final_stack, Some(Ok(()))), "{break_at:?}: {e:?}");
                let e = tx.eval_input(0, &fail, break_at).unwrap();
                assert!(matches!(e.final_stack, Some(Err(_))), "{break_at:?}: {e:?}");
            }
            // A break at or before the OP_RETURN stops there
            for break_at in [0, 1] {
                let e = tx.eval_input(0, &pass, Some(break_at)).unwrap();
                assert_eq!(e.stopped_at, Some(break_at));
                assert!(e.final_stack.is_none(), "{break_at}");
            }
        }

        /// `eval_input` is `Ok` when the final stack fails; `is_valid` gives
        /// the verdict, and is false when evaluation stopped early (brad1121's
        /// review of #337)
        #[test]
        fn is_valid_is_the_final_stack_verdict() {
            let tx = Tx {
                inputs: vec![TxIn {
                    prev_output: outpoint(),
                    unlock_script: Script::new(),
                    sequence: 0xffffffff,
                }],
                ..unsigned(1)
            };
            let spends = |lock: Vec<u8>| TxOut {
                satoshis: AMOUNT,
                lock_script: Script(lock),
            };
            let pass = tx
                .eval_input(0, &spends(vec![op_codes::OP_1]), None)
                .unwrap();
            assert!(pass.is_valid());
            // The scripts run without error, but leave false on top
            let fail = tx
                .eval_input(0, &spends(vec![op_codes::OP_0]), None)
                .unwrap();
            assert!(!fail.is_valid());
            // Two items on a version 1 stack fail the clean-stack check
            let unclean = tx
                .eval_input(0, &spends(vec![op_codes::OP_1, op_codes::OP_1]), None)
                .unwrap();
            assert!(!unclean.is_valid());
            // Stopped before the end: not checked, so not valid
            let stopped = tx
                .eval_input(0, &spends(vec![op_codes::OP_1]), Some(0))
                .unwrap();
            assert!(stopped.final_stack.is_none());
            assert!(!stopped.is_valid());
        }

        #[test]
        fn a_non_push_unlocking_script_is_rejected_as_in_validate() {
            let mut tx = signed(1, &[]);
            tx.inputs[0].unlock_script.append(op_codes::OP_NOP);
            assert!(tx.eval_input(0, &prev_out(), None).is_err());
            assert!(validate(&tx).is_err());
        }

        /// `OP_2 OP_EQUAL`, and a transaction whose input 1 pushes 2 and
        /// input 0 pushes 3
        fn two_inputs() -> (Tx, TxOut) {
            let prev_out = TxOut {
                satoshis: AMOUNT,
                lock_script: Script(vec![op_codes::OP_2, op_codes::OP_EQUAL]),
            };
            let mut tx = unsigned(1);
            tx.inputs[0].unlock_script = Script(vec![op_codes::OP_3]);
            tx.inputs.push(TxIn {
                prev_output: OutPoint {
                    hash: Hash256([9; 32]),
                    index: 1,
                },
                unlock_script: Script(vec![op_codes::OP_2]),
                sequence: 0xffffffff,
            });
            (tx, prev_out)
        }

        #[test]
        fn evaluates_the_input_it_is_given() {
            let (tx, prev_out) = two_inputs();
            let passes = |input| {
                let evaluation = tx.eval_input(input, &prev_out, None).unwrap();
                matches!(evaluation.final_stack, Some(Ok(())))
            };
            assert!(passes(1));
            assert!(!passes(0));
        }

        #[test]
        fn input_out_of_range_and_coinbase_are_errors() {
            let (tx, prev_out) = two_inputs();
            assert!(tx.eval_input(2, &prev_out, None).is_err());
            // Input 1 alone, whose script passes, spending the coinbase outpoint
            let mut coinbase = tx.clone();
            coinbase.inputs.remove(0);
            coinbase.inputs[0].prev_output = OutPoint {
                hash: COINBASE_OUTPOINT_HASH,
                index: COINBASE_OUTPOINT_INDEX,
            };
            assert!(coinbase.coinbase());
            assert!(coinbase.eval_input(0, &prev_out, None).is_err());
        }

        /// `<pk> OP_CHECKSIG` for `KEY`
        fn checksig_lock() -> Script {
            let mut lock = two_sig_lock();
            // <pk> is 34 bytes; keep the second `<pk> OP_CHECKSIG`
            lock.0.drain(..35);
            lock
        }

        /// `tx` with input `input` spending `lock`, signed with `sighash_type`
        fn sign_input(tx: &mut Tx, input: usize, lock: &Script, sighash_type: u8) {
            let digest = sighash(
                tx,
                input,
                &lock.0,
                AMOUNT,
                sighash_type,
                &mut SigHashCache::new(),
            )
            .unwrap();
            let sig = generate_signature(&KEY, &digest, sighash_type).unwrap();
            let mut unlock = Script::new();
            unlock.append_data(&sig);
            tx.inputs[input].unlock_script = unlock;
        }

        fn passes(tx: &Tx, input: usize, prev_out: &TxOut) -> bool {
            match tx.eval_input(input, prev_out, None) {
                Ok(evaluation) => matches!(evaluation.final_stack, Some(Ok(()))),
                Err(_) => false,
            }
        }

        fn spends(lock: Script) -> TxOut {
            TxOut {
                satoshis: AMOUNT,
                lock_script: lock,
            }
        }

        /// The checker hashes the input being evaluated: a SINGLE signature
        /// for input 1 commits to input 1's outpoint and output 1, so it
        /// fails when checked as input 0's (#337 review).
        #[test]
        fn a_signature_on_input_1_is_checked_against_input_1() {
            let (mut tx, _) = two_inputs();
            let prev_out = spends(checksig_lock());
            sign_input(&mut tx, 1, &prev_out.lock_script, SINGLE);
            assert!(passes(&tx, 1, &prev_out));
            // The same unlocking script on input 0 is not a signature for it
            tx.inputs[0].unlock_script = tx.inputs[1].unlock_script.clone();
            assert!(!passes(&tx, 0, &prev_out));
        }

        /// Policy requires SIGHASH_FORKID, as `Tx::validate` does: a valid
        /// legacy signature fails (#337 review).
        #[test]
        fn a_signature_without_forkid_is_rejected() {
            let mut tx = unsigned(1);
            let prev_out = spends(checksig_lock());
            sign_input(&mut tx, 0, &prev_out.lock_script, SIGHASH_ALL);
            assert!(!passes(&tx, 0, &prev_out));
            sign_input(&mut tx, 0, &prev_out.lock_script, ALL);
            assert!(passes(&tx, 0, &prev_out));
        }

        /// A version 2 transaction may have a non-push unlocking script once
        /// Chronicle is active; version 1 may not (#337 review).
        #[test]
        fn version_2_relaxes_the_push_only_rule() {
            let prev_out = spends(Script(vec![op_codes::OP_5, op_codes::OP_EQUAL]));
            let unlock = Script(vec![op_codes::OP_2, op_codes::OP_3, op_codes::OP_ADD]);
            for (version, ok) in [(1, false), (2, true)] {
                let mut tx = unsigned(version);
                tx.inputs[0].unlock_script = unlock.clone();
                assert_eq!(passes(&tx, 0, &prev_out), ok, "version {version}");
            }
        }

        /// The output spent was made after Chronicle, so a restored opcode
        /// runs (#337 review).
        #[test]
        fn a_restored_opcode_runs() {
            let tx = unsigned(1);
            let lock = Script(vec![
                op_codes::OP_2,
                op_codes::OP_2MUL,
                op_codes::OP_4,
                op_codes::OP_EQUAL,
            ]);
            assert!(passes(&tx, 0, &spends(lock)));
        }

        /// Policy rejects upgradable NOPs, as `Tx::validate` does (#337
        /// review).
        #[test]
        fn an_upgradable_nop_is_rejected() {
            let tx = unsigned(1);
            assert!(passes(&tx, 0, &spends(Script(vec![op_codes::OP_1]))));
            let lock = Script(vec![op_codes::OP_1, op_codes::OP_NOP1]);
            assert!(tx.eval_input(0, &spends(lock), None).is_err());
        }

        /// Policy mode limits a script to the node's default 500,000 bytes,
        /// as `Tx::validate` does (#327, #337 review).
        #[test]
        fn a_script_over_the_policy_size_limit_fails() {
            let tx = unsigned(1);
            // OP_1 <data> OP_DROP of `size` bytes: OP_PUSHDATA4 takes 5
            let lock = |size: usize| {
                let mut lock = Script(vec![op_codes::OP_1]);
                lock.append_data(&vec![7; size - 7]);
                lock.append(op_codes::OP_DROP);
                assert_eq!(lock.0.len(), size);
                spends(lock)
            };
            assert!(passes(&tx, 0, &lock(500_000)));
            let over = tx.eval_input(0, &lock(500_001), None);
            assert!(over.is_err(), "{over:?}");
        }
    }

    /// Before Chronicle, a version 2 transaction is held to LOW_S as version
    /// 1 is; after it, a high-S signature passes (#337 review).
    ///
    /// Two checks reject it, and either alone is enough: the interpreter's
    /// LOW_S check, and the checker's own, as `validate_with_context` gives
    /// it script version 1 before Chronicle, not the transaction's.
    #[test]
    fn a_high_s_signature_fails_before_chronicle_whatever_the_version() {
        use crate::chronicle::CHRONICLE_ACTIVATION_MAINNET;
        use crate::transaction::sighash::{sighash, SIGHASH_ALL, SIGHASH_FORKID};
        use k256::ecdsa::signature::hazmat::PrehashSigner;
        use k256::ecdsa::signature::SignatureEncoding;
        use k256::ecdsa::{Signature, SigningKey};

        let key = SigningKey::from_slice(&[41; 32]).unwrap();
        let pubkey = key.verifying_key().to_sec1_bytes().to_vec();
        let mut lock = Script::new();
        lock.append_data(&pubkey);
        lock.append(op_codes::OP_CHECKSIG);
        let outpoint = OutPoint {
            hash: Hash256([6; 32]),
            index: 0,
        };
        let mut utxos = LinkedHashMap::new();
        utxos.insert(
            outpoint.clone(),
            TxOut {
                satoshis: 100,
                lock_script: lock.clone(),
            },
        );
        let sighash_type = SIGHASH_ALL | SIGHASH_FORKID;
        let mut tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev_output: outpoint,
                unlock_script: Script::new(),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 90,
                lock_script: Script(vec![op_codes::OP_1]),
            }],
            lock_time: 0,
        };
        let digest = sighash(&tx, 0, &lock.0, 100, sighash_type, &mut SigHashCache::new()).unwrap();
        let low: Signature = key.sign_prehash(&digest.0).unwrap();
        let high = crate::test_util::flip_to_high_s(&low);

        let encode = |sig: Signature| {
            let mut der = sig.to_der().to_vec();
            der.push(sighash_type);
            der
        };
        let at = |tx: &Tx, height| {
            tx.validate_at_height(
                true,
                true,
                &utxos,
                &HashSet::new(),
                height,
                Network::BSV_Mainnet,
            )
        };
        let mut unlock = Script::new();
        unlock.append_data(&encode(high));
        tx.inputs[0].unlock_script = unlock;
        assert!(at(&tx, CHRONICLE_ACTIVATION_MAINNET).is_ok());
        assert!(at(&tx, CHRONICLE_ACTIVATION_MAINNET - 1).is_err());

        let mut unlock = Script::new();
        unlock.append_data(&encode(low));
        tx.inputs[0].unlock_script = unlock;
        assert!(at(&tx, CHRONICLE_ACTIVATION_MAINNET - 1).is_ok());
    }
}
