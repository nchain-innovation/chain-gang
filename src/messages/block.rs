use crate::messages::block_header::median_time_past;
use crate::messages::sigops::{
    max_block_sigops_before_genesis, p2sh_sigops, tx_legacy_sigops,
    MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS,
};
use crate::messages::{BlockHeader, OutPoint, Payload, Tx, TxOut, MAX_SATOSHIS};
use crate::network::Network;
use crate::script::{
    Script, SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_GRANULARITY, SEQUENCE_LOCKTIME_MASK,
    SEQUENCE_LOCKTIME_TYPE_FLAG,
};
use crate::util::{bounded_capacity, sha256d, var_int, ChainGangError, Hash256, Serializable};
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::io::{Read, Write};

/// Smallest coinbase scriptSig, in bytes, as the node's `CheckCoinbase`
pub const MIN_COINBASE_SCRIPTSIG_SIZE: usize = 2;

/// Largest coinbase scriptSig, in bytes (the node's `MAX_COINBASE_SCRIPTSIG_SIZE`)
pub const MAX_COINBASE_SCRIPTSIG_SIZE: usize = 100;

/// Largest transaction, in bytes, before Genesis (the node's
/// `MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS`)
pub const MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS: usize = 1_000_000;

/// Largest transaction, in bytes, from Genesis (the node's
/// `MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS`)
pub const MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS: usize = 1_000_000_000;

/// A lock time below this is a block height; from it, a Unix time (the
/// node's `LOCKTIME_THRESHOLD`)
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// The sequence number that makes an input ignore the lock time (the node's
/// `CTxIn::SEQUENCE_FINAL`)
const SEQUENCE_FINAL: u32 = 0xffff_ffff;

/// Blocks before a coinbase output can be spent, as the node's
/// `COINBASE_MATURITY`
pub const COINBASE_MATURITY: i32 = 100;

/// What the node's UTXO set records about a spent output beside the output
/// itself, for [`Block::validate_with_coins`]: where it was created
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Coin {
    /// The height of the block that created the output
    pub height: i32,
    /// Whether a coinbase created it. Such an output can be spent only
    /// [`COINBASE_MATURITY`] blocks later.
    pub coinbase: bool,
    /// The median time past of the block before the one that created the
    /// output, which a BIP68 time lock counts from (the node's
    /// `GetAncestor(height - 1)->GetMedianTimePast()`). Needed only for an
    /// input with a time lock, and only where `prev_headers` does not reach
    /// back to that block.
    pub median_time_past: Option<u32>,
}

impl Coin {
    /// A coin created at `height`, by a coinbase or not
    pub fn new(height: i32, coinbase: bool) -> Self {
        Coin {
            height,
            coinbase,
            median_time_past: None,
        }
    }

    /// Sets [`Coin::median_time_past`]
    pub fn with_median_time_past(mut self, median_time_past: u32) -> Self {
        self.median_time_past = Some(median_time_past);
        self
    }
}

fn bad(msg: impl Into<String>) -> ChainGangError {
    ChainGangError::BadData(msg.into())
}

/// Block of transactions
#[derive(Default, PartialEq, Eq, Hash, Clone)]
pub struct Block {
    /// Block header
    pub header: BlockHeader,
    /// Block transactions
    pub txns: Vec<Tx>,
}

impl Block {
    /// Returns a set of the inputs spent in this block
    pub fn inputs(&self) -> Result<HashSet<OutPoint>, ChainGangError> {
        let mut inputs = HashSet::new();
        for txn in self.txns.iter() {
            if !txn.coinbase() {
                for input in txn.inputs.iter() {
                    if inputs.contains(&input.prev_output) {
                        let msg = "Input double spent".to_string();
                        return Err(ChainGangError::BadData(msg));
                    }
                    inputs.insert(input.prev_output.clone());
                }
            }
        }
        Ok(inputs)
    }

    /// Returns a map of the new outputs generated from this block including those spent within the block
    pub fn outputs(&self) -> Result<LinkedHashMap<OutPoint, TxOut>, ChainGangError> {
        let mut outputs = LinkedHashMap::new();
        for txn in self.txns.iter() {
            let hash = txn.hash();
            for index in 0..txn.outputs.len() as u32 {
                outputs.insert(
                    OutPoint { hash, index },
                    txn.outputs[index as usize].clone(),
                );
            }
        }
        Ok(outputs)
    }

    /// Checks the block as the node's `ContextualCheckBlockHeader`,
    /// `CheckBlock`, `ContextualCheckBlock` and the parts of `ConnectBlock`
    /// that the supplied outputs allow:
    /// - the header's proof of work against the network's limit
    ///   ([`BlockHeader::check_proof_of_work`]);
    /// - the timestamp later than the median time past of `prev_headers`
    ///   (as [`BlockHeader::validate`]);
    /// - the version at least 2, 3 and 4 from the network's BIP34, BIP66 and
    ///   BIP65 heights ([`Network::bip34_height`] and so on), except at
    ///   height 0, which the node never checks;
    /// - the merkle root, and that no transactions were repeated without
    ///   changing it (CVE-2012-2459);
    /// - a coinbase first and only first, with a scriptSig of 2 to 100 bytes
    ///   and outputs in the money range;
    /// - each transaction's size against the era's consensus limit;
    /// - before Genesis, sigops: at most
    ///   [`MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS`](crate::messages::MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS)
    ///   per transaction and
    ///   [`MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS`](crate::messages::MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS)
    ///   per started megabyte of the block, counting P2SH redeem scripts from
    ///   the block after the network's [`Network::p2sh_height`];
    /// - every transaction final: a lock time below the height, or below
    ///   the cutoff time, or every input's sequence number final. From the
    ///   network's [`Network::csv_height`] the cutoff is the median time past
    ///   of `prev_headers` (BIP113), before it the block's timestamp;
    /// - from the BIP34 height, a coinbase scriptSig that starts with the
    ///   height, pushed as [`Script::append_num`] pushes it;
    /// - no outpoint spent twice in the block, no spend of an output created
    ///   later in the block, and no spend of this block's coinbase;
    /// - each other transaction against the supplied outputs, under consensus
    ///   rules: Genesis rules from the network's [`Network::genesis_height`],
    ///   and signatures with `SIGHASH_FORKID` from the block after its
    ///   [`Network::uahf_height`];
    /// - the coinbase paying no more than the subsidy plus the fees.
    ///
    /// `prev_headers` must be the headers before this block, in chain order,
    /// ending with its parent; the last 11 are used. Above height 0 it must
    /// hold at least `min(height, 11)` headers, as many as the chain has up
    /// to 11, or the block is rejected: with fewer, the median time past
    /// would be wrong. At height 0 there is no previous block: pass none, and
    /// the timestamp is not checked.
    ///
    /// `utxos` must hold every output the block spends, including those
    /// created earlier in the same block.
    ///
    /// The bracketed reject reason in an error is the node's. Errors from the
    /// transaction checks ([`Tx::validate`] and its variants) carry none.
    /// When a block has more than one fault the reason may differ from the
    /// node's: the spends within the block are checked before each
    /// transaction's own checks, where the node checks each transaction first
    /// (`CheckBlock`) and the spends later (`ConnectBlock`). Both reject.
    ///
    /// Not checked, because they need more than these arguments: that
    /// `bits` is the target the chain requires (difficulty adjustment), that
    /// `prev_hash` links to `prev_headers`, that the timestamp is not too far
    /// in the future (network time), the block size limit (node
    /// configuration), coinbase maturity for outputs from earlier blocks,
    /// and BIP68 relative lock times. Those last two need the height each
    /// spent output was created at: [`Block::validate_with_coins`] checks
    /// them.
    ///
    /// The rules are BSV's, so a BTC or BCH `network` is refused with
    /// `BadArgument`, here and in the other `validate` functions (#318).
    pub fn validate(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
    ) -> Result<(), ChainGangError> {
        self.validate_contextual(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            None,
        )
    }

    /// Validate with complete Chronicle UTXO metadata and configurable activation.
    /// Use this for mixed-era or historical outputs. The height-only
    /// [`Block::validate`] assumes post-Genesis outputs belong to the spending block's era.
    /// Genesis and FORKID follow the network's heights, as in [`Block::validate`].
    /// This selects script rules only; the partial-validation limitations on
    /// [`Block::validate`] still apply. Chronicle context supplies neither a
    /// previous-block MTP nor a stateful UTXO view.
    pub fn validate_with_chronicle_context(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: &crate::chronicle::ChronicleValidationContext<'_>,
    ) -> Result<(), ChainGangError> {
        // Before the context's height, so a BTC or BCH call gets the refusal
        network.require_bsv_rules("Block validation")?;
        check_context_height(height, context)?;
        self.validate_contextual(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            Some(context),
        )
    }

    /// Checks everything [`Block::validate`] checks except the proof of work
    ///
    /// For a block that is not mined yet, such as a template a miner builds:
    /// the node validates its own templates the same way (`CreateNewBlock`
    /// calls `TestBlockValidity` with the proof-of-work check off). A block
    /// received from a peer should go through [`Block::validate`].
    pub fn validate_unmined(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
    ) -> Result<(), ChainGangError> {
        self.validate_body(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            None,
            None,
        )
    }

    /// [`Block::validate_with_chronicle_context`] without the proof of work,
    /// for a block that is not mined yet (see [`Block::validate_unmined`])
    pub fn validate_unmined_with_chronicle_context(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: &crate::chronicle::ChronicleValidationContext<'_>,
    ) -> Result<(), ChainGangError> {
        // Before the context's height, so a BTC or BCH call gets the refusal
        network.require_bsv_rules("Block validation")?;
        check_context_height(height, context)?;
        self.validate_body(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            Some(context),
            None,
        )
    }

    /// Checks everything [`Block::validate`] checks, and coinbase maturity
    /// and BIP68 relative lock times, which need `coins`: where each spent
    /// output was created.
    ///
    /// `coins` must hold a [`Coin`] for every output the block spends from an
    /// earlier block; outputs created in the block itself have its height.
    /// Then, as the node's `ConnectBlock`:
    ///
    /// - a coinbase output may be spent only [`COINBASE_MATURITY`] blocks
    ///   after the block that created it
    ///   (`bad-txns-premature-spend-of-coinbase`);
    /// - from the network's [`Network::csv_height`] and before Genesis, the
    ///   sequence number of each input of a version 2 or later transaction is
    ///   a relative lock time (BIP68), unless its top bit is set, and the
    ///   block must meet them (`bad-txns-nonfinal`). A height lock of `n`
    ///   blocks is met from `n` blocks after the coin's; a time lock of `n`
    ///   units from `n * 512` seconds after the median time past of the block
    ///   before the coin's, measured against the median time past of
    ///   `prev_headers`. That earlier median time past comes from
    ///   `prev_headers` if they reach back to it, or else from
    ///   [`Coin::median_time_past`], and the block is rejected if neither has
    ///   it.
    ///
    /// `context` selects the script rules, as in
    /// [`Block::validate_with_chronicle_context`].
    #[allow(clippy::too_many_arguments)]
    pub fn validate_with_coins(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        coins: &HashMap<OutPoint, Coin>,
        context: Option<&crate::chronicle::ChronicleValidationContext<'_>>,
    ) -> Result<(), ChainGangError> {
        // Before the proof of work, so the refusal does not depend on the block
        network.require_bsv_rules("Block validation")?;
        self.header.check_proof_of_work(network)?;
        self.validate_unmined_with_coins(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            coins,
            context,
        )
    }

    /// [`Block::validate_with_coins`] without the proof of work, for a block
    /// that is not mined yet (see [`Block::validate_unmined`])
    #[allow(clippy::too_many_arguments)]
    pub fn validate_unmined_with_coins(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        coins: &HashMap<OutPoint, Coin>,
        context: Option<&crate::chronicle::ChronicleValidationContext<'_>>,
    ) -> Result<(), ChainGangError> {
        network.require_bsv_rules("Block validation")?;
        if let Some(context) = context {
            check_context_height(height, context)?;
        }
        self.validate_body(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            context,
            Some(coins),
        )
    }

    fn validate_contextual(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: Option<&crate::chronicle::ChronicleValidationContext<'_>>,
    ) -> Result<(), ChainGangError> {
        // Before the proof of work, so the refusal does not depend on the block
        network.require_bsv_rules("Block validation")?;
        self.header.check_proof_of_work(network)?;
        self.validate_body(
            height,
            network,
            prev_headers,
            utxos,
            pregenesis_outputs,
            context,
            None,
        )
    }

    /// Everything [`Block::validate`] checks except the proof of work, and
    /// with `coins`, coinbase maturity and BIP68
    #[allow(clippy::too_many_arguments)]
    fn validate_body(
        &self,
        height: i32,
        network: Network,
        prev_headers: &[BlockHeader],
        utxos: &LinkedHashMap<OutPoint, TxOut>,
        pregenesis_outputs: &HashSet<OutPoint>,
        context: Option<&crate::chronicle::ChronicleValidationContext<'_>>,
        coins: Option<&HashMap<OutPoint, Coin>>,
    ) -> Result<(), ChainGangError> {
        network.require_bsv_rules("Block validation")?;
        // The median time past needs the 11 headers before the block, or all
        // of them nearer the start of the chain.
        let needed = usize::try_from(height).unwrap_or(0).min(11);
        if prev_headers.len() < needed {
            return Err(bad(format!(
                "A block at height {height} needs the {needed} headers before it, got {}",
                prev_headers.len()
            )));
        }
        // The header in its chain, as the node's ContextualCheckBlockHeader,
        // which runs before CheckBlock
        let median = median_time_past(prev_headers);
        if let Some(median) = median {
            if self.header.timestamp <= median {
                return Err(bad(format!(
                    "Timestamp {} is not after the median time past {median} (time-too-old)",
                    self.header.timestamp
                )));
            }
        }
        // The node reads the version as signed.
        let version = self.header.version as i32;
        if height > 0
            && ((version < 2 && height >= network.bip34_height())
                || (version < 3 && height >= network.bip66_height())
                || (version < 4 && height >= network.bip65_height()))
        {
            return Err(bad(format!(
                "Version {version} is too old at height {height} (bad-version({:#010x}))",
                self.header.version
            )));
        }

        // In the node's order: the merkle root (zero for no transactions),
        // then the transaction count.
        let hashes: Vec<Hash256> = self.txns.iter().map(|tx| tx.hash()).collect();
        let (root, mutated) = merkle_root_and_mutation(&hashes);
        if root != self.header.merkle_root {
            return Err(bad("Bad merkle root (bad-txnmrklroot)"));
        }
        // CVE-2012-2459: repeated transactions that leave the root unchanged
        if mutated {
            return Err(bad("Duplicate transaction (bad-txns-duplicate)"));
        }
        if self.txns.is_empty() {
            return Err(bad("Txn count is zero (bad-cb-missing)"));
        }

        // The node sets SCRIPT_ENABLE_SIGHASH_FORKID from the previous
        // block's height (GetBlockScriptFlags(pindex->GetPrev()) tests
        // height >= uahfHeight), so FORKID is required from the block after
        // the fork height (#308).
        let require_sighash_forkid = network.uahf_height().is_some_and(|uahf| height > uahf);
        // Genesis follows the block's own height: the node's protocol era is
        // taken at the previous block's height + 1.
        let use_genesis_rules = network
            .genesis_height()
            .is_some_and(|genesis| height >= genesis);
        let max_tx_size = if use_genesis_rules {
            MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS
        } else {
            MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS
        };
        let check_size = |tx: &Tx| {
            if tx.size() > max_tx_size {
                return Err(bad(format!(
                    "Transaction of {} bytes exceeds {max_tx_size} (bad-txns-oversize)",
                    tx.size()
                )));
            }
            Ok(())
        };

        // The coinbase: first, and checked as the node's CheckCoinbase
        let coinbase = &self.txns[0];
        if !coinbase.coinbase() {
            return Err(bad("First transaction is not a coinbase (bad-cb-missing)"));
        }
        check_size(coinbase)?;
        let check_sigops = |sigops: u64| {
            if sigops > MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS {
                return Err(bad(format!(
                    "Transaction has {sigops} sigops, more than \
                     {MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS} (bad-txn-sigops)"
                )));
            }
            Ok(())
        };
        let coinbase_out = coinbase_value_out(coinbase)?;
        // Sigops are counted only before Genesis, after the output values as
        // in the node's CheckTransactionCommon.
        let mut legacy_sigops = Vec::with_capacity(self.txns.len());
        if !use_genesis_rules {
            legacy_sigops.push(tx_legacy_sigops(coinbase));
            check_sigops(legacy_sigops[0])?;
        }
        let script_len = coinbase.inputs[0].unlock_script.0.len();
        if !(MIN_COINBASE_SCRIPTSIG_SIZE..=MAX_COINBASE_SCRIPTSIG_SIZE).contains(&script_len) {
            return Err(bad(format!(
                "Coinbase scriptSig of {script_len} bytes (bad-cb-length)"
            )));
        }

        // The other transactions on their own, as the node's
        // CheckRegularTransaction in CheckBlock: not coinbases, within the
        // size limit, and no outpoint twice in one transaction.
        for txn in self.txns.iter().skip(1) {
            if txn.coinbase() {
                return Err(bad("A coinbase that is not first (bad-tx-coinbase)"));
            }
            check_size(txn)?;
            if !use_genesis_rules {
                let sigops = tx_legacy_sigops(txn);
                check_sigops(sigops)?;
                legacy_sigops.push(sigops);
            }
            let mut own = HashSet::with_capacity(txn.inputs.len());
            if !txn
                .inputs
                .iter()
                .all(|input| own.insert(&input.prev_output))
            {
                return Err(bad(
                    "Input spent twice in one transaction (bad-txns-inputs-duplicate)",
                ));
            }
        }

        // The block's sigops without P2SH, as the end of CheckBlock
        let max_block_sigops = max_block_sigops_before_genesis(self.size());
        let check_block_sigops = |sigops: u64| {
            if sigops > max_block_sigops {
                return Err(bad(format!(
                    "Block has {sigops} sigops, more than {max_block_sigops} (bad-blk-sigops)"
                )));
            }
            Ok(())
        };
        check_block_sigops(legacy_sigops.iter().sum())?;

        // ContextualCheckBlock: every transaction final, then the BIP34
        // height in the coinbase
        let lock_time_cutoff = if height >= network.csv_height() {
            median.unwrap_or(0)
        } else {
            self.header.timestamp
        };
        for txn in self.txns.iter() {
            if !is_final(txn, height, lock_time_cutoff) {
                return Err(bad(format!(
                    "Transaction with lock time {} is not final at height {height}, \
                     time {lock_time_cutoff} (bad-txns-nonfinal)",
                    txn.lock_time
                )));
            }
        }
        if height >= network.bip34_height() {
            let mut expected = Script::new();
            expected.append_num(height)?;
            if !coinbase.inputs[0].unlock_script.0.starts_with(&expected.0) {
                return Err(bad(format!(
                    "Coinbase does not start with the height {height} (bad-cb-height)"
                )));
            }
        }

        // Spends within the block, as ConnectBlock finds them: each outpoint
        // once, never from this block's coinbase or from a transaction later
        // in the block.
        let position: HashMap<&Hash256, usize> =
            hashes.iter().enumerate().map(|(i, h)| (h, i)).collect();
        let mut spent = HashSet::new();
        for (i, txn) in self.txns.iter().enumerate().skip(1) {
            for input in txn.inputs.iter() {
                let prev = &input.prev_output;
                if prev.hash == hashes[0] {
                    return Err(bad(
                        "Spends this block's coinbase (bad-txns-premature-spend-of-coinbase)",
                    ));
                }
                if position.get(&prev.hash).is_some_and(|&j| j >= i) {
                    return Err(bad("Spends an output created later in the block \
                         (bad-txns-inputs-missingorspent)"));
                }
                if !spent.insert(prev) {
                    return Err(bad("Input double spent (bad-txns-inputs-missingorspent)"));
                }
            }
        }

        // Chronicle is gated on the same height this function already uses for
        // the fork and Genesis rules. Without it, block validation applied
        // Chronicle rules to any version > 1 transaction whatever the height.
        // A negative height has no meaning on a chain, so treat it as 0, which
        // is pre-activation for all released-node defaults.
        let block_height = u64::try_from(height).unwrap_or(0);
        // The node takes its P2SH flag from the previous block's height
        // (GetBlockScriptFlags(pindex->GetPrev()) tests height >= p2shHeight),
        // so the first block that counts redeem-script sigops is the one after
        // p2shHeight.
        let p2sh_active = height > network.p2sh_height();
        let count_p2sh = !use_genesis_rules && p2sh_active;
        let mut block_sigops = legacy_sigops.first().copied().unwrap_or(0);
        let mut fees: i128 = 0;
        // ConnectBlock enforces BIP68 from the CSV height, and only before
        // Genesis (StandardNonFinalVerifyFlags), for the block's own era.
        let enforce_bip68 = height >= network.csv_height() && !use_genesis_rules;
        for (i, txn) in self.txns.iter().enumerate().skip(1) {
            // Where each spent output was created. ConnectBlock checks the
            // sequence locks first, before the sigops.
            let spent_coins = match coins {
                Some(coins) => {
                    let spent_coins = txn
                        .inputs
                        .iter()
                        .map(|input| spent_coin(&input.prev_output, height, &position, coins))
                        .collect::<Result<Vec<Coin>, _>>()?;
                    if enforce_bip68 && txn.version >= 2 {
                        check_sequence_locks(txn, &spent_coins, height, prev_headers, median)?;
                    }
                    Some(spent_coins)
                }
                None => None,
            };
            // ConnectBlock counts sigops again with P2SH redeem scripts,
            // before it runs the scripts. An input missing from utxos is
            // left to the transaction checks below to report.
            if !use_genesis_rules {
                let mut sigops = legacy_sigops[i];
                if count_p2sh {
                    for input in txn.inputs.iter() {
                        if let Some(spent) = utxos.get(&input.prev_output) {
                            sigops +=
                                p2sh_sigops(spent, &input.unlock_script.0).ok_or_else(|| {
                                    bad("Bad sigop count in a redeem script (bad-txn-sigops)")
                                })?;
                        }
                    }
                }
                check_sigops(sigops)?;
                block_sigops += sigops;
                check_block_sigops(block_sigops)?;
            }
            // CheckTxInputs, before the scripts
            for coin in spent_coins.iter().flatten() {
                if coin.coinbase && height - coin.height < COINBASE_MATURITY {
                    return Err(bad(format!(
                        "Spends a coinbase output from height {} at depth {} \
                         (bad-txns-premature-spend-of-coinbase)",
                        coin.height,
                        height - coin.height
                    )));
                }
            }
            // A block is held to consensus, not to the node's mempool policy.
            if let Some(context) = context {
                let context = crate::chronicle::ChronicleValidationContext {
                    p2sh_active,
                    ..*context
                };
                txn.validate_with_chronicle_context(
                    require_sighash_forkid,
                    use_genesis_rules,
                    utxos,
                    pregenesis_outputs,
                    &context,
                    true,
                )?;
            } else {
                txn.validate_at_height_consensus(
                    require_sighash_forkid,
                    use_genesis_rules,
                    utxos,
                    pregenesis_outputs,
                    block_height,
                    network,
                )?;
            }
            // The transaction checks above found every input in utxos.
            for input in txn.inputs.iter() {
                if let Some(out) = utxos.get(&input.prev_output) {
                    fees += i128::from(out.satoshis);
                }
            }
            for out in txn.outputs.iter() {
                fees -= i128::from(out.satoshis);
            }
        }

        let reward = i128::from(network.block_subsidy(height)) + fees;
        if coinbase_out > reward {
            return Err(bad(format!(
                "Coinbase pays {coinbase_out}, more than the subsidy and fees of {reward} \
                 (bad-cb-amount)"
            )));
        }

        Ok(())
    }

    /// Calculates the merkle root from the transactions
    ///
    /// A block with no transactions has the zero hash as its root, as in the
    /// node's `BlockMerkleRoot`.
    pub fn merkle_root(&self) -> Hash256 {
        let hashes: Vec<Hash256> = self.txns.iter().map(|tx| tx.hash()).collect();
        merkle_root_and_mutation(&hashes).0
    }
}

/// Whether `tx` may be in a block at `height`, as the node's `IsFinalTx`: a
/// lock time of 0, or below `height` (a height lock) or `cutoff` (a time
/// lock), or every input's sequence number final
pub(crate) fn is_final(tx: &Tx, height: i32, cutoff: u32) -> bool {
    if tx.lock_time == 0 {
        return true;
    }
    let limit = if tx.lock_time < LOCKTIME_THRESHOLD {
        i64::from(height)
    } else {
        i64::from(cutoff)
    };
    if i64::from(tx.lock_time) < limit {
        return true;
    }
    tx.inputs
        .iter()
        .all(|input| input.sequence == SEQUENCE_FINAL)
}

/// The coin `prev` spends: from `coins`, or for an output created earlier in
/// the block (in `position`), a non-coinbase coin at the block's height
fn spent_coin(
    prev: &OutPoint,
    height: i32,
    position: &HashMap<&Hash256, usize>,
    coins: &HashMap<OutPoint, Coin>,
) -> Result<Coin, ChainGangError> {
    if position.contains_key(&prev.hash) {
        return Ok(Coin::new(height, false));
    }
    let coin = coins.get(prev).copied().ok_or_else(|| {
        bad(format!(
            "No coin for {:?}:{}, so its maturity and sequence lock cannot be checked",
            prev.hash, prev.index
        ))
    })?;
    if coin.height > height {
        return Err(bad(format!(
            "A coin for {:?}:{} created at height {}, after the block's height {height}",
            prev.hash, prev.index, coin.height
        )));
    }
    // No block is below the genesis block, and a negative height would
    // overflow the depth and median time calculations
    if coin.height < 0 {
        return Err(bad(format!(
            "A coin for {:?}:{} created at negative height {}",
            prev.hash, prev.index, coin.height
        )));
    }
    Ok(coin)
}

/// The median time past a BIP68 time lock on `coin` counts from: that of
/// the block at `max(coin.height - 1, 0)`, as the node's
/// `CalculateSequenceLocks`. From `prev_headers`, which end at `height - 1`,
/// where they hold that block and enough before it, or else from the coin.
fn coin_median_time_past(
    coin: &Coin,
    height: i32,
    prev_headers: &[BlockHeader],
) -> Result<u32, ChainGangError> {
    let target = (coin.height - 1).max(0);
    let back = usize::try_from(height - 1 - target).unwrap_or(usize::MAX);
    if let Some(end) = prev_headers.len().checked_sub(back) {
        let needed = usize::try_from(target)
            .unwrap_or(0)
            .saturating_add(1)
            .min(11);
        if end >= needed {
            if let Some(mtp) = median_time_past(&prev_headers[..end]) {
                return Ok(mtp);
            }
        }
    }
    coin.median_time_past.ok_or_else(|| {
        bad(format!(
            "A time lock needs the median time past of block {target}, which \
             prev_headers do not reach: set Coin::median_time_past"
        ))
    })
}

/// BIP68, as the node's `SequenceLocks`: the latest height and time the
/// inputs' relative locks need must both be before the block, the time
/// measured against the median time past of `prev_headers`.
fn check_sequence_locks(
    txn: &Tx,
    spent_coins: &[Coin],
    height: i32,
    prev_headers: &[BlockHeader],
    median: Option<u32>,
) -> Result<(), ChainGangError> {
    // As nLockTime, the last height and time at which the transaction is
    // not yet valid
    let mut min_height: i64 = -1;
    let mut min_time: i64 = -1;
    for (input, coin) in txn.inputs.iter().zip(spent_coins) {
        let sequence = input.sequence;
        if sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
            continue;
        }
        let value = i64::from(sequence & SEQUENCE_LOCKTIME_MASK);
        if sequence & SEQUENCE_LOCKTIME_TYPE_FLAG != 0 {
            let coin_time = i64::from(coin_median_time_past(coin, height, prev_headers)?);
            min_time = min_time.max(coin_time + (value << SEQUENCE_LOCKTIME_GRANULARITY) - 1);
        } else {
            min_height = min_height.max(i64::from(coin.height) + value - 1);
        }
    }
    let block_time = i64::from(median.unwrap_or(0));
    if min_height >= i64::from(height) || min_time >= block_time {
        return Err(bad(format!(
            "Transaction's sequence locks need height {} and time {}, \
             the block is at {height} and {block_time} (bad-txns-nonfinal)",
            min_height + 1,
            min_time + 1
        )));
    }
    Ok(())
}

/// The Chronicle context must be for the block's own height
fn check_context_height(
    height: i32,
    context: &crate::chronicle::ChronicleValidationContext<'_>,
) -> Result<(), ChainGangError> {
    if u64::try_from(height).ok() != Some(context.block_height) {
        return Err(ChainGangError::BadArgument(
            "block height differs from Chronicle context".to_string(),
        ));
    }
    Ok(())
}

/// The coinbase's total output, with each output and the running total in
/// the money range, as the node's `CheckTransactionCommon`
fn coinbase_value_out(coinbase: &Tx) -> Result<i128, ChainGangError> {
    if coinbase.outputs.is_empty() {
        return Err(bad("Coinbase has no outputs (bad-txns-vout-empty)"));
    }
    let mut total: i128 = 0;
    for out in coinbase.outputs.iter() {
        if out.satoshis < 0 {
            return Err(bad("Coinbase output negative (bad-txns-vout-negative)"));
        }
        if out.satoshis > MAX_SATOSHIS {
            return Err(bad("Coinbase output too large (bad-txns-vout-toolarge)"));
        }
        total += i128::from(out.satoshis);
        if total > i128::from(MAX_SATOSHIS) {
            return Err(bad(
                "Coinbase output total too large (bad-txns-txouttotal-toolarge)",
            ));
        }
    }
    Ok(total)
}

/// The merkle root of `leaves`, and whether two identical hashes were paired
/// at any level, as the node's `BlockMerkleRoot` reports `mutated`. An odd
/// hash paired with itself is the tree's normal rule and is not a mutation.
/// No leaves give the zero hash.
fn merkle_root_and_mutation(leaves: &[Hash256]) -> (Hash256, bool) {
    fn next_level(row: &[Hash256], mutated: &mut bool) -> Vec<Hash256> {
        row.chunks(2)
            .map(|pair| {
                let (h1, h2) = match pair {
                    [h1, h2] => {
                        *mutated |= h1 == h2;
                        (h1, h2)
                    }
                    [h1] => (h1, h1),
                    _ => unreachable!("chunks(2) yields one or two hashes"),
                };
                let mut h = [0u8; 64];
                h[..32].copy_from_slice(&h1.0);
                h[32..].copy_from_slice(&h2.0);
                sha256d(&h)
            })
            .collect()
    }

    let mut mutated = false;
    match leaves {
        [] => (Hash256::default(), false),
        [root] => (*root, false),
        _ => {
            let mut row = next_level(leaves, &mut mutated);
            while row.len() > 1 {
                row = next_level(&row, &mut mutated);
            }
            (row[0], mutated)
        }
    }
}

impl Serializable<Block> for Block {
    fn read(reader: &mut dyn Read) -> Result<Block, ChainGangError> {
        let header = BlockHeader::read(reader)?;
        let txn_count = var_int::read(reader)?;
        let mut txns = Vec::with_capacity(bounded_capacity(txn_count));
        for _i in 0..txn_count {
            txns.push(Tx::read(reader)?);
        }
        Ok(Block { header, txns })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.header.write(writer)?;
        var_int::write(self.txns.len() as u64, writer)?;
        for txn in self.txns.iter() {
            txn.write(writer)?;
        }
        Ok(())
    }
}

impl serde::Serialize for Block {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::util::serde_bytes::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Block {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::util::serde_bytes::deserialize(deserializer)
    }
}

impl Payload<Block> for Block {
    fn size(&self) -> usize {
        let mut size = BlockHeader::SIZE;
        size += var_int::size(self.txns.len() as u64);
        for txn in self.txns.iter() {
            size += txn.size();
        }
        size
    }
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.txns.len() <= 3 {
            f.debug_struct("Block")
                .field("header", &self.header)
                .field("txns", &self.txns)
                .finish()
        } else {
            let txns = format!("[<{} transactions>]", self.txns.len());
            f.debug_struct("Block")
                .field("header", &self.header)
                .field("txns", &txns)
                .finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chronicle::CHRONICLE_ACTIVATION_MAINNET;
    use crate::messages::{COINBASE_OUTPOINT_HASH, COINBASE_OUTPOINT_INDEX};
    use crate::script::op_codes::{OP_2, OP_3, OP_5, OP_ADD, OP_EQUAL};

    /// A coinbase paying nothing, so the block passes the coinbase checks at
    /// any height
    fn coinbase() -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: COINBASE_OUTPOINT_HASH,
                    index: COINBASE_OUTPOINT_INDEX,
                },
                unlock_script: Script(vec![OP_2, OP_3]),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 0,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        }
    }

    /// Eleven headers before a test block, all with timestamp 0, so a block
    /// timestamped 1 or later is after their median time past
    fn prev() -> Vec<BlockHeader> {
        vec![BlockHeader::default(); 11]
    }

    /// A block containing `spend`, with the merkle root its contents imply,
    /// mined to regtest's proof-of-work limit
    fn block_containing(spend: Tx) -> Block {
        block_containing_at(spend, 0)
    }

    /// [`block_containing`] for a block at `height` on a network whose
    /// upgrades are active there: a BIP9 version, and from a nonzero height
    /// a coinbase that starts with the height (BIP34)
    fn block_containing_at(spend: Tx, height: i32) -> Block {
        let mut cb = coinbase();
        if height > 0 {
            let mut script = Script::new();
            script.append_num(height).unwrap();
            script.append(OP_2);
            cb.inputs[0].unlock_script = script;
        }
        let mut block = Block {
            header: BlockHeader {
                version: 0x2000_0000,
                prev_hash: Hash256([0; 32]),
                merkle_root: Hash256([0; 32]),
                timestamp: 1,
                bits: 0x207fffff,
                nonce: 0,
            },
            txns: vec![cb, spend],
        };
        block.header.merkle_root = block.merkle_root();
        // About half of all hashes meet regtest's limit; give up rather than
        // loop for ever if the check is broken.
        for _ in 0..1_000 {
            if block
                .header
                .check_proof_of_work(Network::BSV_Regtest)
                .is_ok()
            {
                return block;
            }
            block.header.nonce += 1;
        }
        panic!("no nonce in 1000 tries meets the target");
    }

    #[test]
    fn the_size_limits_are_the_nodes() {
        // consensus.h: MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS (1 MB) and
        // _AFTER_GENESIS (1 GB), decimal, and MAX_COINBASE_SCRIPTSIG_SIZE.
        assert_eq!(MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS, 1_000_000);
        assert_eq!(MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS, 1_000_000_000);
        assert_eq!(MIN_COINBASE_SCRIPTSIG_SIZE, 2);
        assert_eq!(MAX_COINBASE_SCRIPTSIG_SIZE, 100);
    }

    /// The coinbase is held to the same size limit as the other transactions.
    #[test]
    fn a_coinbase_over_1_mb_is_rejected_before_genesis() {
        let sized = |size: usize| {
            let mut cb = coinbase();
            cb.outputs[0].lock_script = Script(vec![0; size]);
            let overhead = cb.size() - size;
            cb.outputs[0].lock_script = Script(vec![0; size - overhead]);
            assert_eq!(cb.size(), size);
            let mut block = Block {
                header: BlockHeader {
                    timestamp: 1,
                    ..Default::default()
                },
                txns: vec![cb],
            };
            block.header.merkle_root = block.merkle_root();
            block
        };
        let none = HashSet::new();
        let utxos = LinkedHashMap::new();
        let height = 100_000;
        sized(1_000_000)
            .validate_unmined(height, Network::BSV_Mainnet, &prev(), &utxos, &none)
            .unwrap();
        let over = sized(1_000_001);
        let err = over
            .validate_unmined(height, Network::BSV_Mainnet, &prev(), &utxos, &none)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad-txns-oversize"), "{err}");
        // From regtest's default Genesis height, 10,000, the same coinbase is
        // fine; below it, regtest is held to 1 MB too (#308).
        let mut over = over;
        over.header.version = 4;
        let regtest = |height| {
            over.validate_unmined(height, Network::BSV_Regtest, &prev(), &utxos, &none)
                .map_err(|e| e.to_string())
        };
        regtest(10_000).unwrap();
        assert!(regtest(9_999).unwrap_err().contains("bad-txns-oversize"));
    }

    #[test]
    fn validate_gates_chronicle_on_the_block_height() {
        // The same version 2 spend the Tx-level test uses: its unlock script is
        // not push-only, which Chronicle permits and the earlier rules do not.
        let funding = Tx {
            version: 1,
            inputs: vec![],
            outputs: vec![TxOut {
                satoshis: 1_000,
                lock_script: Script(vec![OP_5, OP_EQUAL]),
            }],
            lock_time: 0,
        };
        let mut utxos = LinkedHashMap::new();
        utxos.insert(
            OutPoint {
                hash: funding.hash(),
                index: 0,
            },
            funding.outputs[0].clone(),
        );

        let spend = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev_output: OutPoint {
                    hash: funding.hash(),
                    index: 0,
                },
                unlock_script: Script(vec![OP_2, OP_3, OP_ADD]),
                sequence: 0xffffffff,
            }],
            outputs: vec![TxOut {
                satoshis: 900,
                lock_script: Script(vec![]),
            }],
            lock_time: 0,
        };
        let at = |height: i32| block_containing_at(spend.clone(), height);

        // A test cannot mine a header at mainnet difficulty, so this checks
        // everything but the proof of work, as a miner checks a template.
        assert!(
            at(CHRONICLE_ACTIVATION_MAINNET as i32)
                .validate_unmined(
                    CHRONICLE_ACTIVATION_MAINNET as i32,
                    Network::BSV_Mainnet,
                    &prev(),
                    &utxos,
                    &HashSet::new()
                )
                .is_ok(),
            "Chronicle rules should apply at the activation height"
        );
        assert!(
            at(CHRONICLE_ACTIVATION_MAINNET as i32 - 1)
                .validate_unmined(
                    CHRONICLE_ACTIVATION_MAINNET as i32 - 1,
                    Network::BSV_Mainnet,
                    &prev(),
                    &utxos,
                    &HashSet::new()
                )
                .is_err(),
            "the block below activation used to pass, because the height never \
             reached the Chronicle gate"
        );
    }
    #[test]
    fn explicit_context_reaches_block_inputs() {
        use crate::chronicle::ChronicleValidationContext;
        use crate::script::op_codes::*;
        use std::collections::HashMap;
        let point = OutPoint {
            hash: Hash256([7; 32]),
            index: 0,
        };
        let spend = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev_output: point.clone(),
                unlock_script: Script::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOut {
                satoshis: 1,
                lock_script: Script(vec![OP_1]),
            }],
            lock_time: 0,
        };
        let block = block_containing(spend);
        let mut unmined = block.clone();
        for _ in 0..1_000 {
            if unmined
                .header
                .check_proof_of_work(Network::BSV_Regtest)
                .is_err()
            {
                break;
            }
            unmined.header.nonce += 1;
        }
        let mut utxos = LinkedHashMap::new();
        utxos.insert(
            point.clone(),
            TxOut {
                satoshis: 1,
                lock_script: Script(vec![OP_1, OP_2MUL, OP_2, OP_EQUAL]),
            },
        );
        for (created, expected) in [(19_999, false), (20_000, true)] {
            let heights = HashMap::from([(point.clone(), created)]);
            let context = ChronicleValidationContext::new(20_000, 20_000, &heights, None);
            assert_eq!(
                block
                    .validate_with_chronicle_context(
                        20_000,
                        Network::BSV_Regtest,
                        &prev(),
                        &utxos,
                        &HashSet::new(),
                        &context
                    )
                    .is_ok(),
                expected
            );
            assert!(block
                .validate_with_chronicle_context(
                    20_001,
                    Network::BSV_Regtest,
                    &prev(),
                    &utxos,
                    &HashSet::new(),
                    &context
                )
                .unwrap_err()
                .to_string()
                .contains("block height differs"));
            // The unmined variant selects the same rules, and checks the
            // height, but not the proof of work.
            assert!(unmined
                .validate_with_chronicle_context(
                    20_000,
                    Network::BSV_Regtest,
                    &prev(),
                    &utxos,
                    &HashSet::new(),
                    &context
                )
                .unwrap_err()
                .to_string()
                .contains("high-hash"));
            assert_eq!(
                unmined
                    .validate_unmined_with_chronicle_context(
                        20_000,
                        Network::BSV_Regtest,
                        &prev(),
                        &utxos,
                        &HashSet::new(),
                        &context
                    )
                    .is_ok(),
                expected
            );
            assert!(unmined
                .validate_unmined_with_chronicle_context(
                    20_001,
                    Network::BSV_Regtest,
                    &prev(),
                    &utxos,
                    &HashSet::new(),
                    &context
                )
                .unwrap_err()
                .to_string()
                .contains("block height differs"));
        }
    }

    /// A block can hold a transaction that breaks the node's policy rules;
    /// only its mempool refuses one (#205).
    ///
    /// Each spend breaks a different rule: a clean stack, a minimal push, an
    /// empty multisig dummy. `Tx::validate`, the pre-broadcast check, rejects
    /// each for that rule, as the node's mempool would. Consensus accepts it,
    /// and so does `Block::validate`, which used to reject the whole block.
    #[test]
    fn validate_holds_a_block_to_consensus_not_policy() {
        use crate::script::op_codes::{OP_0, OP_1, OP_CHECKMULTISIG, OP_DROP};

        let cases: [(&str, Vec<u8>, Vec<u8>); 3] = [
            ("Clean stack violation", vec![OP_1], vec![OP_1]),
            ("Non-minimal push", vec![OP_DROP, OP_1], vec![1, 0x05]),
            ("NULLDUMMY", vec![OP_0, OP_0, OP_CHECKMULTISIG], vec![OP_1]),
        ];
        for (policy_reason, lock_script, unlock_script) in cases {
            let funding = Tx {
                version: 1,
                inputs: vec![],
                outputs: vec![TxOut {
                    satoshis: 1_000,
                    lock_script: Script(lock_script),
                }],
                lock_time: 0,
            };
            let outpoint = OutPoint {
                hash: funding.hash(),
                index: 0,
            };
            let mut utxos = LinkedHashMap::new();
            utxos.insert(outpoint.clone(), funding.outputs[0].clone());
            let spend = Tx {
                version: 1,
                inputs: vec![TxIn {
                    prev_output: outpoint,
                    unlock_script: Script(unlock_script),
                    sequence: 0xffffffff,
                }],
                outputs: vec![TxOut {
                    satoshis: 900,
                    lock_script: Script(vec![]),
                }],
                lock_time: 0,
            };
            let none = HashSet::new();

            match spend.validate(true, true, &utxos, &none) {
                Err(e) if e.to_string().contains(policy_reason) => {}
                other => panic!("Tx::validate should reject for {policy_reason:?}, got {other:?}"),
            }
            spend
                .validate_consensus(true, true, &utxos, &none)
                .unwrap_or_else(|e| panic!("{policy_reason}: consensus accepts it, got {e}"));
            block_containing(spend)
                .validate(1_000, Network::BSV_Regtest, &prev(), &utxos, &none)
                .unwrap_or_else(|e| panic!("{policy_reason}: the block is valid, got {e}"));
        }
    }

    use crate::messages::{OutPoint, TxIn, TxOut};
    use crate::script::Script;
    use crate::util::Hash256;
    use hex;
    use std::io::Cursor;

    /// Before Genesis a transaction may be at most 1 MB (`bad-txns-oversize`).
    /// A test cannot mine a mainnet header, so this checks the block body.
    #[test]
    fn a_transaction_over_1_mb_is_rejected_before_genesis() {
        use crate::script::op_codes::OP_1;
        let point = OutPoint {
            hash: Hash256([7; 32]),
            index: 0,
        };
        let mut utxos = LinkedHashMap::new();
        utxos.insert(
            point.clone(),
            TxOut {
                satoshis: 1_000,
                lock_script: Script(vec![OP_1]),
            },
        );
        let sized = |size: usize| {
            let mut tx = Tx {
                version: 1,
                inputs: vec![TxIn {
                    prev_output: point.clone(),
                    unlock_script: Script::new(),
                    sequence: 0xffffffff,
                }],
                outputs: vec![TxOut {
                    satoshis: 900,
                    lock_script: Script(vec![OP_1; size]),
                }],
                lock_time: 0,
            };
            // Shrink the script by the rest of the transaction's bytes.
            let overhead = tx.size() - size;
            tx.outputs[0].lock_script = Script(vec![OP_1; size - overhead]);
            assert_eq!(tx.size(), size);
            tx
        };
        let none = HashSet::new();
        let height = 100_000;
        let at_limit = block_containing_at(sized(MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS), height);
        at_limit
            .validate_unmined(height, Network::BSV_Mainnet, &prev(), &utxos, &none)
            .unwrap();
        let over =
            |height| block_containing_at(sized(MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS + 1), height);
        let err = over(height)
            .validate_unmined(height, Network::BSV_Mainnet, &prev(), &utxos, &none)
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad-txns-oversize"), "{err}");
        // From Genesis the same transaction is fine.
        over(crate::util::GENESIS_UPGRADE_HEIGHT_MAINNET)
            .validate_unmined(
                crate::util::GENESIS_UPGRADE_HEIGHT_MAINNET,
                Network::BSV_Mainnet,
                &prev(),
                &utxos,
                &none,
            )
            .unwrap();
    }

    /// Mainnet block 1, which spends nothing, is valid at height 1.
    #[test]
    fn mainnet_block_1_is_valid() {
        let b = hex::decode("010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e362990101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000").unwrap();
        let block = Block::read(&mut Cursor::new(&b)).unwrap();
        // Height 1 needs its one previous header, the genesis block's.
        let genesis = [Network::BSV_Mainnet.genesis_block().header];
        block
            .validate(
                1,
                Network::BSV_Mainnet,
                &genesis,
                &LinkedHashMap::new(),
                &HashSet::new(),
            )
            .unwrap();
        // One satoshi more in the coinbase is too much.
        let mut rich = block.clone();
        rich.txns[0].outputs[0].satoshis += 1;
        rich.header.merkle_root = rich.merkle_root();
        let err = rich
            .validate_unmined(
                1,
                Network::BSV_Mainnet,
                &genesis,
                &LinkedHashMap::new(),
                &HashSet::new(),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("bad-cb-amount"), "{err}");
    }

    #[test]
    fn read_bytes() {
        let b = hex::decode("010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd610101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d010bffffffff0100f2052a010000004341047211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6c89064984f03385237d92167c13e236446b417ab79a0fcae412ae3316b77ac00000000").unwrap();
        let block = Block::read(&mut Cursor::new(&b)).unwrap();
        assert!(
            block
                == Block {
                    header: BlockHeader {
                        version: 1,
                        prev_hash: Hash256::decode(
                            "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048",
                        )
                        .unwrap(),
                        merkle_root: Hash256::decode(
                            "9b0fc92260312ce44e74ef369f5c66bbb85848f2eddd5a7a1cde251e54ccfdd5",
                        )
                        .unwrap(),
                        timestamp: 1231469744,
                        bits: 486604799,
                        nonce: 1639830024,
                    },
                    txns: vec![Tx {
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
                                65, 4, 114, 17, 168, 36, 245, 91, 80, 82, 40, 228, 195, 213, 25,
                                76, 31, 207, 170, 21, 164, 86, 171, 223, 55, 249, 185, 217, 122,
                                64, 64, 175, 192, 115, 222, 230, 200, 144, 100, 152, 79, 3, 56, 82,
                                55, 217, 33, 103, 193, 62, 35, 100, 70, 180, 23, 171, 121, 160,
                                252, 174, 65, 42, 227, 49, 107, 119, 172,
                            ]),
                        }],
                        lock_time: 0,
                    }],
                }
        );
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let block = Block {
            header: BlockHeader {
                version: 77,
                prev_hash: Hash256::decode(
                    "abcdabcdabcdabcd1234123412341234abcdabcdabcdabcd1234123412341234",
                )
                .unwrap(),
                merkle_root: Hash256::decode(
                    "1234567809876543123456780987654312345678098765431234567809876543",
                )
                .unwrap(),
                timestamp: 7,
                bits: 8,
                nonce: 9,
            },
            txns: vec![Tx {
                version: 7,
                inputs: vec![TxIn {
                    prev_output: OutPoint {
                        hash: Hash256([7; 32]),
                        index: 3,
                    },
                    unlock_script: Script(vec![9, 8, 7]),
                    sequence: 42,
                }],
                outputs: vec![TxOut {
                    satoshis: 23,
                    lock_script: Script(vec![1, 2, 3, 4, 5]),
                }],
                lock_time: 4,
            }],
        };
        block.write(&mut v).unwrap();
        assert!(v.len() == block.size());
        assert!(Block::read(&mut Cursor::new(&v)).unwrap() == block);
    }

    #[test]
    fn serde_bytes_match_serializable() {
        let wire = hex::decode("010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd610101000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d010bffffffff0100f2052a010000004341047211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6c89064984f03385237d92167c13e236446b417ab79a0fcae412ae3316b77ac00000000").unwrap();
        let block = Block::read(&mut Cursor::new(&wire)).unwrap();

        // The serde representation is exactly the raw wire-format bytes.
        let json = serde_json::to_string(&block).unwrap();
        let encoded: Vec<u8> = serde_json::from_str(&json).unwrap();
        assert_eq!(encoded, wire);

        // ... and it round-trips back to an identical Block.
        let decoded: Block = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, block);
    }
}
