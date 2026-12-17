//! BEEF (BRC-62), its version 2 with txid-only entries (BRC-96), and Atomic
//! BEEF (BRC-95): transactions with the merkle paths and ancestors needed
//! to verify them by SPV

use crate::chronicle::{activation_height, ChronicleValidationContext};
use crate::messages::{is_final, money_range, total_output_value, OutPoint, Tx};
use crate::network::Network;
use crate::spv::MerklePath;
use crate::util::{var_int, ChainGangError, Hash256, Serializable};
use linked_hash_map::LinkedHashMap;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};

/// BEEF version 1, `0100BEEF`
pub const BEEF_V1: u32 = 0xEFBE_0001;
/// BEEF version 2, `0200BEEF`
pub const BEEF_V2: u32 = 0xEFBE_0002;
/// The prefix of Atomic BEEF, `01010101`
pub const ATOMIC_BEEF_PREFIX: u32 = 0x0101_0101;

/// Blocks before a coinbase output can be spent (the node's
/// `COINBASE_MATURITY`)
const COINBASE_MATURITY: u64 = 100;

fn bad(msg: impl Into<String>) -> ChainGangError {
    ChainGangError::BadData(msg.into())
}

/// Checks merkle roots against headers the caller trusts, as `@bsv/sdk`'s
/// `ChainTracker`. A closure `Fn(&Hash256, u64) -> bool` is one.
///
/// It is synchronous, and has no way to say it could not reach its headers:
/// `false` then fails the BEEF as if the root were wrong (fail-closed). A
/// caller with an async header store fetches the headers it needs first.
pub trait ChainTracker {
    /// Whether the block at `height` in the longest chain has `root` as its
    /// merkle root
    fn is_valid_root_for_height(&self, root: &Hash256, height: u64) -> bool;
}

impl<F: Fn(&Hash256, u64) -> bool> ChainTracker for F {
    fn is_valid_root_for_height(&self, root: &Hash256, height: u64) -> bool {
        self(root, height)
    }
}

/// What [`Beef::verify_with`] checks beyond the merkle paths
///
/// More options may be added, so outside this crate it is built from
/// [`VerifyOptions::default`] and its `with_` methods, or by setting fields
/// on a default value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// Run each unmined transaction's scripts against its parents' outputs.
    /// `true` by default. Amounts are checked either way.
    pub verify_scripts: bool,
    /// Accept txid-only entries (BRC-96) as valid without a proof, as
    /// `@bsv/sdk`'s `allowTxidOnly`. `false` by default: a BEEF that leans
    /// on one is not anchored to a block by anything in it.
    pub allow_txid_only: bool,
    /// The network whose Genesis and Chronicle heights give each parent's
    /// era, from the height of the block its BUMP is in. Mainnet by default.
    pub network: Network,
    /// The height of the chain tip the caller trusts. Each unmined
    /// transaction's lock time and coinbase maturity are checked as if it
    /// were mined in the block after it, and every BUMP must be at or below
    /// it. `None` by default, which takes the block after the highest BUMP,
    /// and at least the network's Chronicle height: a height that can lag
    /// the real tip, so a height lock the tip has passed may be refused.
    ///
    /// Scripts are run under Chronicle rules either way, so on a chain
    /// still below its Chronicle height (regtest, STN) they are checked as
    /// they will be once it activates.
    pub tip_height: Option<u64>,
    /// The median time past of that tip, which a time-based `nLockTime`
    /// must be below, as the node's mempool checks it. `None` by default,
    /// and then an unmined transaction with a time-based lock that is not
    /// final by its sequence numbers is an error.
    pub median_time_past: Option<u32>,
}

impl VerifyOptions {
    /// Sets [`VerifyOptions::verify_scripts`]
    pub fn with_verify_scripts(mut self, verify_scripts: bool) -> Self {
        self.verify_scripts = verify_scripts;
        self
    }

    /// Sets [`VerifyOptions::allow_txid_only`]
    pub fn with_allow_txid_only(mut self, allow_txid_only: bool) -> Self {
        self.allow_txid_only = allow_txid_only;
        self
    }

    /// Sets [`VerifyOptions::network`]
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Sets [`VerifyOptions::tip_height`]
    pub fn with_tip_height(mut self, tip_height: Option<u64>) -> Self {
        self.tip_height = tip_height;
        self
    }

    /// Sets [`VerifyOptions::median_time_past`]
    pub fn with_median_time_past(mut self, median_time_past: Option<u32>) -> Self {
        self.median_time_past = median_time_past;
        self
    }
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            verify_scripts: true,
            allow_txid_only: false,
            network: Network::BSV_Mainnet,
            tip_height: None,
            median_time_past: None,
        }
    }
}

/// One transaction of a BEEF
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BeefTx {
    /// A transaction, with the index of the BUMP that proves it if it is
    /// mined
    Raw {
        /// The transaction
        tx: Tx,
        /// The index in [`Beef::bumps`] of its merkle path, if it has one
        bump_index: Option<usize>,
    },
    /// A transaction both parties already have, by its txid alone (version
    /// 2 only). BRC-96 takes it to be valid.
    TxidOnly(Hash256),
}

impl BeefTx {
    /// The txid
    pub fn txid(&self) -> Hash256 {
        match self {
            BeefTx::Raw { tx, .. } => tx.hash(),
            BeefTx::TxidOnly(txid) => *txid,
        }
    }
}

/// A BEEF: merkle paths, then transactions, parents before children
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beef {
    /// [`BEEF_V1`] or [`BEEF_V2`]
    pub version: u32,
    /// The merkle paths of the mined transactions
    pub bumps: Vec<MerklePath>,
    /// The transactions, parents first
    pub txs: Vec<BeefTx>,
    /// For Atomic BEEF, the txid of the transaction it is about
    pub atomic_txid: Option<Hash256>,
}

impl Beef {
    /// Checks what parsing a BEEF requires: a known version, txid-only
    /// entries only in version 2, each BUMP index in range and each such
    /// transaction at level 0 of its BUMP, and no txid twice
    pub fn check(&self) -> Result<(), ChainGangError> {
        if self.version != BEEF_V1 && self.version != BEEF_V2 {
            return Err(bad(format!("BEEF version {:#010x}", self.version)));
        }
        let mut seen = HashSet::with_capacity(self.txs.len());
        // Each BUMP's level-0 hashes, built when first needed
        let mut level0: HashMap<usize, HashSet<Hash256>> = HashMap::new();
        for entry in self.txs.iter() {
            let txid = entry.txid();
            if !seen.insert(txid) {
                return Err(bad(format!("{} is in the BEEF twice", txid.encode())));
            }
            match entry {
                BeefTx::TxidOnly(_) if self.version == BEEF_V1 => {
                    return Err(bad("A txid-only entry needs BEEF version 2"));
                }
                BeefTx::Raw {
                    bump_index: Some(i),
                    ..
                } => {
                    let bump = self.bumps.get(*i).ok_or_else(|| {
                        bad(format!("BUMP index {i} of {} BUMPs", self.bumps.len()))
                    })?;
                    let hashes = level0.entry(*i).or_insert_with(|| {
                        bump.path
                            .first()
                            .into_iter()
                            .flatten()
                            .filter_map(|l| l.hash)
                            .collect()
                    });
                    if !hashes.contains(&txid) {
                        return Err(bad(format!(
                            "{} is not in its BUMP at index {i}",
                            txid.encode()
                        )));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// [`Beef::verify_with`], with [`VerifyOptions`]' defaults but for
    /// `verify_scripts`: txid-only entries are rejected, and eras follow
    /// mainnet's heights
    pub fn verify<C: ChainTracker + ?Sized>(
        &self,
        chain: &C,
        verify_scripts: bool,
    ) -> Result<(), ChainGangError> {
        self.verify_with(
            chain,
            &VerifyOptions::default().with_verify_scripts(verify_scripts),
        )
    }

    /// Verifies the BEEF by SPV, as BRC-62 describes:
    ///
    /// - it has at least one transaction;
    /// - every BUMP in it gives a root that `chain` confirms for the BUMP's
    ///   block height, whether or not a transaction uses it, as `@bsv/sdk`
    ///   checks them, and each mined transaction is in its BUMP;
    /// - each other transaction has inputs, and spends only outputs of
    ///   transactions before it in the BEEF, so every one rests on mined
    ///   transactions;
    /// - each other transaction's outputs are in range and total no more
    ///   than the outputs it spends, as the node checks amounts, whatever
    ///   `verify_scripts` says. A transaction spending a txid-only entry
    ///   has amounts that cannot be known, and is checked only with
    ///   `verify_scripts`, which then refuses it (below);
    /// - a txid-only entry is an error unless `allow_txid_only` is set, as
    ///   in `@bsv/sdk`. With it, the entry is taken as valid (BRC-96);
    /// - with `verify_scripts`, each other transaction's inputs and scripts
    ///   are valid against those outputs, in policy mode with FORKID and
    ///   Genesis rules for a transaction mined now. Each parent output's era
    ///   comes from the height of its BUMP on `network`: pre-Genesis below
    ///   the Genesis height, pre-Chronicle below the Chronicle height. An
    ///   unmined parent's outputs are taken to be current. A transaction
    ///   spending a txid-only entry cannot be checked so, and is an error;
    /// - each other transaction could be mined in the next block: its
    ///   `nLockTime` is final there by the node's `IsFinalTx` (see
    ///   [`VerifyOptions::tip_height`] and
    ///   [`VerifyOptions::median_time_past`]), and any coinbase it spends is
    ///   at least 100 blocks deep. This is stricter than the node, which
    ///   after Genesis keeps a valid non-final transaction in its non-final
    ///   pool and mines it once it is final: a time-locked refund or
    ///   channel update is refused here until it is final. After Genesis
    ///   the node does not apply BIP68 sequence locks, so neither does this;
    /// - no two transactions in the BEEF spend the same output, since at
    ///   most one of them could be mined;
    /// - for Atomic BEEF, the subject transaction is in it and every other
    ///   transaction is one of its ancestors.
    ///
    /// Parents must come before their children, as BRC-62 requires.
    /// `@bsv/sdk` sorts a BEEF before verifying it; this refuses one out of
    /// order.
    ///
    /// Nothing here shows that an output has not already been spent on the
    /// chain.
    pub fn verify_with<C: ChainTracker + ?Sized>(
        &self,
        chain: &C,
        options: &VerifyOptions,
    ) -> Result<(), ChainGangError> {
        self.check()?;
        if self.txs.is_empty() {
            return Err(bad("A BEEF with no transactions proves nothing"));
        }
        let chronicle_height = activation_height(options.network).ok_or_else(|| {
            ChainGangError::BadArgument(format!(
                "{:?} has no Chronicle height to verify a BEEF against",
                options.network
            ))
        })?;
        let genesis_height = options
            .network
            .genesis_height()
            .map_or(0, |h| u64::try_from(h).unwrap_or(0));
        // Every BUMP's root, checked with the chain before anything relies
        // on its height, whether or not a transaction uses it: an unchecked
        // BUMP could otherwise raise the spend height below
        for (i, bump) in self.bumps.iter().enumerate() {
            let root = bump.root()?;
            if !chain.is_valid_root_for_height(&root, bump.block_height) {
                return Err(bad(format!(
                    "BUMP {i} root {} is not the merkle root at height {}",
                    root.encode(),
                    bump.block_height
                )));
            }
        }
        let highest_bump = self.bumps.iter().map(|b| b.block_height).max();
        // A transaction mined now: in the block after the tip. With no tip
        // given, after every BUMP and at least the Chronicle height.
        let spend_height = match options.tip_height {
            Some(tip) => {
                if let Some(highest) = highest_bump.filter(|h| *h > tip) {
                    return Err(ChainGangError::BadArgument(format!(
                        "A BUMP is at height {highest}, above the tip height {tip}"
                    )));
                }
                tip.saturating_add(1)
            }
            None => highest_bump
                .map_or(0, |h| h.saturating_add(1))
                .max(chronicle_height),
        };
        // Scripts run under Chronicle rules, so their context is at least
        // its height
        let script_height = spend_height.max(chronicle_height);
        // Every output a transaction in the BEEF spends, so a second spend
        // of one is found
        let mut spent: HashSet<OutPoint> = HashSet::new();
        // Each transaction before this one, with its block height if mined
        let mut known: HashMap<Hash256, Option<(&Tx, u64)>> =
            HashMap::with_capacity(self.txs.len());
        for entry in self.txs.iter() {
            let txid = entry.txid();
            if let BeefTx::Raw { tx, .. } = entry {
                // A coinbase spends no output
                if !tx.coinbase() {
                    for input in tx.inputs.iter() {
                        if !spent.insert(input.prev_output.clone()) {
                            return Err(bad(format!(
                                "{} spends {}:{}, which another transaction in the BEEF spends",
                                txid.encode(),
                                input.prev_output.hash.encode(),
                                input.prev_output.index
                            )));
                        }
                    }
                }
            }
            match entry {
                BeefTx::TxidOnly(_) => {
                    if !options.allow_txid_only {
                        return Err(bad(format!(
                            "{} is txid-only, so nothing in the BEEF proves it (allow_txid_only)",
                            txid.encode()
                        )));
                    }
                    known.insert(txid, None);
                }
                BeefTx::Raw {
                    tx,
                    bump_index: Some(i),
                } => {
                    // check() found the transaction in its BUMP, whose root
                    // the chain confirmed above
                    known.insert(txid, Some((tx, self.bumps[*i].block_height)));
                }
                BeefTx::Raw {
                    tx,
                    bump_index: None,
                } => {
                    if tx.inputs.is_empty() {
                        return Err(bad(format!(
                            "{} has no inputs and no BUMP, so nothing proves it",
                            txid.encode()
                        )));
                    }
                    check_final(tx, &txid, spend_height, options.median_time_past)?;
                    let mut utxos = LinkedHashMap::new();
                    let mut heights = HashMap::new();
                    let mut pregenesis = HashSet::new();
                    let mut checkable = true;
                    let mut value_in = 0i64;
                    for input in tx.inputs.iter() {
                        let prev = &input.prev_output;
                        let parent = known.get(&prev.hash).ok_or_else(|| {
                            bad(format!(
                                "{} spends {}, which is not before it in the BEEF",
                                txid.encode(),
                                prev.hash.encode()
                            ))
                        })?;
                        match parent {
                            Some((parent, height)) => {
                                let out =
                                    parent.outputs.get(prev.index as usize).ok_or_else(|| {
                                        bad(format!(
                                            "{} spends output {} of {}, which has {}",
                                            txid.encode(),
                                            prev.index,
                                            prev.hash.encode(),
                                            parent.outputs.len()
                                        ))
                                    })?;
                                if parent.coinbase()
                                    && spend_height.saturating_sub(*height) < COINBASE_MATURITY
                                {
                                    return Err(bad(format!(
                                        "{} spends coinbase {} from height {height} at height {spend_height}, before it matures (bad-txns-premature-spend-of-coinbase)",
                                        txid.encode(),
                                        prev.hash.encode()
                                    )));
                                }
                                if !money_range(out.satoshis) {
                                    return Err(bad(format!(
                                        "{} spends an output of {} out of range (bad-txns-inputvalues-outofrange)",
                                        txid.encode(),
                                        prev.hash.encode()
                                    )));
                                }
                                value_in = match value_in.checked_add(out.satoshis) {
                                    Some(sum) if money_range(sum) => sum,
                                    _ => {
                                        return Err(bad(format!(
                                            "{} spends more than the most satoshis there are (bad-txns-inputvalues-outofrange)",
                                            txid.encode()
                                        )))
                                    }
                                };
                                utxos.insert(prev.clone(), out.clone());
                                heights.insert(prev.clone(), *height);
                                if *height < genesis_height {
                                    pregenesis.insert(prev.clone());
                                }
                            }
                            None => checkable = false,
                        }
                    }
                    // The amounts, as the node checks them, with or without
                    // the scripts. A txid-only parent's are not known.
                    let value_out = total_output_value(&tx.outputs)?;
                    if checkable && value_out > value_in {
                        return Err(bad(format!(
                            "{} spends {value_in} satoshis into outputs of {value_out} (bad-txns-in-belowout)",
                            txid.encode()
                        )));
                    }
                    if options.verify_scripts {
                        if !checkable {
                            return Err(bad(format!(
                                "{} spends a txid-only transaction, so its scripts cannot be checked",
                                txid.encode()
                            )));
                        }
                        let context = ChronicleValidationContext::new(
                            script_height,
                            chronicle_height,
                            &heights,
                            None,
                        );
                        tx.validate_with_chronicle_context(
                            true,
                            true,
                            &utxos,
                            &pregenesis,
                            &context,
                            false,
                        )?;
                    }
                    // Its outputs are current, as a transaction mined now
                    known.insert(txid, Some((tx, spend_height)));
                }
            }
        }
        if let Some(subject) = self.atomic_txid {
            self.check_atomic(&subject)?;
        }
        Ok(())
    }

    /// Atomic BEEF: the subject is present and everything else is its
    /// ancestor
    fn check_atomic(&self, subject: &Hash256) -> Result<(), ChainGangError> {
        let by_txid: HashMap<Hash256, &BeefTx> = self.txs.iter().map(|e| (e.txid(), e)).collect();
        if !by_txid.contains_key(subject) {
            return Err(bad(format!(
                "The Atomic BEEF subject {} is not in it",
                subject.encode()
            )));
        }
        let mut ancestors = HashSet::from([*subject]);
        let mut stack = vec![*subject];
        // Through mined transactions too: a mined parent's own parents are
        // ancestors of the subject, though SPV does not need them
        while let Some(txid) = stack.pop() {
            if let Some(BeefTx::Raw { tx, .. }) = by_txid.get(&txid) {
                for input in tx.inputs.iter() {
                    if ancestors.insert(input.prev_output.hash) {
                        stack.push(input.prev_output.hash);
                    }
                }
            }
        }
        if let Some(other) = self.txs.iter().find(|e| !ancestors.contains(&e.txid())) {
            return Err(bad(format!(
                "{} is in the Atomic BEEF but is not an ancestor of {}",
                other.txid().encode(),
                subject.encode()
            )));
        }
        Ok(())
    }

    /// The last transaction: the one a BEEF is usually about
    pub fn last_txid(&self) -> Option<Hash256> {
        self.txs.last().map(BeefTx::txid)
    }

    /// Decodes a BEEF, Atomic or not, from hex
    pub fn from_hex(s: &str) -> Result<Beef, ChainGangError> {
        let bytes = hex::decode(s).map_err(|e| bad(e.to_string()))?;
        let mut reader = &bytes[..];
        let beef = Beef::read(&mut reader)?;
        if !reader.is_empty() {
            return Err(bad(format!("{} bytes after the BEEF", reader.len())));
        }
        Ok(beef)
    }

    /// Encodes the BEEF as hex. An error if a BUMP in it cannot be written
    /// (see [`MerklePath::to_hex`]).
    pub fn to_hex(&self) -> Result<String, ChainGangError> {
        for (i, bump) in self.bumps.iter().enumerate() {
            bump.root()
                .map_err(|e| bad(format!("BUMP {i} cannot be written: {e}")))?;
        }
        let mut bytes = Vec::new();
        self.write(&mut bytes)?;
        Ok(hex::encode(bytes))
    }
}

/// An unmined transaction must be final in the block at `height` by the
/// node's `IsFinalTx`: a height lock against `height`, a time lock against
/// the tip's median time past. The node's mempool would instead keep a
/// valid non-final transaction in its non-final pool (see
/// [`Beef::verify_with`]).
fn check_final(
    tx: &Tx,
    txid: &Hash256,
    height: u64,
    median_time_past: Option<u32>,
) -> Result<(), ChainGangError> {
    let height = i32::try_from(height).unwrap_or(i32::MAX);
    let time_lock = tx.lock_time >= LOCKTIME_THRESHOLD;
    // With no time given, a time lock is final only by its sequence numbers
    let cutoff = median_time_past.unwrap_or(0);
    if is_final(tx, height, cutoff) {
        return Ok(());
    }
    Err(bad(if time_lock && median_time_past.is_none() {
        format!(
            "{} has time lock {} and non-final inputs; give median_time_past to check it",
            txid.encode(),
            tx.lock_time
        )
    } else {
        format!(
            "{} is not final in block {height}: lock time {} (bad-txns-nonfinal)",
            txid.encode(),
            tx.lock_time
        )
    }))
}

/// `nLockTime` values from this up are times; below it, heights (the node's
/// `LOCKTIME_THRESHOLD`)
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

fn read_u32(reader: &mut dyn Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_index(reader: &mut dyn Read) -> Result<usize, ChainGangError> {
    let i = var_int::read(reader)?;
    usize::try_from(i).map_err(|_| bad(format!("BUMP index {i}")))
}

impl Serializable<Beef> for Beef {
    /// Reads a BEEF, Atomic or not, and checks it as [`Beef::check`] does.
    ///
    /// Nothing limits a BEEF's size but the input, and reading can take
    /// many times the input's size (see [`MerklePath::read`]): a caller
    /// reading BEEFs from others should cap the input it accepts.
    fn read(reader: &mut dyn Read) -> Result<Beef, ChainGangError> {
        let mut version = read_u32(reader)?;
        let atomic_txid = if version == ATOMIC_BEEF_PREFIX {
            let txid = Hash256::read(reader)?;
            version = read_u32(reader)?;
            Some(txid)
        } else {
            None
        };
        if version != BEEF_V1 && version != BEEF_V2 {
            return Err(bad(format!("BEEF version {version:#010x}")));
        }
        let n_bumps = var_int::read(reader)?;
        let mut bumps = Vec::with_capacity(n_bumps.min(64) as usize);
        for _ in 0..n_bumps {
            bumps.push(MerklePath::read(reader)?);
        }
        let n_txs = var_int::read(reader)?;
        let mut txs = Vec::with_capacity(n_txs.min(1024) as usize);
        let mut byte = [0u8; 1];
        for _ in 0..n_txs {
            if version == BEEF_V1 {
                let tx = Tx::read(reader)?;
                reader.read_exact(&mut byte)?;
                let bump_index = match byte[0] {
                    0 => None,
                    1 => Some(read_index(reader)?),
                    b => return Err(bad(format!("BEEF has-BUMP byte {b}"))),
                };
                txs.push(BeefTx::Raw { tx, bump_index });
            } else {
                reader.read_exact(&mut byte)?;
                txs.push(match byte[0] {
                    0 => BeefTx::Raw {
                        tx: Tx::read(reader)?,
                        bump_index: None,
                    },
                    1 => {
                        let bump_index = Some(read_index(reader)?);
                        BeefTx::Raw {
                            tx: Tx::read(reader)?,
                            bump_index,
                        }
                    }
                    2 => BeefTx::TxidOnly(Hash256::read(reader)?),
                    b => return Err(bad(format!("BEEF transaction format {b}"))),
                });
            }
        }
        let beef = Beef {
            version,
            bumps,
            txs,
            atomic_txid,
        };
        beef.check()?;
        Ok(beef)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        if let Some(txid) = &self.atomic_txid {
            writer.write_all(&ATOMIC_BEEF_PREFIX.to_le_bytes())?;
            txid.write(writer)?;
        }
        writer.write_all(&self.version.to_le_bytes())?;
        var_int::write(self.bumps.len() as u64, writer)?;
        for bump in self.bumps.iter() {
            bump.write(writer)?;
        }
        var_int::write(self.txs.len() as u64, writer)?;
        for entry in self.txs.iter() {
            match (entry, self.version == BEEF_V1) {
                (BeefTx::Raw { tx, bump_index }, true) => {
                    tx.write(writer)?;
                    match bump_index {
                        Some(i) => {
                            writer.write_all(&[1])?;
                            var_int::write(*i as u64, writer)?;
                        }
                        None => writer.write_all(&[0])?,
                    }
                }
                (BeefTx::Raw { tx, bump_index }, false) => {
                    match bump_index {
                        Some(i) => {
                            writer.write_all(&[1])?;
                            var_int::write(*i as u64, writer)?;
                        }
                        None => writer.write_all(&[0])?,
                    }
                    tx.write(writer)?;
                }
                (BeefTx::TxidOnly(txid), _) => {
                    // Version 1 has no such entry; check() rejects it
                    writer.write_all(&[2])?;
                    txid.write(writer)?;
                }
            }
        }
        Ok(())
    }
}
