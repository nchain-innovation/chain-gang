use std::io;
use std::io::{Read, Write};

use crate::messages::tx::total_output_value;
use crate::messages::{Block, BlockHeader, Payload, Tx};
use crate::util::sha256::sha256;
use crate::util::{siphash_hash256, var_int, ChainGangError, Hash256, Serializable};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

type ShortTXID = Vec<u8>;

/// Length in bytes of a short transaction ID used in compact blocks
pub const SHORT_TX_ID_LEN: usize = 6;

/// A transaction sent explicitly within a compact block, along with its block index
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct PrefilledTransaction {
    /// The transaction's position as BIP152 encodes it: not its index in the
    /// block, but the difference from the previous prefilled transaction's
    /// index, less one (for the first, its index). So prefilled transactions
    /// at block indexes 0, 1 and 5 have `index` 0, 0 and 3. Use
    /// [`Cmpctblock::prefilled_indexes`] and
    /// [`PrefilledTransaction::from_indexes`] to convert.
    pub index: u64,
    ///  The transaction which is in the block at index index.
    pub tx: Tx,
}

impl PrefilledTransaction {
    /// Prefilled transactions from transactions and their indexes in the
    /// block, which must increase and fit in 32 bits: each `index` encoded as
    /// BIP152 encodes it, as the difference from the previous index less one
    pub fn from_indexes(txs: Vec<(u64, Tx)>) -> Result<Vec<PrefilledTransaction>, ChainGangError> {
        let mut next = 0u64;
        txs.into_iter()
            .map(|(index, tx)| {
                if index > u64::from(u32::MAX) {
                    return Err(ChainGangError::BadArgument(format!(
                        "Prefilled index {index} overflows 32 bits"
                    )));
                }
                let diff = index.checked_sub(next).ok_or_else(|| {
                    ChainGangError::BadArgument(format!(
                        "Prefilled index {index} does not follow the one before it"
                    ))
                })?;
                next = index + 1;
                Ok(PrefilledTransaction { index: diff, tx })
            })
            .collect()
    }

    /// Checks if the tx is valid - without recourse to UTXO etc.
    pub fn validate(&self) -> Result<(), ChainGangError> {
        // Make sure neither in or out lists are empty
        if self.tx.inputs.is_empty() {
            return Err(ChainGangError::BadData("inputs empty".to_string()));
        }
        if self.tx.outputs.is_empty() {
            return Err(ChainGangError::BadData("outputs empty".to_string()));
        }

        // Each output value, as well as the total, must be in legal money range
        total_output_value(&self.tx.outputs)?;
        Ok(())
    }
}

impl Serializable<PrefilledTransaction> for PrefilledTransaction {
    fn read(reader: &mut dyn Read) -> Result<PrefilledTransaction, ChainGangError> {
        let mut ret = PrefilledTransaction {
            ..Default::default()
        };
        // Read index
        // var_int::read refuses an index over 32 bits, as the node's
        // ReadCompactSize does
        ret.index = var_int::read(reader)?;
        // Read tx
        ret.tx = Tx::read(reader)?;
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        // Write index
        var_int::write(self.index, writer)?;
        // Write tx
        Tx::write(&self.tx, writer)?;
        Ok(())
    }
}

impl Payload<PrefilledTransaction> for PrefilledTransaction {
    fn size(&self) -> usize {
        var_int::size(self.index) + self.tx.size()
    }
}

/// cmpctblock defined in <https://github.com/bitcoin/bips/blob/master/bip-0152.mediawiki>
/// The cmpctblock message is defined as a message containing a serialized HeaderAndShortIDs message and pchCommand == "cmpctblock".
/// Cmpctblock payload - HeaderAndShortIDs
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Cmpctblock {
    /// First 80 bytes of the block as defined by the encoding used by "block" messages
    pub header: BlockHeader,
    /// Nonce for use in short transaction ID calculations
    pub nonce: u64,

    /// The short transaction IDs calculated from the transactions which were not provided explicitly in prefilledtxn
    pub shortids: Vec<ShortTXID>,

    /// List of PrefilledTransactions
    pub prefilledtxn: Vec<PrefilledTransaction>,
}

impl Cmpctblock {
    /// The compact block for `block` as the node makes one: the coinbase
    /// prefilled, and a short ID for every other transaction, keyed by
    /// `nonce`
    pub fn from_block(block: &Block, nonce: u64) -> Cmpctblock {
        let mut cmpct = Cmpctblock {
            header: block.header.clone(),
            nonce,
            shortids: vec![],
            prefilledtxn: vec![],
        };
        let mut txns = block.txns.iter();
        if let Some(coinbase) = txns.next() {
            cmpct.prefilledtxn.push(PrefilledTransaction {
                index: 0,
                tx: coinbase.clone(),
            });
        }
        let keys = cmpct.short_id_keys();
        cmpct.shortids = txns
            .map(|tx| Cmpctblock::short_id_with_keys(keys, &tx.hash()))
            .collect();
        cmpct
    }

    /// The SipHash key for this block's short IDs: the first two
    /// little-endian 64-bit words of the single SHA-256 of the header and
    /// nonce, as BIP152 and the node's `FillShortTxIDSelector` compute it
    pub fn short_id_keys(&self) -> (u64, u64) {
        let mut data = Vec::with_capacity(88);
        self.header
            .write(&mut data)
            .expect("writing to a Vec cannot fail");
        data.extend_from_slice(&self.nonce.to_le_bytes());
        let hash = sha256(&data);
        let word = |i: usize| u64::from_le_bytes(hash[i..i + 8].try_into().expect("8 bytes"));
        (word(0), word(8))
    }

    /// The short ID of `txid` in this block, as it appears in
    /// [`Cmpctblock::shortids`]: the low 6 bytes of its SipHash-2-4 under
    /// [`Cmpctblock::short_id_keys`], little-endian, as the node's
    /// `GetShortID`. Compare it with the short IDs to find which
    /// transactions you already have.
    ///
    /// This computes the keys, a SHA-256 of the header, on every call. To
    /// compute many short IDs, call [`Cmpctblock::short_id_keys`] once and
    /// pass the keys to [`Cmpctblock::short_id_with_keys`].
    pub fn short_id(&self, txid: &Hash256) -> ShortTXID {
        Cmpctblock::short_id_with_keys(self.short_id_keys(), txid)
    }

    /// The short ID of `txid` under `keys`, from
    /// [`Cmpctblock::short_id_keys`]: the same as [`Cmpctblock::short_id`]
    /// without computing the keys each time
    pub fn short_id_with_keys(keys: (u64, u64), txid: &Hash256) -> ShortTXID {
        let (k0, k1) = keys;
        siphash_hash256(k0, k1, txid).to_le_bytes()[..SHORT_TX_ID_LEN].to_vec()
    }

    /// Each prefilled transaction's index in the block, from the
    /// differential [`PrefilledTransaction::index`], checked as the node's
    /// `PartiallyDownloadedBlock::InitData` checks it: no index beyond the
    /// short IDs and prefilled transactions before it. This is stricter than
    /// the node, which adds each index in 32 bits: after an index of
    /// 0xffffffff its sum wraps round, and it accepts a position the
    /// prefilled transactions before it already took.
    pub fn prefilled_indexes(&self) -> Result<Vec<u64>, ChainGangError> {
        let mut last: i128 = -1;
        let mut indexes = Vec::with_capacity(self.prefilledtxn.len());
        for (i, prefilled) in self.prefilledtxn.iter().enumerate() {
            last += i128::from(prefilled.index) + 1;
            // The node also refuses an index past 32 bits here, but an index
            // that large is always beyond the short IDs held in memory, so
            // this check covers it
            if last > (self.shortids.len() + i) as i128 {
                return Err(ChainGangError::BadData(format!(
                    "Prefilled transaction index {last} is beyond the block's {} transactions",
                    self.shortids.len() + self.prefilledtxn.len()
                )));
            }
            indexes.push(last as u64);
        }
        Ok(indexes)
    }

    /// Checks if the message is valid
    pub fn validate(&self) -> Result<(), ChainGangError> {
        // Check header is valid - needs blockhash and previous headers
        // Check transactions are valid
        for pre_tx in &self.prefilledtxn {
            pre_tx.validate()?;
        }
        Ok(())
    }
}

impl Serializable<Cmpctblock> for Cmpctblock {
    fn read(reader: &mut dyn Read) -> Result<Cmpctblock, ChainGangError> {
        let mut ret = Cmpctblock {
            ..Default::default()
        };
        // Read blockheader
        ret.header = BlockHeader::read(reader)?;
        // Read nonce
        ret.nonce = reader.read_u64::<LittleEndian>()?;

        // read shortids_length: var_int,
        if let Some(shortids_length) = var_int::read_optional(reader)? {
            for _i in 0..shortids_length {
                let mut shortid = vec![0u8; SHORT_TX_ID_LEN];
                reader.read_exact(&mut shortid)?;
                ret.shortids.push(shortid);
            }
        }
        // Read prefilledtxn_length: var_int
        if let Some(prefilledtxn_length) = var_int::read_optional(reader)? {
            for _i in 0..prefilledtxn_length {
                let prefilledtx: PrefilledTransaction = PrefilledTransaction::read(reader)?;
                ret.prefilledtxn.push(prefilledtx);
            }
        }
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        // Write blockheader
        BlockHeader::write(&self.header, writer)?;
        // Write nonce
        writer.write_u64::<LittleEndian>(self.nonce)?;

        // Write shortids_length: var_int
        var_int::write(self.shortids.len() as u64, writer)?;
        for shortid in &self.shortids {
            writer.write_all(shortid)?;
        }

        // Write prefilledtxn_length: var_int
        var_int::write(self.prefilledtxn.len() as u64, writer)?;
        for prefilled in &self.prefilledtxn {
            prefilled.write(writer)?;
        }
        Ok(())
    }
}

impl Payload<Cmpctblock> for Cmpctblock {
    fn size(&self) -> usize {
        self.header.size() + 8 + // Nonce
        var_int::size(self.shortids.len() as u64) + (self.shortids.len() * 6) +
        var_int::size(self.prefilledtxn.len() as u64) +
        self.prefilledtxn.iter().map(|x| x.size()).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::Serializable;
    use std::io::Cursor;

    #[test]
    fn prefilled_outputs_that_overflow_i64_are_rejected() {
        use crate::messages::{OutPoint, TxIn, TxOut};
        use crate::script::Script;
        let out = |satoshis| TxOut {
            satoshis,
            lock_script: Script::new(),
        };
        let pre = PrefilledTransaction {
            index: 0,
            tx: Tx {
                version: 1,
                inputs: vec![TxIn {
                    prev_output: OutPoint::default(),
                    unlock_script: Script::new(),
                    sequence: 0,
                }],
                outputs: vec![out(i64::MAX), out(i64::MAX)],
                lock_time: 0,
            },
        };
        match pre.validate() {
            Err(ChainGangError::BadData(msg)) => {
                assert!(msg.contains("bad-txns-vout-toolarge"), "{msg}")
            }
            other => panic!("expected BadData, got {other:?}"),
        }
    }

    /// A non-canonical length is an error, not an empty list (#316). A
    /// message that ends before a length still reads as before.
    #[test]
    fn a_non_canonical_length_is_an_error() {
        let mut v = Vec::new();
        Cmpctblock::default().write(&mut v).unwrap();
        let lengths = v.len() - 2;
        assert_eq!(&v[lengths..], [0, 0]);
        let mut shortids = v[..lengths].to_vec();
        shortids.extend([0xfd, 0, 0, 0]);
        assert!(Cmpctblock::read(&mut Cursor::new(&shortids)).is_err());
        let mut prefilled = v[..lengths].to_vec();
        prefilled.extend([0, 0xfd, 0, 0]);
        assert!(Cmpctblock::read(&mut Cursor::new(&prefilled)).is_err());
        let short = Cmpctblock::read(&mut Cursor::new(&v[..lengths])).unwrap();
        assert_eq!(short, Cmpctblock::default());
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let m = Cmpctblock {
            ..Default::default()
        };

        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Cmpctblock::read(&mut Cursor::new(&v)).unwrap() == m);
    }
}
