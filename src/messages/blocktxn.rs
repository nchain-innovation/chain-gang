use crate::messages::tx::total_output_value;
use crate::messages::{Payload, Tx};
use crate::util::{var_int, ChainGangError, Hash256, Serializable};
use std::io;
use std::io::{Read, Write};

/// The blocktxn message is defined as a message containing a serialized BlockTransactions message and pchCommand == "blocktxn".
///
///
/// blocktxn payload - BlockTransactions
#[derive(Debug, Default, PartialEq, Eq, Hash, Clone)]
pub struct Blocktxn {
    /// Hash of the block
    pub blockhash: Hash256,
    /// List of transactions from the block
    pub transactions: Vec<Tx>,
}

impl Blocktxn {
    /// Checks if the tx is valid - without recourse to UTXO etc.
    pub fn validate(&self) -> Result<(), ChainGangError> {
        for tx in &self.transactions {
            // Make sure neither in or out lists are empty
            if tx.inputs.is_empty() {
                return Err(ChainGangError::BadData("inputs empty".to_string()));
            }
            if tx.outputs.is_empty() {
                return Err(ChainGangError::BadData("outputs empty".to_string()));
            }

            // Each output value, as well as the total, must be in legal money range
            total_output_value(&tx.outputs)?;
        }
        Ok(())
    }
}

impl Serializable<Blocktxn> for Blocktxn {
    fn read(reader: &mut dyn Read) -> Result<Blocktxn, ChainGangError> {
        let mut ret = Blocktxn {
            ..Default::default()
        };
        // Read blockhash
        ret.blockhash = Hash256::read(reader)?;

        // read transactions_length: var_int,
        if let Some(transactions_length) = var_int::read_optional(reader)? {
            for _i in 0..transactions_length {
                let tx = Tx::read(reader)?;
                ret.transactions.push(tx);
            }
        }
        Ok(ret)
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        // Write blockhash
        Hash256::write(&self.blockhash, writer)?;

        // Write transactions_length: var_int
        var_int::write(self.transactions.len() as u64, writer)?;
        for tx in &self.transactions {
            Tx::write(tx, writer)?;
        }
        Ok(())
    }
}

impl Payload<Blocktxn> for Blocktxn {
    fn size(&self) -> usize {
        32 + // blockhash
        var_int::size(self.transactions.len() as u64) +
        self.transactions.iter().map(|x| x.size()).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A non-canonical count is an error, not an empty list (#316).
    #[test]
    fn a_non_canonical_count_is_an_error() {
        let mut v = vec![0; 32];
        assert!(Blocktxn::read(&mut Cursor::new(&v))
            .unwrap()
            .transactions
            .is_empty());
        v.extend([0xfd, 0, 0]);
        assert!(Blocktxn::read(&mut Cursor::new(&v)).is_err());
    }

    #[test]
    fn write_read() {
        let mut v = Vec::new();
        let m = Blocktxn {
            ..Default::default()
        };

        m.write(&mut v).unwrap();
        assert!(v.len() == m.size());
        assert!(Blocktxn::read(&mut Cursor::new(&v)).unwrap() == m);
    }
}
