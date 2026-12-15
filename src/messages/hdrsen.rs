use std::io::{self, Read, Write};

use byteorder::{ReadBytesExt, WriteBytesExt};

use crate::messages::message::Payload;
use crate::messages::{merkle_proof, BlockHeader, Tx};
use crate::spv::TscProof;
use crate::util::{var_int, ChainGangError, Serializable};

/// A transaction and its merkle proof, in an [`EnrichedHeader`]
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct TxAndProof {
    /// The transaction
    pub tx: Tx,
    /// Its merkle proof. For a coinbase the node sends the txid, at index
    /// 0, against the block hash.
    pub proof: TscProof,
}

impl TxAndProof {
    fn read(reader: &mut dyn Read) -> Result<TxAndProof, ChainGangError> {
        let tx = Tx::read(reader)?;
        let proof = merkle_proof::read(reader)?;
        Ok(TxAndProof { tx, proof })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.tx.write(writer)?;
        merkle_proof::write(&self.proof, writer)
    }

    fn size(&self) -> usize {
        self.tx.size() + merkle_proof::size(&self.proof)
    }
}

/// One header of an [`HdrsEn`], as the node's `CBlockHeaderEnriched`
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct EnrichedHeader {
    /// The block header
    pub header: BlockHeader,
    /// The number of transactions in the block
    pub tx_count: u64,
    /// Whether the sender has no more headers after this one
    pub no_more_headers: bool,
    /// The block's coinbase and its proof, if the sender has them
    pub coinbase: Option<TxAndProof>,
    /// The miner-info transaction the coinbase refers to, and its proof, if
    /// the sender has them
    pub miner_info: Option<TxAndProof>,
}

/// Reads a bool as the node does: any byte but 0 is true
fn read_bool(reader: &mut dyn Read) -> Result<bool, ChainGangError> {
    Ok(reader.read_u8()? != 0)
}

fn read_option(reader: &mut dyn Read) -> Result<Option<TxAndProof>, ChainGangError> {
    Ok(if read_bool(reader)? {
        Some(TxAndProof::read(reader)?)
    } else {
        None
    })
}

fn write_option(option: &Option<TxAndProof>, writer: &mut dyn Write) -> io::Result<()> {
    match option {
        Some(t) => {
            writer.write_u8(1)?;
            t.write(writer)
        }
        None => writer.write_u8(0),
    }
}

fn option_size(option: &Option<TxAndProof>) -> usize {
    1 + option.as_ref().map_or(0, TxAndProof::size)
}

impl EnrichedHeader {
    fn read(reader: &mut dyn Read) -> Result<EnrichedHeader, ChainGangError> {
        let header = BlockHeader::read(reader)?;
        let tx_count = merkle_proof::read_size(reader)?;
        let no_more_headers = read_bool(reader)?;
        let coinbase = read_option(reader)?;
        let miner_info = read_option(reader)?;
        Ok(EnrichedHeader {
            header,
            tx_count,
            no_more_headers,
            coinbase,
            miner_info,
        })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        if self.tx_count > u64::from(u32::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "An enriched header's transaction count is at most u32::MAX",
            ));
        }
        self.header.write(writer)?;
        var_int::write(self.tx_count, writer)?;
        writer.write_u8(u8::from(self.no_more_headers))?;
        write_option(&self.coinbase, writer)?;
        write_option(&self.miner_info, writer)
    }

    fn size(&self) -> usize {
        BlockHeader::SIZE
            + var_int::size(self.tx_count)
            + 1
            + option_size(&self.coinbase)
            + option_size(&self.miner_info)
    }
}

/// The hdrsen message: enriched block headers, the answer to `gethdrsen`
///
/// Read as the node's `std::vector<CBlockHeaderEnriched>` (bitcoin-sv
/// `src/net/net_processing.cpp`): a count, then for each header its
/// transaction count, a no-more-headers flag, and optionally the coinbase
/// and the miner-info transaction, each with its merkle proof. As in the
/// node, a flag or option byte other than 0 is read as true. The proofs are
/// not verified.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Default)]
pub struct HdrsEn {
    /// The headers
    pub headers: Vec<EnrichedHeader>,
}

impl Serializable<HdrsEn> for HdrsEn {
    fn read(reader: &mut dyn Read) -> Result<HdrsEn, ChainGangError> {
        // Not preallocated: the count is the sender's
        let count = merkle_proof::read_size(reader)?;
        let mut headers = Vec::new();
        for _ in 0..count {
            headers.push(EnrichedHeader::read(reader)?);
        }
        Ok(HdrsEn { headers })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        var_int::write(self.headers.len() as u64, writer)?;
        for header in self.headers.iter() {
            header.write(writer)?;
        }
        Ok(())
    }
}

impl Payload<HdrsEn> for HdrsEn {
    fn size(&self) -> usize {
        var_int::size(self.headers.len() as u64)
            + self.headers.iter().map(EnrichedHeader::size).sum::<usize>()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::messages::merkle_proof::tests::{id_proof, tx};

    pub(crate) fn hdrsen() -> HdrsEn {
        HdrsEn {
            headers: vec![
                EnrichedHeader {
                    header: BlockHeader::default(),
                    tx_count: 1,
                    no_more_headers: false,
                    coinbase: None,
                    miner_info: None,
                },
                EnrichedHeader {
                    header: BlockHeader {
                        nonce: 9,
                        ..Default::default()
                    },
                    tx_count: 300,
                    no_more_headers: true,
                    coinbase: Some(TxAndProof {
                        tx: tx(5),
                        proof: id_proof(),
                    }),
                    miner_info: Some(TxAndProof {
                        tx: tx(6),
                        proof: id_proof(),
                    }),
                },
            ],
        }
    }

    fn bytes(m: &HdrsEn) -> Vec<u8> {
        let mut v = Vec::new();
        m.write(&mut v).unwrap();
        v
    }

    #[test]
    fn the_layout_is_the_nodes() {
        let m = hdrsen();
        let v = bytes(&m);
        assert_eq!(v.len(), m.size());
        // The count, then the first header, its transaction count, the
        // no-more-headers flag and two empty options
        assert_eq!(v[0], 2);
        assert_eq!(&v[81..85], &[1, 0, 0, 0]);
        // The second: a 3-byte transaction count of 300, the flag, then the
        // coinbase is present
        assert_eq!(&v[165..170], &[0xfd, 0x2c, 0x01, 1, 1]);
        let mut t = Vec::new();
        tx(5).write(&mut t).unwrap();
        assert_eq!(&v[170..170 + t.len()], &t[..]);
        assert_eq!(HdrsEn::read(&mut &v[..]).unwrap(), m);
    }

    #[test]
    fn any_byte_but_zero_is_true() {
        let mut v = bytes(&hdrsen());
        // The first header's flag, then the second's coinbase tag
        v[82] = 2;
        v[169] = 0xff;
        let m = HdrsEn::read(&mut &v[..]).unwrap();
        assert!(m.headers[0].no_more_headers);
        assert_eq!(m.headers[1].coinbase, hdrsen().headers[1].coinbase);
    }

    #[test]
    fn an_empty_hdrsen_is_read() {
        assert_eq!(HdrsEn::read(&mut &[0u8][..]).unwrap(), HdrsEn::default());
    }

    #[test]
    fn a_transaction_count_over_u32_max_is_refused() {
        let mut v = vec![1];
        v.extend([0; 80]);
        v.push(0xff);
        v.extend((1u64 << 32).to_le_bytes());
        v.extend([0, 0, 0]);
        assert!(HdrsEn::read(&mut &v[..]).is_err());

        let mut m = hdrsen();
        m.headers[0].tx_count = 1 << 32;
        assert!(m.write(&mut Vec::new()).is_err());
    }

    #[test]
    fn a_truncated_message_is_refused() {
        let v = bytes(&hdrsen());
        assert!(HdrsEn::read(&mut &v[..v.len() - 1]).is_err());
    }
}
