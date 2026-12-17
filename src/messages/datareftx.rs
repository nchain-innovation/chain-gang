use std::io::{self, Read, Write};

use crate::messages::message::Payload;
use crate::messages::{merkle_proof, Tx};
use crate::spv::TscProof;
use crate::util::{ChainGangError, Serializable};

/// The datareftx message: a miner ID data reference transaction and its
/// merkle proof, the answer to a `getdata` for
/// [`INV_VECT_DATAREF_TX`](crate::messages::INV_VECT_DATAREF_TX)
/// (the node's `MSG_DATAREF_TX`)
///
/// Read as the node's `DataRefTx` (bitcoin-sv `src/miner_id/datareftx.h`):
/// the transaction, then the proof. The node checks neither when it reads
/// the message, so neither is checked here.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Datareftx {
    /// The data reference transaction
    pub tx: Tx,
    /// Its merkle proof. The node sends the txid against the block hash.
    pub proof: TscProof,
}

impl Serializable<Datareftx> for Datareftx {
    fn read(reader: &mut dyn Read) -> Result<Datareftx, ChainGangError> {
        let tx = Tx::read(reader)?;
        let proof = merkle_proof::read(reader)?;
        Ok(Datareftx { tx, proof })
    }

    fn write(&self, writer: &mut dyn Write) -> io::Result<()> {
        self.tx.write(writer)?;
        merkle_proof::write(&self.proof, writer)
    }
}

impl Payload<Datareftx> for Datareftx {
    fn size(&self) -> usize {
        self.tx.size() + merkle_proof::size(&self.proof)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::messages::merkle_proof::tests::{id_proof, tx};
    use crate::spv::{TscTarget, TxOrId};

    pub(crate) fn datareftx() -> Datareftx {
        let mut proof = id_proof();
        proof.tx_or_id = TxOrId::Id(tx(4).hash());
        proof.index = 2;
        Datareftx { tx: tx(4), proof }
    }

    #[test]
    fn the_layout_is_the_nodes() {
        let m = datareftx();
        let mut v = Vec::new();
        m.write(&mut v).unwrap();
        assert_eq!(v.len(), m.size());
        // The transaction, then the proof
        let mut t = Vec::new();
        tx(4).write(&mut t).unwrap();
        assert_eq!(&v[..t.len()], &t[..]);
        assert_eq!(&v[t.len()..t.len() + 2], &[0, 2]);
        assert_eq!(Datareftx::read(&mut &v[..]).unwrap(), m);
    }

    #[test]
    fn a_proof_the_node_would_read_differently_is_refused() {
        let m = datareftx();
        let mut v = Vec::new();
        m.write(&mut v).unwrap();
        let at = m.tx.size();
        v[at] = 0x02;
        assert!(Datareftx::read(&mut &v[..]).is_err());

        let mut m = datareftx();
        m.proof.target = TscTarget::Height(1);
        assert!(m.write(&mut Vec::new()).is_err());
    }

    #[test]
    fn a_truncated_message_is_refused() {
        let mut v = Vec::new();
        datareftx().write(&mut v).unwrap();
        assert!(Datareftx::read(&mut &v[..v.len() - 1]).is_err());
    }
}
