//! Python bindings for TSC proofs, BUMPs and BEEF (#313)

use crate::messages::BlockHeader;
use crate::network::Network;
use crate::spv::{Beef, MerklePath, TscProof, VerifyOptions};
use crate::util::{ChainGangError, Hash256, Serializable};
use pyo3::prelude::*;
use pyo3::types::PyAny;

fn header_from_bytes(bytes: &[u8]) -> Result<BlockHeader, ChainGangError> {
    let mut reader = bytes;
    let header = BlockHeader::read(&mut reader)?;
    if !reader.is_empty() {
        return Err(ChainGangError::BadData(
            "A block header is 80 bytes".to_string(),
        ));
    }
    Ok(header)
}

/// A TSC merkle proof (BRC-10), as WhatsOnChain serves at `/proof/tsc`
#[pyclass(name = "TscProof", from_py_object)]
#[derive(Clone)]
pub struct PyTscProof {
    pub(crate) proof: TscProof,
}

#[pymethods]
impl PyTscProof {
    /// Parses one proof in the JSON form
    #[staticmethod]
    fn from_json(json: &str) -> PyResult<Self> {
        Ok(PyTscProof {
            proof: TscProof::from_json(json)?,
        })
    }

    /// Parses a WhatsOnChain `/proof/tsc` response: one proof or a list
    #[staticmethod]
    fn from_json_list(json: &str) -> PyResult<Vec<Self>> {
        Ok(TscProof::from_json_list(json)?
            .into_iter()
            .map(|proof| PyTscProof { proof })
            .collect())
    }

    /// Parses the binary form, as hex
    #[staticmethod]
    fn from_hex(hex: &str) -> PyResult<Self> {
        Ok(PyTscProof {
            proof: TscProof::from_hex(hex)?,
        })
    }

    fn to_json(&self) -> String {
        self.proof.to_json()
    }

    fn to_hex(&self) -> String {
        self.proof.to_hex()
    }

    /// The transaction's position in its block
    #[getter]
    fn index(&self) -> u64 {
        self.proof.index
    }

    /// The txid, as hex
    #[getter]
    fn txid(&self) -> String {
        self.proof.tx_or_id.txid().encode()
    }

    /// The merkle root the proof gives, as hex
    fn compute_root(&self) -> PyResult<String> {
        Ok(self.proof.compute_root()?.encode())
    }

    /// Verifies the proof against an 80-byte block header, which must come
    /// from headers the caller trusts. Raises if it does not verify.
    ///
    /// Without `txid` (hex), this proves only that the proof's own
    /// transaction is in the block: a proof of any transaction in it
    /// passes. Give `txid` to prove that transaction.
    #[pyo3(signature = (header, txid=None))]
    fn verify(&self, header: &[u8], txid: Option<&str>) -> PyResult<()> {
        if let Some(txid) = txid {
            self.proof.check_txid(&Hash256::decode(txid)?)?;
        }
        Ok(self.proof.verify(&header_from_bytes(header)?)?)
    }

    /// Verifies only that the proof gives `merkle_root` (hex), which must
    /// come from headers the caller trusts. Raises if it does not. As with
    /// `verify`, give `txid` to prove that transaction.
    #[pyo3(signature = (merkle_root, txid=None))]
    fn verify_merkle_root(&self, merkle_root: &str, txid: Option<&str>) -> PyResult<()> {
        if let Some(txid) = txid {
            self.proof.check_txid(&Hash256::decode(txid)?)?;
        }
        let expected = Hash256::decode(merkle_root)?;
        let root = self.proof.compute_root()?;
        if root != expected {
            return Err(ChainGangError::BadData(format!(
                "TSC proof gives root {}, not {merkle_root}",
                root.encode()
            ))
            .into());
        }
        Ok(())
    }
}

/// A BUMP (BRC-74): merkle paths of transactions in one block
#[pyclass(name = "MerklePath", from_py_object)]
#[derive(Clone)]
pub struct PyMerklePath {
    pub(crate) path: MerklePath,
}

#[pymethods]
impl PyMerklePath {
    #[staticmethod]
    fn from_hex(hex: &str) -> PyResult<Self> {
        Ok(PyMerklePath {
            path: MerklePath::from_hex(hex)?,
        })
    }

    #[staticmethod]
    fn from_json(json: &str) -> PyResult<Self> {
        Ok(PyMerklePath {
            path: MerklePath::from_json(json)?,
        })
    }

    fn to_hex(&self) -> PyResult<String> {
        Ok(self.path.to_hex()?)
    }

    fn to_json(&self) -> PyResult<String> {
        Ok(self.path.to_json()?)
    }

    /// The height of the block the transactions are in
    #[getter]
    fn block_height(&self) -> u64 {
        self.path.block_height
    }

    /// The txids flagged as of interest, as hex
    fn txids(&self) -> Vec<String> {
        self.path.txids().iter().map(Hash256::encode).collect()
    }

    /// The merkle root the path gives for `txid` (hex), as hex
    fn compute_root(&self, txid: &str) -> PyResult<String> {
        Ok(self.path.compute_root(&Hash256::decode(txid)?)?.encode())
    }

    /// Verifies that the path gives `merkle_root` (hex) for `txid` (hex).
    /// The root must come from headers the caller trusts at the path's
    /// height. Raises if it does not verify.
    fn verify(&self, txid: &str, merkle_root: &str) -> PyResult<()> {
        Ok(self
            .path
            .verify(&Hash256::decode(txid)?, &Hash256::decode(merkle_root)?)?)
    }
}

/// A BEEF (BRC-62, BRC-96) or Atomic BEEF (BRC-95)
#[pyclass(name = "Beef", from_py_object)]
#[derive(Clone)]
pub struct PyBeef {
    pub(crate) beef: Beef,
}

#[pymethods]
impl PyBeef {
    #[staticmethod]
    fn from_hex(hex: &str) -> PyResult<Self> {
        Ok(PyBeef {
            beef: Beef::from_hex(hex)?,
        })
    }

    fn to_hex(&self) -> PyResult<String> {
        Ok(self.beef.to_hex()?)
    }

    /// The txids of its transactions, parents first, as hex
    fn txids(&self) -> Vec<String> {
        self.beef.txs.iter().map(|e| e.txid().encode()).collect()
    }

    /// The BUMPs it carries
    fn bumps(&self) -> Vec<PyMerklePath> {
        self.beef
            .bumps
            .iter()
            .map(|path| PyMerklePath { path: path.clone() })
            .collect()
    }

    /// For Atomic BEEF, the subject txid, as hex
    #[getter]
    fn atomic_txid(&self) -> Option<String> {
        self.beef.atomic_txid.map(|t| t.encode())
    }

    /// Verifies the BEEF by SPV (see the Rust `Beef::verify`).
    /// `is_valid_root(root_hex, height) -> bool` must answer from headers the
    /// caller trusts; it is asked about every BUMP. Amounts are always
    /// checked. With `verify_scripts`, each unmined transaction's scripts
    /// are run against its parents' outputs, each parent in the era its
    /// block height gives on `network`. A txid-only entry is an error
    /// unless `allow_txid_only`. Each unmined transaction must be final in
    /// the block after `tip_height`, with a time lock checked against
    /// `median_time_past` (see the Rust `VerifyOptions`): stricter than the
    /// node, which keeps a valid non-final transaction until it is final.
    /// Raises if it does not verify.
    #[pyo3(signature = (is_valid_root, verify_scripts=true, allow_txid_only=false, network="BSV_Mainnet", tip_height=None, median_time_past=None))]
    fn verify(
        &self,
        is_valid_root: &Bound<'_, PyAny>,
        verify_scripts: bool,
        allow_txid_only: bool,
        network: &str,
        tip_height: Option<u64>,
        median_time_past: Option<u32>,
    ) -> PyResult<()> {
        let options = VerifyOptions {
            verify_scripts,
            allow_txid_only,
            network: network.parse::<Network>()?,
            tip_height,
            median_time_past,
        };
        // A Python exception in the callback is kept and raised in place of
        // a plain "not valid"
        let raised: std::cell::RefCell<Option<PyErr>> = std::cell::RefCell::new(None);
        let chain = |root: &Hash256, height: u64| -> bool {
            match is_valid_root
                .call1((root.encode(), height))
                .and_then(|r| r.extract::<bool>())
            {
                Ok(valid) => valid,
                Err(e) => {
                    raised.borrow_mut().get_or_insert(e);
                    false
                }
            }
        };
        let result = self.beef.verify_with(&chain, &options);
        if let Some(e) = raised.into_inner() {
            return Err(e);
        }
        Ok(result?)
    }
}
