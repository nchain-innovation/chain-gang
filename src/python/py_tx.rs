use crate::{
    messages::{OutPoint, StandardPolicy, Tx, TxIn, TxOut},
    network::Network,
    python::py_script::PyScript,
    util::{ChainGangError, Hash256, Serializable},
};
use core::hash::Hash;
use linked_hash_map::LinkedHashMap;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyTuple, PyType},
    PyTraverseError, PyVisit,
};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::Cursor,
};

fn parse_network(network: &str) -> Result<Network, ChainGangError> {
    network.parse()
}

fn build_processed_utxos(
    tx: &Tx,
    utxos: &[PyTx],
) -> Result<LinkedHashMap<OutPoint, TxOut>, ChainGangError> {
    let outpoints: Vec<OutPoint> = tx.inputs.iter().map(|x| x.prev_output.clone()).collect();
    let utxo_as_tx: HashMap<Hash256, Tx> = utxos
        .iter()
        .map(|x| x.as_tx().map(|tx| (tx.hash(), tx)))
        .collect::<Result<_, _>>()?;

    let mut processed_utxo: LinkedHashMap<OutPoint, TxOut> = LinkedHashMap::new();
    for op in outpoints {
        match utxo_as_tx.get(&op.hash) {
            Some(tx) => match tx.outputs.get(op.index as usize) {
                Some(txout) => {
                    processed_utxo.insert(op, txout.clone());
                }
                None => {
                    return Err(ChainGangError::BadData(format!(
                        "Invalid Outpoint index {}",
                        op.index
                    )));
                }
            },
            None => {
                return Err(ChainGangError::BadData(format!(
                    "Unable to find hash {:?}",
                    op.hash
                )));
            }
        };
    }
    Ok(processed_utxo)
}

/// TxIn - This represents a bitcoin transaction input
//
#[pyclass(name = "TxIn", get_all, set_all, dict, from_py_object)]
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct PyTxIn {
    pub prev_tx: String,
    pub prev_index: u32,
    pub sequence: u32,
    pub script_sig: PyScript,
}

impl PyTxIn {
    fn as_txin(&self) -> Result<TxIn, ChainGangError> {
        // convert hexstr to bytes and reverse
        let hash = Hash256::decode(&self.prev_tx).map_err(|e| {
            ChainGangError::BadData(format!(
                "TxIn prev_tx '{}' is not a valid txid: {e}",
                self.prev_tx
            ))
        })?;
        Ok(TxIn {
            prev_output: OutPoint {
                hash,
                index: self.prev_index,
            },
            sequence: self.sequence,
            unlock_script: self.script_sig.as_script(),
        })
    }
}

#[pymethods]
impl PyTxIn {
    #[new]
    #[pyo3(signature = (prev_tx, prev_index, script=PyScript::new(&[]), sequence=0xFFFFFFFF))]
    fn new(prev_tx: &str, prev_index: u32, script: PyScript, sequence: u32) -> Self {
        PyTxIn {
            prev_tx: prev_tx.to_string(),
            prev_index,
            sequence,
            script_sig: script,
        }
    }

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            r#"PyTxIn {{ prev_tx: "{}", prev_index: {}, sequence: {}, script_sig: "{}" }}"#,
            self.prev_tx, self.prev_index, self.sequence, self.script_sig
        )
    }

    fn as_outpoint(&self) -> String {
        format!(r#"{}:{}"#, self.prev_tx, self.prev_index)
    }
}

/// TxOut - This represents a bitcoin transaction output
//
//#[pyclass(name = "TxOut")]
#[pyclass(name = "TxOut", get_all, set_all, dict, from_py_object)]
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct PyTxOut {
    pub amount: i64,
    pub script_pubkey: PyScript,
}

impl PyTxOut {
    fn as_txout(&self) -> TxOut {
        TxOut {
            satoshis: self.amount,
            lock_script: self.script_pubkey.as_script(),
        }
    }
}

#[pymethods]
impl PyTxOut {
    #[new]
    fn new(amount: i64, script_pubkey: PyScript) -> Self {
        PyTxOut {
            amount,
            script_pubkey,
        }
    }

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        format!(
            r#"PyTxOut {{ amount: {}, script_pubkey: "{}" }}"#,
            self.amount, self.script_pubkey
        )
    }
}

// Conversion functions
fn txin_as_pytxin(txin: &TxIn) -> PyTxIn {
    let prev_tx = txin.prev_output.hash.encode();
    PyTxIn {
        prev_tx,
        prev_index: txin.prev_output.index,
        sequence: txin.sequence,
        script_sig: PyScript::new(&txin.unlock_script.0),
    }
}

fn txout_as_pytxout(txout: &TxOut) -> PyTxOut {
    PyTxOut {
        amount: txout.satoshis,
        script_pubkey: PyScript::new(&txout.lock_script.0),
    }
}

/// Convert from Rust Tx to PyTx
pub fn tx_as_pytx(tx: &Tx) -> PyResult<PyTx> {
    Python::attach(|py| {
        Ok(PyTx {
            version: tx.version,
            tx_ins: tx
                .inputs
                .iter()
                .map(|x| Py::new(py, txin_as_pytxin(x)))
                .collect::<PyResult<_>>()?,
            tx_outs: tx
                .outputs
                .iter()
                .map(|x| Py::new(py, txout_as_pytxout(x)))
                .collect::<PyResult<_>>()?,
            locktime: tx.lock_time,
        })
    })
}

/// Tx - This represents a bitcoin transaction
/// We need this to
/// * parse a bytestream - python
/// * serialise a transaction - rust
/// * sign tx - rust
/// * verify tx - rust
///
/// `tx_ins` and `tx_outs` hold the `TxIn` and `TxOut` objects themselves, as
/// a Python list holds its items: `tx.tx_ins[0].script_sig = s` changes the
/// transaction, and a `TxIn` given to two transactions is shared by both.
/// `tx_ins` and `tx_outs` are tuples, so `tx.tx_ins.append(i)` raises rather
/// than changing a copy; assign a new sequence, or use `add_tx_in` and
/// `add_tx_out`. `copy()` copies the items too.
///
/// Before #338 these were new lists of copies on every read, so code that
/// read the list, changed it and assigned it back worked. Now the change
/// raises: make a list first (`ins = list(tx.tx_ins)`).
#[pyclass(name = "Tx", dict, from_py_object)]
#[derive(Default)]
pub struct PyTx {
    #[pyo3(get, set)]
    pub version: u32,
    pub tx_ins: Vec<Py<PyTxIn>>,
    pub tx_outs: Vec<Py<PyTxOut>>,
    #[pyo3(get, set)]
    pub locktime: u32,
}

impl PyTx {
    pub fn as_tx(&self) -> Result<Tx, ChainGangError> {
        Python::attach(|py| {
            Ok(Tx {
                version: self.version,
                inputs: self
                    .tx_ins
                    .iter()
                    .map(|x| x.borrow(py).as_txin())
                    .collect::<Result<_, _>>()?,
                outputs: self
                    .tx_outs
                    .iter()
                    .map(|x| x.borrow(py).as_txout())
                    .collect(),
                lock_time: self.locktime,
            })
        })
    }

    /// The inputs and outputs as values, as they are now
    fn items(&self) -> (Vec<PyTxIn>, Vec<PyTxOut>) {
        Python::attach(|py| {
            (
                self.tx_ins.iter().map(|x| x.borrow(py).clone()).collect(),
                self.tx_outs.iter().map(|x| x.borrow(py).clone()).collect(),
            )
        })
    }
}

/// Shares the `TxIn` and `TxOut` objects, as copying a Python object's
/// attributes would; [`PyTx::copy`] makes new ones
impl Clone for PyTx {
    fn clone(&self) -> Self {
        Python::attach(|py| PyTx {
            version: self.version,
            tx_ins: self.tx_ins.iter().map(|x| x.clone_ref(py)).collect(),
            tx_outs: self.tx_outs.iter().map(|x| x.clone_ref(py)).collect(),
            locktime: self.locktime,
        })
    }
}

/// Equal when the transactions are, whether or not they share items
impl PartialEq for PyTx {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
            && self.locktime == other.locktime
            && self.items() == other.items()
    }
}

impl Eq for PyTx {}

impl fmt::Debug for PyTx {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (tx_ins, tx_outs) = self.items();
        f.debug_struct("PyTx")
            .field("version", &self.version)
            .field("tx_ins", &tx_ins)
            .field("tx_outs", &tx_outs)
            .field("locktime", &self.locktime)
            .finish()
    }
}

impl fmt::Display for PyTx {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let ret = format!("{:?}", self);
        f.write_str(&ret)
    }
}

#[pymethods]
impl PyTx {
    #[new]
    #[pyo3(signature = (version, tx_ins, tx_outs, locktime=0))]
    fn new(
        version: u32,
        tx_ins: Vec<Py<PyTxIn>>,
        tx_outs: Vec<Py<PyTxOut>>,
        locktime: u32,
    ) -> Self {
        PyTx {
            version,
            tx_ins,
            tx_outs,
            locktime,
        }
    }

    /// A copy whose inputs and outputs are new objects too
    fn copy(&self) -> PyResult<Self> {
        let (tx_ins, tx_outs) = self.items();
        Python::attach(|py| {
            Ok(PyTx {
                version: self.version,
                tx_ins: tx_ins
                    .into_iter()
                    .map(|x| Py::new(py, x))
                    .collect::<PyResult<_>>()?,
                tx_outs: tx_outs
                    .into_iter()
                    .map(|x| Py::new(py, x))
                    .collect::<PyResult<_>>()?,
                locktime: self.locktime,
            })
        })
    }

    /// The inputs: the `TxIn` objects themselves, in a tuple, so that
    /// `tx.tx_ins.append(i)` raises rather than changing a copy
    #[getter]
    fn tx_ins<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.tx_ins.iter().map(|x| x.clone_ref(py)))
    }

    #[setter]
    fn set_tx_ins(&mut self, tx_ins: Vec<Py<PyTxIn>>) {
        self.tx_ins = tx_ins;
    }

    /// The outputs: the `TxOut` objects themselves, in a tuple, as `tx_ins`
    #[getter]
    fn tx_outs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyTuple>> {
        PyTuple::new(py, self.tx_outs.iter().map(|x| x.clone_ref(py)))
    }

    #[setter]
    fn set_tx_outs(&mut self, tx_outs: Vec<Py<PyTxOut>>) {
        self.tx_outs = tx_outs;
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        for txin in &self.tx_ins {
            visit.call(txin)?;
        }
        for txout in &self.tx_outs {
            visit.call(txout)?;
        }
        Ok(())
    }

    fn __clear__(&mut self) {
        self.tx_ins.clear();
        self.tx_outs.clear();
    }

    /// Human-readable hexadecimal of the transaction hash"""
    /// def id(self) -> str:
    fn id(&self) -> PyResult<String> {
        let tx = self.as_tx()?;
        let hash = tx.hash();
        Ok(hash.encode())
    }

    /// Binary hash of the serialization
    /// def hash(self) -> bytes:
    fn hash(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let tx = self.as_tx()?;
        let hash = tx.hash();
        let bytes = PyBytes::new(py, &hash.0);
        Ok(bytes.into())
    }

    /// Returns true if it is a coinbase transaction
    fn is_coinbase(&self) -> PyResult<bool> {
        let tx = self.as_tx()?;
        Ok(tx.coinbase())
    }

    /// Note that we return PyResult<Py<PyAny>> and not PyResult<PyBytes>
    fn serialize(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let mut v = Vec::new();
        let tx = self.as_tx()?;
        tx.write(&mut v)?;
        let bytes = PyBytes::new(py, &v);
        Ok(bytes.into())
    }

    /// Return tx as hexstr
    fn as_hexstr(&self) -> PyResult<String> {
        let mut v = Vec::new();
        let tx = self.as_tx()?;
        tx.write(&mut v)?;
        let hexstr = hex::encode(v);
        Ok(hexstr)
    }

    /// Add a TxIn to a transaction
    fn add_tx_in(&mut self, txin: Py<PyTxIn>) {
        self.tx_ins.push(txin);
    }

    /// Add a TxOut to a transaction
    fn add_tx_out(&mut self, txout: Py<PyTxOut>) {
        self.tx_outs.push(txout);
    }

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __repr__(&self) -> String {
        // - PyTx { version: 1, tx_ins:
        // [PyTxIn { prev_tx: "d1c789a9c60383bf715f3f6ad9d14b91fe55f3deb369fe5d9280cb1a01793f81", prev_index: 0, sequence: 4294967294, script_sig: 0x48 0x3045022100ed81ff192e75a3fd2304004dcadb746fa5e24c5031ccfcf21320b0277457c98f02207a986d955c6e0cb35d446a89d3f56100f4d7f67801c31967743a9c8e10615bed01 0x21 0x0349fc4e631e3624a545de3f89f5d8684c7b8138bd94bdd531d2e213bf016b278a }],
        // tx_outs: [PyTxOut { amount: 32454049, script_pubkey: OP_DUP OP_HASH160 0x14 0xbc3b654dca7e56b04dca18f2566cdaf02e8d9ada OP_EQUALVERIFY OP_CHECKSIG }, PyTxOut { amount: 10011545, script_pubkey: OP_DUP OP_HASH160 0x14 0x1c4bc762dd5423e332166702cb75f40df79fea12 OP_EQUALVERIFY OP_CHECKSIG }
        // ], locktime: 410393 }
        let (tx_ins, tx_outs) = self.items();
        let tx_ins: Vec<String> = tx_ins.iter().map(PyTxIn::__repr__).collect();
        let tx_outs: Vec<String> = tx_outs.iter().map(PyTxOut::__repr__).collect();
        format!(
            "PyTx {{ version: {}, tx_ins: [{}], tx_outs: [{}], locktime: {} }}",
            self.version,
            tx_ins.join(", "),
            tx_outs.join(", "),
            self.locktime
        )
    }

    #[allow(clippy::inherent_to_string_shadow_display)]
    fn to_string(&self) -> String {
        self.__repr__()
    }

    // This will only work on post genesis txs
    // This will only work for non coinbase transactions
    fn validate(&self, utxos: Vec<PyTx>) -> PyResult<()> {
        let tx = self.as_tx()?;
        if tx.coinbase() {
            let msg = "Validate can not check coinbase transactions.".to_string();
            return Err(ChainGangError::BadData(msg).into());
        }

        let processed_utxo = build_processed_utxos(&tx, &utxos)?;
        let pregenesis_outputs: HashSet<OutPoint> = HashSet::new();
        Ok(tx.validate(true, true, &processed_utxo, &pregenesis_outputs)?)
    }

    /// Validate with BSV Chronicle activation enforced at ``block_height`` on ``network``.
    ///
    /// ``network`` is one of ``BSV_Mainnet``, ``BSV_Testnet``, or ``BSV_STN``.
    /// Before activation, Chronicle signature types and relaxed rules are disabled;
    /// version > 1 by itself is not rejected. UTXO eras are assumed from spending
    /// height; use validate_with_chronicle_context for complete metadata.
    fn validate_at_height(
        &self,
        utxos: Vec<PyTx>,
        block_height: u64,
        network: &str,
    ) -> PyResult<()> {
        let tx = self.as_tx()?;
        if tx.coinbase() {
            let msg = "Validate can not check coinbase transactions.".to_string();
            return Err(ChainGangError::BadData(msg).into());
        }

        let processed_utxo = build_processed_utxos(&tx, &utxos)?;
        let pregenesis_outputs: HashSet<OutPoint> = HashSet::new();
        let network = parse_network(network)?;
        Ok(tx.validate_at_height(
            true,
            true,
            &processed_utxo,
            &pregenesis_outputs,
            block_height,
            network,
        )?)
    }

    /// Validate using explicit UTXO creation heights and activation configuration.
    /// ``discourage_upgradable_nops`` selects that policy independently. ``None``
    /// follows the node: upgradable NOPs are rejected in policy mode and allowed
    /// with ``consensus_only``.
    /// ``stack_memory_policy_limit`` and ``stack_memory_consensus_limit`` set the
    /// limit on the memory a script's stacks use, in bytes, as the node counts
    /// it. ``None`` keeps the node's defaults: 100 MB in policy mode, no limit
    /// with ``consensus_only``. 0 means no limit, as in the node, and the
    /// policy limit is capped at the consensus limit.
    /// ``script_size_policy_limit`` sets the largest script policy mode runs
    /// after Genesis, in bytes: ``None`` keeps the node's 500 kB, and 0 means
    /// the consensus limit.
    #[pyo3(signature = (utxos, block_height, activation_height, utxo_heights, consensus_only=false, script_num_policy_limit=None, pregenesis_outpoints=None, discourage_upgradable_nops=None, stack_memory_policy_limit=None, stack_memory_consensus_limit=None, script_size_policy_limit=None))]
    #[allow(clippy::too_many_arguments)]
    fn validate_with_chronicle_context(
        &self,
        utxos: Vec<PyTx>,
        block_height: u64,
        activation_height: u64,
        utxo_heights: Vec<(String, u32, u64)>,
        consensus_only: bool,
        script_num_policy_limit: Option<usize>,
        pregenesis_outpoints: Option<Vec<(String, u32)>>,
        discourage_upgradable_nops: Option<bool>,
        stack_memory_policy_limit: Option<u64>,
        stack_memory_consensus_limit: Option<u64>,
        script_size_policy_limit: Option<u64>,
    ) -> PyResult<()> {
        let tx = self.as_tx()?;
        let processed = build_processed_utxos(&tx, &utxos)?;
        let mut heights = HashMap::new();
        for (hash, index, height) in utxo_heights {
            let point = OutPoint {
                hash: Hash256::decode(&hash)?,
                index,
            };
            if heights
                .insert(point, height)
                .is_some_and(|prior| prior != height)
            {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "Conflicting UTXO creation heights for {hash}:{index}"
                )));
            }
        }
        let mut pregenesis = HashSet::new();
        for (hash, index) in pregenesis_outpoints.unwrap_or_default() {
            pregenesis.insert(OutPoint {
                hash: Hash256::decode(&hash)?,
                index,
            });
        }
        let context = crate::chronicle::ChronicleValidationContext::new(
            block_height,
            activation_height,
            &heights,
            script_num_policy_limit,
        )
        .with_stack_memory_limits(stack_memory_policy_limit, stack_memory_consensus_limit)
        .with_script_size_policy_limit(script_size_policy_limit);
        match discourage_upgradable_nops {
            Some(discourage) => tx.validate_with_chronicle_context_and_nop_policy(
                true,
                true,
                &processed,
                &pregenesis,
                &context,
                consensus_only,
                discourage,
            )?,
            None => tx.validate_with_chronicle_context(
                true,
                true,
                &processed,
                &pregenesis,
                &context,
                consensus_only,
            )?,
        }
        Ok(())
    }

    /// Checks the transaction against the node's standardness policy for the
    /// next block, whose era ``use_genesis_rules`` and ``chronicle_active``
    /// give. Raises with the node's reject reason in brackets if it is not
    /// standard. The other arguments are the node's settings, defaulting to
    /// its defaults: ``max_tx_size`` (after Genesis; 0 is the consensus
    /// limit), ``data_carrier``, ``data_carrier_size``,
    /// ``permit_bare_multisig`` and ``accept_non_standard_outputs``. A
    /// mainnet node requires standard transactions; testnet, STN and regtest
    /// nodes do not, by default.
    #[pyo3(signature = (use_genesis_rules=true, chronicle_active=true, max_tx_size=None, data_carrier=true, data_carrier_size=None, permit_bare_multisig=true, accept_non_standard_outputs=true))]
    #[allow(clippy::too_many_arguments)]
    fn check_standard(
        &self,
        use_genesis_rules: bool,
        chronicle_active: bool,
        max_tx_size: Option<u64>,
        data_carrier: bool,
        data_carrier_size: Option<u64>,
        permit_bare_multisig: bool,
        accept_non_standard_outputs: bool,
    ) -> PyResult<()> {
        let tx = self.as_tx()?;
        let defaults = StandardPolicy::default();
        let mut policy = StandardPolicy::default()
            .with_data_carrier(
                data_carrier,
                data_carrier_size.unwrap_or(defaults.data_carrier_size),
            )
            .with_permit_bare_multisig(permit_bare_multisig)
            .with_accept_non_standard_outputs(accept_non_standard_outputs);
        if let Some(size) = max_tx_size {
            policy = policy.with_max_tx_size(size);
        }
        Ok(tx.check_standard(use_genesis_rules, chronicle_active, &policy)?)
    }

    /// Parse Bytes to produce Tx
    // #[new]
    #[classmethod]
    fn parse(_cls: &Bound<'_, PyType>, bytes: &[u8]) -> PyResult<Self> {
        let tx = Tx::read(&mut Cursor::new(&bytes))?;
        let pytx = tx_as_pytx(&tx)?;
        Ok(pytx)
    }

    /// Parse HexStr to produce Tx
    // #[new]
    #[classmethod]
    fn parse_hexstr(_cls: &Bound<'_, PyType>, hexstr: &str) -> PyResult<Self> {
        match hex::decode(hexstr) {
            Ok(bytes) => {
                let tx = Tx::read(&mut Cursor::new(&bytes))?;
                let pytx = tx_as_pytx(&tx)?;
                Ok(pytx)
            }
            Err(e) => {
                let msg = format!("Error decoding hexstr {}", e);
                Err(ChainGangError::BadData(msg).into())
            }
        }
    }
}
