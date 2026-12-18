use pyo3::Bound;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyString},
};

mod py_hd_wallet;
mod py_script;
mod py_spv;
mod py_stack;
mod py_tx;
mod py_wallet;

use crate::{
    messages::Tx,
    network::Network,
    python::{
        py_hd_wallet::{
            py_bip32_path, py_bip44_path, py_bsv_coin_type, py_derive_extended_key,
            py_mnemonic_to_seed, py_watch_bip32_path, py_watch_bip44_path, PyHdWallet,
            PyHdWatchWallet,
        },
        py_script::PyScript,
        py_spv::{PyBeef, PyMerklePath, PyTscProof},
        py_stack::{decode_num_stack, PyStack},
        py_tx::{PyTx, PyTxIn, PyTxOut},
        py_wallet::{
            address_to_public_key_hash, bytes_to_wif, generate_wif, p2pkh_pyscript, wif_to_bytes,
            PyWallet,
        },
    },
    script::{
        check_final_stack, stack::Stack, stopped_at_break, two_phase_stacks, Checker, Script,
        TransactionlessChecker, TxVersionChecker, ZChecker, ZVersionChecker, NO_FLAGS,
    },
    transaction::sighash::{
        sig_hash_preimage, sig_hash_preimage_checksig_index, uses_constant_digest, SigHashCache,
    },
    util::{hash160, sha256d, ChainGangError, Hash256},
    wallet::{
        create_sighash, create_sighash_checksig_index, public_key_to_address, MAIN_PRIVATE_KEY,
        TEST_PRIVATE_KEY,
    },
};

/// Byte buffer type used across the Python bindings
pub type Bytes = Vec<u8>;

fn parse_z_bytes(sig_hash: &[u8]) -> PyResult<Hash256> {
    let z_array: [u8; 32] = sig_hash.try_into().map_err(|_| {
        PyErr::new::<pyo3::exceptions::PyValueError, _>("z_bytes must be exactly 32 bytes long")
    })?;
    Ok(Hash256(z_array))
}

fn eval_script_with_stack(
    script: &Script,
    z: Option<Hash256>,
    tx_version: Option<i32>,
    start_at: Option<usize>,
    break_at: Option<usize>,
    main_stack: Option<Stack>,
    alternative_stack: Option<Stack>,
) -> Result<(Stack, Stack, Option<usize>), ChainGangError> {
    match (z, tx_version) {
        (Some(z), Some(tx_version)) => {
            let mut checker = ZVersionChecker { z, tx_version };
            script.eval_with_stack(
                &mut checker,
                NO_FLAGS,
                start_at,
                break_at,
                main_stack,
                alternative_stack,
            )
        }
        (Some(z), None) => {
            let mut checker = ZChecker { z };
            script.eval_with_stack(
                &mut checker,
                NO_FLAGS,
                start_at,
                break_at,
                main_stack,
                alternative_stack,
            )
        }
        (None, Some(tx_version)) => {
            let mut checker = TxVersionChecker { tx_version };
            script.eval_with_stack(
                &mut checker,
                NO_FLAGS,
                start_at,
                break_at,
                main_stack,
                alternative_stack,
            )
        }
        (None, None) => {
            let mut checker = TransactionlessChecker {};
            script.eval_with_stack(
                &mut checker,
                NO_FLAGS,
                start_at,
                break_at,
                main_stack,
                alternative_stack,
            )
        }
    }
}

/// Two-phase evaluation, stopping at byte offset `break_at` of the locking
/// script if given. The final-stack checks are made only when the locking
/// script ran to its end, which the returned bool says.
fn eval_two_phase_with_checker(
    unlock: &[u8],
    lock: &[u8],
    z: Option<Hash256>,
    tx_version: i32,
    break_at: Option<usize>,
) -> Result<(Stack, Stack, Option<usize>, bool), ChainGangError> {
    fn run<T: Checker>(
        unlock: &[u8],
        lock: &[u8],
        checker: &mut T,
        break_at: Option<usize>,
    ) -> Result<(Stack, Stack, Option<usize>, bool), ChainGangError> {
        let (stack, alt_stack, stopped_at) =
            two_phase_stacks(unlock, lock, checker, NO_FLAGS, break_at)?;
        let ran_to_end = !stopped_at_break(stopped_at, break_at, lock.len());
        if ran_to_end {
            check_final_stack(&stack, checker, NO_FLAGS)?;
        }
        Ok((stack, alt_stack, stopped_at, ran_to_end))
    }
    match z {
        Some(z) => run(
            unlock,
            lock,
            &mut ZVersionChecker { z, tx_version },
            break_at,
        ),
        None => run(unlock, lock, &mut TxVersionChecker { tx_version }, break_at),
    }
}

#[pyfunction(name = "p2pkh_script")]
fn py_p2pkh_pyscript(h160: &[u8]) -> PyScript {
    p2pkh_pyscript(h160)
}

/// Python binding: returns the HASH160 (RIPEMD160 of SHA256) of `data`
#[pyfunction(name = "hash160")]
pub fn py_hash160(py: Python, data: &[u8]) -> Py<PyAny> {
    let result = hash160(data).0;
    PyBytes::new(py, &result).into()
}

/// Python binding: returns the double-SHA256 (SHA256d) of `data`
#[pyfunction(name = "hash256d")]
pub fn py_hash256d(py: Python, data: &[u8]) -> Py<PyAny> {
    let result = sha256d(data).0;
    PyBytes::new(py, &result).into()
}

/// Python binding: decodes a base58 address into its public key hash bytes
#[pyfunction(name = "address_to_public_key_hash")]
pub fn py_address_to_public_key_hash(py: Python, address: &str) -> PyResult<Py<PyAny>> {
    let result = address_to_public_key_hash(address)?;
    Ok(PyBytes::new(py, &result).into())
}

/// Python binding: encodes a public key as a base58 address for the given network
#[pyfunction(name = "public_key_to_address")]
pub fn py_public_key_to_address(public_key: &[u8], network: &str) -> PyResult<String> {
    // network conversion
    let network_type: Network = network.parse()?;
    Ok(public_key_to_address(public_key, network_type)?)
}

/// py_script_eval evaluates bitcoin script
/// Where
///  * py_script - the script to execute
///  * break_at - the instruction to stop at, or None
///  * z - the sig_hash of the transaction as bytes, or None
///  * tx_version - optional transaction version for Chronicle opcodes
#[pyfunction]
#[pyo3(signature = (py_script, break_at=None, z=None, tx_version=None))]
fn py_script_eval(
    py_script: &[u8],
    break_at: Option<usize>,
    z: Option<&[u8]>,
    tx_version: Option<i32>,
) -> PyResult<(Stack, Stack, Option<usize>)> {
    let mut script = Script::new();
    script.append_slice(py_script);
    let z_hash = match z {
        Some(sig_hash) => Some(parse_z_bytes(sig_hash)?),
        None => None,
    };
    eval_script_with_stack(&script, z_hash, tx_version, None, break_at, None, None)
        .map_err(Into::into)
}

#[pyfunction]
#[pyo3(signature = (py_script, start_at=None, break_at=None, z=None, stack_param=None, alt_stack_param=None, tx_version=None))]
fn py_script_eval_pystack(
    py_script: &[u8],
    start_at: Option<usize>,
    break_at: Option<usize>,
    z: Option<&[u8]>,
    stack_param: Option<PyStack>,
    alt_stack_param: Option<PyStack>,
    tx_version: Option<i32>,
) -> PyResult<(PyStack, PyStack, Option<usize>)> {
    let mut script = Script::new();
    script.append_slice(py_script);
    let main_stack = stack_param.map(|py_stack_main| py_stack_main.to_stack());
    let alternative_stack = alt_stack_param.map(|alt_stack_param| alt_stack_param.to_stack());
    let z_hash = match z {
        Some(sig_hash) => Some(parse_z_bytes(sig_hash)?),
        None => None,
    };
    let (main_stack, alt_stack, prog_counter) = eval_script_with_stack(
        &script,
        z_hash,
        tx_version,
        start_at,
        break_at,
        main_stack,
        alternative_stack,
    )?;

    let optional_i = match break_at {
        Some(_) => prog_counter,
        None => None,
    };

    Ok((
        PyStack::from_stack(main_stack),
        PyStack::from_stack(alt_stack),
        optional_i,
    ))
}

/// Evaluates unlock and lock scripts in separate phases (Chronicle, `tx.version > 1`).
///
/// The locking script stops at byte offset `break_at`, if given, after the
/// unlocking script has run; the final-stack checks are then skipped unless
/// it reached the end. Returns the stacks, where evaluation stopped, and
/// whether it ran to the end (a script ended by `OP_RETURN` did).
#[pyfunction]
#[pyo3(signature = (unlock, lock, tx_version, z=None, stack_param=None, alt_stack_param=None, break_at=None))]
fn py_script_eval_two_phase_pystack(
    unlock: &[u8],
    lock: &[u8],
    tx_version: i32,
    z: Option<&[u8]>,
    stack_param: Option<PyStack>,
    alt_stack_param: Option<PyStack>,
    break_at: Option<usize>,
) -> PyResult<(PyStack, PyStack, Option<usize>, bool)> {
    if tx_version <= 1 {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "two-phase eval requires tx_version > 1",
        ));
    }
    let main_stack = stack_param.map(|py_stack_main| py_stack_main.to_stack());
    let alternative_stack = alt_stack_param.map(|alt_stack_param| alt_stack_param.to_stack());
    if main_stack.is_some() || alternative_stack.is_some() {
        return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(
            "two-phase eval does not accept initial stacks",
        ));
    }
    let z_hash = match z {
        Some(sig_hash) => Some(parse_z_bytes(sig_hash)?),
        None => None,
    };
    let (main_stack, alt_stack, stopped_at, ran_to_end) =
        eval_two_phase_with_checker(unlock, lock, z_hash, tx_version, break_at)?;
    Ok((
        PyStack::from_stack(main_stack),
        PyStack::from_stack(alt_stack),
        stopped_at,
        ran_to_end,
    ))
}

/// `py_eval_input`'s result: the main and alt stacks, where evaluation
/// stopped, whether it ran to the end, and the final-stack error
type InputEvaluationTuple = (PyStack, PyStack, Option<usize>, bool, Option<String>);

/// Evaluates input `index` of `tx`, spending its output in `prev_tx`, as
/// `Tx.validate` does (`Tx::eval_input`): each `OP_CHECKSIG` hashes `tx` for
/// its own signature's sighash type.
///
/// Returns the main and alt stacks, where in the locking script evaluation
/// stopped if given `break_at`, whether it ran to the end, and the error the
/// final-stack checks give, if any, when it did. A script error is raised.
#[pyfunction]
#[pyo3(signature = (tx, index, prev_tx, break_at=None))]
fn py_eval_input(
    tx: &PyTx,
    index: usize,
    prev_tx: &PyTx,
    break_at: Option<usize>,
) -> PyResult<InputEvaluationTuple> {
    let tx = tx.as_tx()?;
    let prev_tx = prev_tx.as_tx()?;
    let Some(tx_in) = tx.inputs.get(index) else {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "index {index} is out of range for a transaction with {} inputs",
            tx.inputs.len()
        )));
    };
    if tx_in.prev_output.hash != prev_tx.hash() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "input {index} spends {}, not prev_tx {}",
            tx_in.prev_output.hash.encode(),
            prev_tx.hash().encode()
        )));
    }
    let Some(prev_out) = prev_tx.outputs.get(tx_in.prev_output.index as usize) else {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "input {index} spends output {} of prev_tx, which has {} outputs",
            tx_in.prev_output.index,
            prev_tx.outputs.len()
        )));
    };
    let evaluation = tx.eval_input(index, prev_out, break_at)?;
    let (ran_to_end, final_error) = match evaluation.final_stack {
        None => (false, None),
        Some(result) => (true, result.err().map(|e| e.to_string())),
    };
    Ok((
        PyStack::from_stack(evaluation.stack),
        PyStack::from_stack(evaluation.alt_stack),
        evaluation.stopped_at,
        ran_to_end,
        final_error,
    ))
}

/// Return the transaction data prior to the hash function
///
/// # Arguments
///
/// * `tx` - Spending transaction
/// * `index` - Spending input index
/// * `script_pubkey` - The lock_script of the output being spent. This may be a subset of the
///   lock_script if OP_CODESEPARATOR is used.
/// * `satoshis` - The satoshi amount in the output being spent
/// * `sighash_flags` - Sighash flags

#[pyfunction(name = "sig_hash_preimage")]
pub fn py_sig_hash_preimage(
    _py: Python,
    tx: &PyTx,
    index: usize,
    script_pubkey: PyScript,
    prev_amount: i64,
    sighash_flags: u8,
) -> PyResult<Py<PyAny>> {
    let input_tx: Tx = tx.as_tx()?;
    let prev_lock_script: Script = script_pubkey.as_script();

    let mut cache = SigHashCache::new();
    let sigh_hash = sig_hash_preimage(
        &input_tx,
        index,
        &prev_lock_script.0,
        prev_amount,
        sighash_flags,
        &mut cache,
    );
    let bytes = PyBytes::new(_py, &sigh_hash?);
    Ok(bytes.into())
}

/// Return the transaction data prior to the hash function
///
/// # Arguments
///
/// * `tx` - Spending transaction
/// * `index` - Spending input index
/// * `script_pubkey` - The lock_script of the output being spent.
/// * `checksig_index` - index of the checksig to be used
/// * `satoshis` - The satoshi amount in the output being spent
/// * `sighash_flags` - Sighash flags
#[pyfunction(name = "sig_hash_preimage_checksig_index")]
pub fn py_sig_hash_preimage_checksig_index(
    _py: Python,
    tx: &PyTx,
    index: usize,
    script_pubkey: PyScript,
    checksig_index: usize,
    prev_amount: i64,
    sighash_flags: u8,
) -> PyResult<Py<PyAny>> {
    let input_tx: Tx = tx.as_tx()?;
    let prev_lock_script: Script = script_pubkey.as_script();

    let mut cache = SigHashCache::new();
    let sigh_hash = sig_hash_preimage_checksig_index(
        &input_tx,
        index,
        &prev_lock_script.0,
        checksig_index,
        prev_amount,
        sighash_flags,
        &mut cache,
    );
    let bytes = PyBytes::new(_py, &sigh_hash?);
    Ok(bytes.into())
}

/// Generates a transaction digest
///
/// # Arguments
///
/// * `tx` - Spending transaction
/// * `index` - Spending input index
/// * `script_pubkey` - The lock_script of the output being spent. This may be a subset of the
///   lock_script if OP_CODESEPARATOR is used.
/// * `satoshis` - The satoshi amount in the output being spent
/// * `sighash_flags` - Sighash flags
#[pyfunction(name = "sig_hash")]
pub fn py_sig_hash(
    _py: Python,
    tx: &PyTx,
    index: usize,
    script_pubkey: PyScript,
    prev_amount: i64,
    sighash_flags: u8,
) -> PyResult<Py<PyAny>> {
    let input_tx = tx.as_tx()?;
    if uses_constant_digest(&input_tx, index, u32::from(sighash_flags)) {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "refusing to return an OTDA constant digest for signing",
        ));
    }
    let prev_lock_script = script_pubkey.as_script();

    let full_sig_hash = create_sighash(
        &input_tx,
        index,
        &prev_lock_script,
        prev_amount,
        sighash_flags,
    );

    let bytes = PyBytes::new(_py, &full_sig_hash?.0);
    Ok(bytes.into())
}

/// Generates a transaction digest
///
/// # Arguments
///
/// * `tx` - Spending transaction
/// * `index` - Spending input index
/// * `script_pubkey` - The lock_script of the output being spent.
/// * `checksig_index` - index of the checksig to be used
/// * `satoshis` - The satoshi amount in the output being spent
/// * `sighash_flags` - Sighash flags
#[pyfunction(name = "sig_hash_checksig_index")]
pub fn py_sig_hash_checksig_index(
    _py: Python,
    tx: &PyTx,
    index: usize,
    script_pubkey: PyScript,
    checksig_index: usize,
    prev_amount: i64,
    sighash_flags: u8,
) -> PyResult<Py<PyAny>> {
    let input_tx = tx.as_tx()?;
    if uses_constant_digest(&input_tx, index, u32::from(sighash_flags)) {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "refusing to return an OTDA constant digest for signing",
        ));
    }
    let prev_lock_script = script_pubkey.as_script();

    let full_sig_hash = create_sighash_checksig_index(
        &input_tx,
        index,
        &prev_lock_script,
        checksig_index,
        prev_amount,
        sighash_flags,
    );

    let bytes = PyBytes::new(_py, &full_sig_hash?.0);
    Ok(bytes.into())
}

/// A secret string handed to Python. Python gets its own `str`, which no Rust
/// code can wipe; the Rust copy, which pyo3 would otherwise drop as is, is
/// wiped when the caller's `Zeroizing` is dropped.
pub(crate) fn secret_str<'py>(py: Python<'py>, secret: &str) -> Bound<'py, PyString> {
    PyString::new(py, secret)
}

/// Python binding: decodes a WIF-encoded private key into its raw key bytes
#[pyfunction(name = "wif_to_bytes")]
pub fn py_wif_to_bytes(py: Python, wif: &str) -> PyResult<Py<PyAny>> {
    let key_bytes = wif_to_bytes(wif)?;
    let bytes = PyBytes::new(py, &key_bytes);
    Ok(bytes.into())
}

/// Python binding: encodes raw private key bytes as WIF for the given network
#[pyfunction(name = "bytes_to_wif")]
pub fn py_bytes_to_wif<'py>(
    py: Python<'py>,
    key_bytes: &[u8],
    network: &str,
) -> PyResult<Bound<'py, PyString>> {
    // network conversion
    let network_prefix = match network {
        "BSV_Mainnet" => MAIN_PRIVATE_KEY,
        "BSV_Testnet" => TEST_PRIVATE_KEY,
        _ => {
            let msg = format!("Unknown network: {}", network);
            return Err(ChainGangError::BadData(msg).into());
        }
    };
    Ok(secret_str(py, &bytes_to_wif(key_bytes, network_prefix)))
}

/// Python binding: deterministically derives a WIF private key from a password and nonce
#[pyfunction(name = "wif_from_pw_nonce")]
#[pyo3(signature = (password, nonce, network=None))]
pub fn py_generate_wif_from_pw_nonce<'py>(
    py: Python<'py>,
    password: &str,
    nonce: &str,
    network: Option<&str>,
) -> PyResult<Bound<'py, PyString>> {
    // Absent means testnet, as before. A name that is present but unrecognised
    // is an error rather than a guess: it used to fall back to testnet here and
    // to mainnet inside generate_wif, so the answer depended on the caller.
    let network = network.unwrap_or("BSV_Testnet");
    let network: Network = network.parse()?;
    Ok(secret_str(py, &generate_wif(password, nonce, network)?))
}

/// A Python module for interacting with the Rust chain-gang BSV script interpreter
#[pymodule]
#[pyo3(name = "tx_engine")]
fn chain_gang(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(py_script_eval, m)?)?;
    m.add_function(wrap_pyfunction!(py_p2pkh_pyscript, m)?)?;
    m.add_function(wrap_pyfunction!(py_hash160, m)?)?;
    m.add_function(wrap_pyfunction!(py_hash256d, m)?)?;
    m.add_function(wrap_pyfunction!(py_address_to_public_key_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_public_key_to_address, m)?)?;
    m.add_function(wrap_pyfunction!(py_sig_hash_preimage, m)?)?;
    m.add_function(wrap_pyfunction!(py_sig_hash_preimage_checksig_index, m)?)?;
    m.add_function(wrap_pyfunction!(py_sig_hash, m)?)?;
    m.add_function(wrap_pyfunction!(py_sig_hash_checksig_index, m)?)?;
    m.add_function(wrap_pyfunction!(py_wif_to_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(py_bytes_to_wif, m)?)?;
    m.add_function(wrap_pyfunction!(py_generate_wif_from_pw_nonce, m)?)?;
    m.add_function(wrap_pyfunction!(decode_num_stack, m)?)?;
    m.add_function(wrap_pyfunction!(py_script_eval_pystack, m)?)?;
    m.add_function(wrap_pyfunction!(py_script_eval_two_phase_pystack, m)?)?;
    m.add_function(wrap_pyfunction!(py_eval_input, m)?)?;
    // Script
    m.add_class::<PyScript>()?;

    // Tx classes
    m.add_class::<PyTxIn>()?;
    m.add_class::<PyTxOut>()?;
    m.add_class::<PyTx>()?;
    m.add_function(wrap_pyfunction!(py_mnemonic_to_seed, m)?)?;
    m.add_function(wrap_pyfunction!(py_derive_extended_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_bip32_path, m)?)?;
    m.add_function(wrap_pyfunction!(py_bip44_path, m)?)?;
    m.add_function(wrap_pyfunction!(py_bsv_coin_type, m)?)?;
    m.add_function(wrap_pyfunction!(py_watch_bip32_path, m)?)?;
    m.add_function(wrap_pyfunction!(py_watch_bip44_path, m)?)?;
    // Wallet class
    m.add_class::<PyWallet>()?;
    m.add_class::<PyHdWallet>()?;
    m.add_class::<PyHdWatchWallet>()?;
    // stack class
    m.add_class::<PyStack>()?;
    // SPV proofs
    m.add_class::<PyTscProof>()?;
    m.add_class::<PyMerklePath>()?;
    m.add_class::<PyBeef>()?;

    // Script-number-length limits — defined once here in the Rust core; the
    // pure-Python engine imports these (see engine/util.py) so they can't drift.
    m.add(
        "MAX_SCRIPT_NUM_LENGTH_BEFORE_GENESIS",
        crate::script::MAX_SCRIPT_NUM_LENGTH_PREGENESIS,
    )?;
    m.add(
        "MAX_SCRIPT_NUM_LENGTH_AFTER_GENESIS",
        crate::script::MAX_SCRIPT_NUM_LENGTH_GENESIS,
    )?;
    m.add(
        "MAX_SCRIPT_NUM_LENGTH_CHRONICLE",
        crate::script::MAX_SCRIPT_NUM_LENGTH_CHRONICLE,
    )?;
    Ok(())
}
