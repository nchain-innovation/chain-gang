//! bitcoin-sv's `tx_valid.json` and `tx_invalid.json`, every row, run through
//! chain-gang's transaction validation.
//!
//! Both files are the node's, verbatim (see `tests/data/README.md`). Each row
//! is a serialized transaction, the outputs its inputs spend (outpoint,
//! locking script, and sometimes an amount), and one or more sets of script
//! flags. The node's harness (`RunTests` in `transaction_tests.cpp`) checks a
//! row in two steps:
//!
//! 1. `CheckRegularTransaction`, or `CheckCoinbase` for a coinbase, as before
//!    Genesis: inputs and outputs present, output values in range, no
//!    duplicate or null outpoint, the coinbase script length.
//! 2. For each flag set, `VerifyScript` on every input, with the amount the
//!    row gives or 0.
//!
//! A row in `tx_valid.json` must pass step 1 and step 2 under every flag set.
//! A row in `tx_invalid.json` must fail step 1, or fail step 2 under every
//! flag set.
//!
//! Here a regular transaction goes through
//! `Tx::validate_with_chronicle_context_and_nop_policy` once per flag set,
//! with the flags mapped as `tests/script_vectors.rs` maps them
//! (`common::Mode`). A coinbase cannot: `Tx::validate` refuses one. It goes
//! into a block of its own through `Block::validate_unmined`, which runs the
//! node's `CheckCoinbase` checks.
//!
//! The node's harness never compares input and output values. chain-gang's
//! validation does, and most rows give no amount, which the node takes as 0.
//! No row sets `SIGHASH_FORKID`, so no amount enters a signature hash. Where
//! the inputs fall short of the outputs, the shortfall is credited to the
//! first input that has no amount, and the verdict is about the scripts, as
//! the node's is.
//!
//! Each row is compared once per flag set. Of `tx_valid.json`'s 178 pairs
//! of a row and a flag set, 122 are accepted. The other 56 are rejected
//! under a rule that the harness leaves off but the node's own validation
//! applies; they are listed under that rule in `MODELLING_GAPS`. All 88 of
//! `tx_invalid.json`'s pairs are rejected. Seven of them only for low S,
//! which their flags leave off, and are listed in `AGREE_FOR_ANOTHER_REASON`.
//! `KNOWN_DIFFERENCES` is for pairs where chain-gang appears to be wrong, and
//! is empty.
//!
//! The test fails if an unlisted pair disagrees with the node, if an
//! unlisted invalid pair is rejected only for a signature rule its flags
//! leave off, or if a listed pair is not rejected with an error its reason
//! names.

mod common;

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{Block, BlockHeader, OutPoint, Tx, TxOut};
use chain_gang::network::Network;
use chain_gang::script::Script;
use chain_gang::util::{Hash256, Serializable};
use common::{parse_script, Mode, OPTIONAL_ENV};
use linked_hash_map::LinkedHashMap;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

/// Test rows in each vendored file, so a refreshed file is noticed.
const VALID_ROWS: usize = 93;
const INVALID_ROWS: usize = 68;

/// An output a row's transaction spends.
struct Prevout {
    outpoint: OutPoint,
    lock: String,
    /// The node takes a missing amount as 0.
    satoshis: Option<i64>,
}

/// One test row of a file.
struct Row {
    /// Index in the file's top-level array, which is how rows are named here.
    index: usize,
    prevouts: Vec<Prevout>,
    tx_hex: String,
    flag_sets: Vec<String>,
    /// The comment rows just above this one.
    comment: String,
}

fn vector_path(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    if path.exists() {
        return Some(path);
    }
    assert!(
        std::env::var(OPTIONAL_ENV).as_deref() == Ok("1"),
        "{} is missing; set {OPTIONAL_ENV}=1 to skip vendored vectors",
        path.display()
    );
    None
}

fn load_rows(path: &PathBuf) -> Vec<Row> {
    let all: Vec<Vec<serde_json::Value>> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut rows = Vec::new();
    let mut comment = Vec::new();
    for (index, row) in all.iter().enumerate() {
        let Some(serde_json::Value::Array(inputs)) = row.first() else {
            // A comment row: a single string
            comment.push(row[0].as_str().expect("comment").to_string());
            continue;
        };
        assert_eq!(row.len(), 3, "row {index}");
        let prevouts = inputs
            .iter()
            .map(|input| {
                let input = input.as_array().expect("prevout array");
                assert!((3..=4).contains(&input.len()), "row {index}");
                // `COutPoint(uint256S(..), vinput[1].get_int())`: -1 is the
                // null outpoint's index, 0xffffffff.
                let n = input[1].as_i64().expect("prevout index");
                Prevout {
                    outpoint: OutPoint {
                        hash: Hash256::decode(input[0].as_str().unwrap()).unwrap(),
                        index: n as u32,
                    },
                    lock: input[2].as_str().unwrap().to_string(),
                    satoshis: input.get(3).map(|v| v.as_i64().expect("amount")),
                }
            })
            .collect();
        let flag_sets = match &row[2] {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(a) => {
                assert!(!a.is_empty(), "row {index}");
                a.iter().map(|f| f.as_str().unwrap().to_string()).collect()
            }
            other => panic!("row {index}: flags {other}"),
        };
        rows.push(Row {
            index,
            prevouts,
            tx_hex: row[1].as_str().unwrap().to_string(),
            flag_sets,
            comment: comment.join(" "),
        });
        comment.clear();
    }
    rows
}

/// The flag set's verdict: `Ok` if chain-gang accepts the row's transaction
/// under it, or the error (or panic) if not.
fn chain_gang_verdict(row: &Row, tx: &Tx, flags: &str) -> Result<(), String> {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if tx.coinbase() {
            coinbase_verdict(tx)
        } else {
            regular_verdict(row, tx, flags)
        }
    }));
    match outcome {
        Ok(result) => result,
        Err(panic) => Err(format!(
            "PANIC: {}",
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        )),
    }
}

/// A regular transaction, as `script_vectors.rs` runs a row: the spending
/// height and every output's creation height at Chronicle's activation, with
/// BIP16 as the row's `P2SH` flag says.
fn regular_verdict(row: &Row, tx: &Tx, flags: &str) -> Result<(), String> {
    let mode = Mode::from_flags(flags);
    assert!(
        !mode.require_forkid,
        "row {}: amounts would be signed, so they cannot be made up",
        row.index
    );
    let mut utxos = LinkedHashMap::new();
    for prevout in &row.prevouts {
        utxos.insert(
            prevout.outpoint.clone(),
            TxOut {
                satoshis: prevout.satoshis.unwrap_or(0),
                lock_script: Script(parse_script(&prevout.lock)),
            },
        );
    }
    // The node's harness never compares values; cover the outputs with the
    // first input that has no amount, so only the scripts decide.
    let total_out: i64 = tx.outputs.iter().map(|o| o.satoshis).sum();
    let total_in: i64 = utxos.values().map(|o| o.satoshis).sum();
    if total_in < total_out {
        if let Some(prevout) = row.prevouts.iter().find(|p| p.satoshis.is_none()) {
            utxos.get_mut(&prevout.outpoint).unwrap().satoshis = total_out - total_in;
        }
    }
    let pregenesis: HashSet<OutPoint> = if mode.pregenesis_output {
        utxos.keys().cloned().collect()
    } else {
        HashSet::new()
    };
    let heights: HashMap<OutPoint, u64> = utxos.keys().map(|o| (o.clone(), 0)).collect();
    let context = ChronicleValidationContext::new(0, 0, &heights, None).with_p2sh_active(mode.p2sh);
    tx.validate_with_chronicle_context_and_nop_policy(
        mode.require_forkid,
        mode.genesis_tx,
        &utxos,
        &pregenesis,
        &context,
        !mode.policy,
        mode.discourage_upgradable_nops,
    )
    .map_err(|e| e.to_string())
}

/// A coinbase, as the only transaction of an unmined regtest block at height
/// 0: `CheckCoinbase` without the rules a coinbase meets only in a chain.
fn coinbase_verdict(tx: &Tx) -> Result<(), String> {
    let mut block = Block {
        header: BlockHeader {
            version: 1,
            prev_hash: Hash256([0; 32]),
            merkle_root: Hash256([0; 32]),
            timestamp: 0,
            bits: 0x207fffff,
            nonce: 0,
        },
        txns: vec![tx.clone()],
    };
    block.header.merkle_root = block.merkle_root();
    block
        .validate_unmined(
            0,
            Network::BSV_Regtest,
            &[],
            &LinkedHashMap::new(),
            &HashSet::new(),
        )
        .map_err(|e| e.to_string())
}

/// Errors from the signature rules chain-gang always enforces.
const HIGH_S: &str = "S value is unnecessarily high";
const NON_CANONICAL_DER: &str = "Non-canonical DER signature";
const NULLFAIL: &str = "NULLFAIL";
/// k256's own error, which strict key encoding gives for an empty key.
const BAD_KEY: &str = "K256 ecdsa Error";

/// Pairs of a row and one of its flag sets that are listed under a reason.
struct Listed {
    why: &'static str,
    file: &'static str,
    /// A listed pair must be rejected with one of these, so that one that
    /// starts failing for another reason is not hidden by the list.
    errors: &'static [&'static str],
    pairs: &'static [(usize, &'static str)],
}

/// Pairs in `tx_valid.json` that chain-gang rejects because of a rule the
/// node's harness leaves off but the node's own validation applies. These
/// say nothing against chain-gang.
const MODELLING_GAPS: &[Listed] = &[
    Listed {
        why: "chain-gang always enforces strict DER, strict signature and key \
              encoding, low S and NULLFAIL. The node applies them to every \
              block from the BIP66, UAHF and DAA heights (its \
              GetBlockScriptFlags); these rows run without them.",
        file: "tx_valid.json",
        errors: &[HIGH_S, NON_CANONICAL_DER, NULLFAIL, BAD_KEY],
        pairs: &[
            (9, "P2SH"),
            (9, "P2SH,UTXO_AFTER_GENESIS"),
            (13, "P2SH,UTXO_AFTER_GENESIS,NULLDUMMY"),
            (16, "P2SH"),
            (16, "P2SH,UTXO_AFTER_GENESIS"),
            (18, "P2SH"),
            (18, "P2SH,UTXO_AFTER_GENESIS"),
            (20, "P2SH"),
            (20, "P2SH,UTXO_AFTER_GENESIS"),
            (23, "P2SH"),
            (23, "P2SH,UTXO_AFTER_GENESIS"),
            (30, "P2SH"),
            (30, "P2SH,UTXO_AFTER_GENESIS"),
            (38, "P2SH"),
            (41, "P2SH"),
            (43, "P2SH"),
            (53, "P2SH"),
            (53, "P2SH,UTXO_AFTER_GENESIS"),
            (55, "P2SH"),
            (55, "P2SH,UTXO_AFTER_GENESIS"),
            (60, "P2SH"),
            (64, "P2SH"),
            (64, "P2SH,UTXO_AFTER_GENESIS"),
            (68, "P2SH"),
            (68, "P2SH,UTXO_AFTER_GENESIS"),
            (69, "P2SH"),
            (69, "P2SH,UTXO_AFTER_GENESIS"),
            (70, "P2SH"),
            (70, "P2SH,UTXO_AFTER_GENESIS"),
            (73, "P2SH"),
            (73, "P2SH,UTXO_AFTER_GENESIS"),
            (74, "P2SH"),
            (74, "P2SH,UTXO_AFTER_GENESIS"),
            (76, "P2SH"),
            (76, "P2SH,UTXO_AFTER_GENESIS"),
            (78, "P2SH"),
            (78, "P2SH,UTXO_AFTER_GENESIS"),
            (80, "P2SH"),
            (80, "P2SH,UTXO_AFTER_GENESIS"),
            (84, "P2SH"),
            (86, "P2SH"),
            (88, "P2SH"),
            (90, "P2SH"),
            (93, "P2SH"),
            (97, "P2SH"),
            (97, "P2SH,UTXO_AFTER_GENESIS"),
            (125, "P2SH"),
            (125, "P2SH,UTXO_AFTER_GENESIS"),
            (182, "P2SH"),
            (188, "P2SH"),
        ],
    },
    Listed {
        why: "After Genesis an unlocking script must be push-only: the node \
              adds SIGPUSHONLY to a post-Genesis transaction's flags, and \
              chain-gang requires it. The harness never sets that flag.",
        file: "tx_valid.json",
        errors: &["Unlock script must be push-only"],
        pairs: &[
            (84, "P2SH,UTXO_AFTER_GENESIS"),
            (86, "P2SH,UTXO_AFTER_GENESIS"),
            (88, "P2SH,UTXO_AFTER_GENESIS"),
            (90, "P2SH,UTXO_AFTER_GENESIS"),
            (119, "P2SH,UTXO_AFTER_GENESIS,CHECKLOCKTIMEVERIFY"),
        ],
    },
    Listed {
        why: "After Genesis a transaction may not create a P2SH output \
              (bad-txns-vout-p2sh). The harness checks the transaction itself \
              as before Genesis, whatever the flags.",
        file: "tx_valid.json",
        errors: &["P2SH sunsetted"],
        pairs: &[(93, "P2SH,UTXO_AFTER_GENESIS")],
    },
];

/// Pairs where chain-gang gives a different verdict from the node under the
/// same rules: chain-gang appears to be wrong. Each is a fix to make, after
/// which its pairs come off this list.
const KNOWN_DIFFERENCES: &[Listed] = &[];

/// Pairs in `tx_invalid.json` that chain-gang rejects, as the node does, but
/// only for low S, a rule these flags leave off. Each row is invalid for
/// another reason, a signature that does not match, which these pairs do not
/// reach. They are listed so that every other invalid pair is known to be
/// rejected for a reason its flags allow.
const AGREE_FOR_ANOTHER_REASON: &[Listed] = &[Listed {
    why: "Rejected for a high S before the signature is checked.",
    file: "tx_invalid.json",
    errors: &[HIGH_S],
    pairs: &[
        (6, "P2SH"),
        (42, "P2SH"),
        (42, "P2SH,UTXO_AFTER_GENESIS"),
        (63, "P2SH"),
        (63, "P2SH,UTXO_AFTER_GENESIS"),
        (140, "P2SH"),
        (149, "P2SH"),
    ],
}];

/// Runs one file and returns what does not match the lists.
fn run_file(name: &str, should_be_valid: bool, row_count: usize) -> Vec<String> {
    let Some(path) = vector_path(name) else {
        return Vec::new();
    };
    let rows = load_rows(&path);
    assert_eq!(rows.len(), row_count, "{name}");

    let mut listed: BTreeMap<(usize, &str), &Listed> = BTreeMap::new();
    for entry in MODELLING_GAPS
        .iter()
        .chain(KNOWN_DIFFERENCES)
        .chain(AGREE_FOR_ANOTHER_REASON)
        .filter(|entry| entry.file == name)
    {
        for (index, flags) in entry.pairs {
            assert!(
                listed.insert((*index, flags), entry).is_none(),
                "{name} row {index} [{flags}] is listed twice"
            );
            assert!(
                rows.iter()
                    .any(|row| row.index == *index && row.flag_sets.iter().any(|f| f == flags)),
                "{name} row {index} [{flags}] is listed but is not in the file"
            );
        }
    }

    let mut problems = Vec::new();
    for row in &rows {
        let bytes = hex::decode(&row.tx_hex).expect("transaction hex");
        let tx = Tx::read(&mut Cursor::new(&bytes))
            .unwrap_or_else(|e| panic!("{name} row {}: {e:?}", row.index));
        for flags in &row.flag_sets {
            let verdict = chain_gang_verdict(row, &tx, flags);
            let describe = || {
                format!(
                    "{name} row {} [{flags}]: {verdict:?} — {}",
                    row.index, row.comment
                )
            };
            match listed.get(&(row.index, flags.as_str())) {
                Some(entry) => {
                    let as_listed = verdict
                        .as_ref()
                        .is_err_and(|e| entry.errors.iter().any(|x| e.contains(x)));
                    if !as_listed {
                        problems.push(format!(
                            "listed, but not rejected as the list says: {} (listed as: {})",
                            describe(),
                            entry.why
                        ));
                    }
                }
                None if verdict.is_ok() != should_be_valid => {
                    problems.push(format!("disagrees with the node: {}", describe()));
                }
                // A rejection for a rule the flags leave off would agree with
                // the node without testing what the row is about.
                None if !should_be_valid
                    && verdict.as_ref().is_err_and(|e| {
                        e.contains(HIGH_S)
                            || (e.contains(NON_CANONICAL_DER) && !flags.contains("DERSIG"))
                    }) =>
                {
                    problems.push(format!(
                        "rejected only for a rule its flags leave off: {}",
                        describe()
                    ));
                }
                None => {}
            }
        }
    }
    problems
}

#[test]
fn bitcoin_sv_tx_valid() {
    let problems = run_file("tx_valid.json", true, VALID_ROWS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn bitcoin_sv_tx_invalid() {
    let problems = run_file("tx_invalid.json", false, INVALID_ROWS);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
