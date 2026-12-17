//! What the node-vector tests share: the node's `ParseScript` and the mapping
//! from the node's script flags onto chain-gang's validation settings.
//!
//! Each test file is its own crate and uses only some of this.
#![allow(dead_code)]

use std::collections::HashSet;

/// Set to `1` to skip when the vendored data is absent, as it is in a crate
/// unpacked from crates.io. See `src/transaction/sighash_vectors.rs`.
pub const OPTIONAL_ENV: &str = "CHAIN_GANG_VECTORS_OPTIONAL";

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_PUSHDATA4: u8 = 0x4e;
pub const OP_1NEGATE: u8 = 0x4f;
pub const OP_1: u8 = 0x51;

/// The names the node's `ParseScript` accepts: `GetOpName` for every opcode
/// from `OP_PUSHDATA1` up, each with and without its `OP_` prefix. Small
/// numbers are not here; `GetOpName` spells them as numbers, which parse as
/// numbers.
pub const OP_NAMES: &[(&str, u8)] = &[
    ("PUSHDATA1", 0x4c),
    ("PUSHDATA2", 0x4d),
    ("PUSHDATA4", 0x4e),
    ("RESERVED", 0x50),
    ("NOP", 0x61),
    ("VER", 0x62),
    ("IF", 0x63),
    ("NOTIF", 0x64),
    ("VERIF", 0x65),
    ("VERNOTIF", 0x66),
    ("ELSE", 0x67),
    ("ENDIF", 0x68),
    ("VERIFY", 0x69),
    ("RETURN", 0x6a),
    ("TOALTSTACK", 0x6b),
    ("FROMALTSTACK", 0x6c),
    ("2DROP", 0x6d),
    ("2DUP", 0x6e),
    ("3DUP", 0x6f),
    ("2OVER", 0x70),
    ("2ROT", 0x71),
    ("2SWAP", 0x72),
    ("IFDUP", 0x73),
    ("DEPTH", 0x74),
    ("DROP", 0x75),
    ("DUP", 0x76),
    ("NIP", 0x77),
    ("OVER", 0x78),
    ("PICK", 0x79),
    ("ROLL", 0x7a),
    ("ROT", 0x7b),
    ("SWAP", 0x7c),
    ("TUCK", 0x7d),
    ("CAT", 0x7e),
    ("SPLIT", 0x7f),
    ("NUM2BIN", 0x80),
    ("BIN2NUM", 0x81),
    ("SIZE", 0x82),
    ("INVERT", 0x83),
    ("AND", 0x84),
    ("OR", 0x85),
    ("XOR", 0x86),
    ("EQUAL", 0x87),
    ("EQUALVERIFY", 0x88),
    ("RESERVED1", 0x89),
    ("RESERVED2", 0x8a),
    ("1ADD", 0x8b),
    ("1SUB", 0x8c),
    ("2MUL", 0x8d),
    ("2DIV", 0x8e),
    ("NEGATE", 0x8f),
    ("ABS", 0x90),
    ("NOT", 0x91),
    ("0NOTEQUAL", 0x92),
    ("ADD", 0x93),
    ("SUB", 0x94),
    ("MUL", 0x95),
    ("DIV", 0x96),
    ("MOD", 0x97),
    ("LSHIFT", 0x98),
    ("RSHIFT", 0x99),
    ("BOOLAND", 0x9a),
    ("BOOLOR", 0x9b),
    ("NUMEQUAL", 0x9c),
    ("NUMEQUALVERIFY", 0x9d),
    ("NUMNOTEQUAL", 0x9e),
    ("LESSTHAN", 0x9f),
    ("GREATERTHAN", 0xa0),
    ("LESSTHANOREQUAL", 0xa1),
    ("GREATERTHANOREQUAL", 0xa2),
    ("MIN", 0xa3),
    ("MAX", 0xa4),
    ("WITHIN", 0xa5),
    ("RIPEMD160", 0xa6),
    ("SHA1", 0xa7),
    ("SHA256", 0xa8),
    ("HASH160", 0xa9),
    ("HASH256", 0xaa),
    ("CODESEPARATOR", 0xab),
    ("CHECKSIG", 0xac),
    ("CHECKSIGVERIFY", 0xad),
    ("CHECKMULTISIG", 0xae),
    ("CHECKMULTISIGVERIFY", 0xaf),
    ("NOP1", 0xb0),
    ("CHECKLOCKTIMEVERIFY", 0xb1),
    ("CHECKSEQUENCEVERIFY", 0xb2),
    ("SUBSTR", 0xb3),
    ("LEFT", 0xb4),
    ("RIGHT", 0xb5),
    ("LSHIFTNUM", 0xb6),
    ("RSHIFTNUM", 0xb7),
    ("NOP9", 0xb8),
    ("NOP10", 0xb9),
];

/// `CScript << std::vector<uint8_t>`: the shortest push that holds `data`.
pub fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < OP_PUSHDATA1 as usize {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend([OP_PUSHDATA1, n as u8]);
    } else if n <= 0xffff {
        out.push(OP_PUSHDATA2);
        out.extend((n as u16).to_le_bytes());
    } else {
        out.push(OP_PUSHDATA4);
        out.extend((n as u32).to_le_bytes());
    }
    out.extend(data);
}

/// `CScriptNum::serialize`: little-endian magnitude, sign in the top bit.
pub fn script_num(n: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut abs = n.unsigned_abs();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if let Some(last) = out.last_mut() {
        if *last & 0x80 != 0 {
            out.push(if n < 0 { 0x80 } else { 0 });
        } else if n < 0 {
            *last |= 0x80;
        }
    }
    out
}

/// The node's `ParseScript`: decimals push minimally (`CScript << int64_t`),
/// `0x..` is raw bytes inserted as-is, `'..'` pushes the quoted bytes, and
/// anything else is an opcode name. The node's further checks that a
/// hand-written push is followed by the right number of bytes only reject
/// malformed test files, so they are left out.
pub fn parse_script(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for word in s.split([' ', '\t', '\n']).filter(|w| !w.is_empty()) {
        let digits = word.strip_prefix('-').unwrap_or(word);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let n: i64 = word.parse().expect("decimal token");
            match n {
                0 => out.push(OP_0),
                -1 => out.push(OP_1NEGATE),
                1..=16 => out.push(OP_1 + (n as u8 - 1)),
                _ => push_data(&mut out, &script_num(n)),
            }
        } else if let Some(hex) = word.strip_prefix("0x").filter(|h| !h.is_empty()) {
            out.extend(hex::decode(hex).expect("hex token"));
        } else if word.len() >= 2 && word.starts_with('\'') && word.ends_with('\'') {
            push_data(&mut out, &word.as_bytes()[1..word.len() - 1]);
        } else {
            let name = word.strip_prefix("OP_").unwrap_or(word);
            let op = OP_NAMES
                .iter()
                .find(|(n, _)| *n == name)
                .unwrap_or_else(|| panic!("unknown token {word:?} in {s:?}"));
            out.push(op.1);
        }
    }
    out
}

/// What chain-gang is told about a row, read from the node's flags.
#[derive(Debug)]
pub struct Mode {
    /// The spending transaction is after Genesis (`GENESIS`), or the output
    /// it spends is (`UTXO_AFTER_GENESIS`, which implies it).
    pub genesis_tx: bool,
    /// The output being spent predates Genesis: no `UTXO_AFTER_GENESIS`.
    pub pregenesis_output: bool,
    /// Any of the node's policy flags (`MINIMALDATA`, `NULLDUMMY`,
    /// `CLEANSTACK`). chain-gang applies those three together or not at all.
    pub policy: bool,
    /// The node's independent `DISCOURAGE_UPGRADABLE_NOPS` flag.
    pub discourage_upgradable_nops: bool,
    /// `SIGHASH_FORKID`.
    pub require_forkid: bool,
    /// `P2SH`: BIP16, which chain-gang takes per block (#309).
    pub p2sh: bool,
}

impl Mode {
    pub fn from_flags(flags: &str) -> Mode {
        let set: HashSet<&str> = flags.split(',').filter(|f| !f.is_empty()).collect();
        let utxo_after_genesis = set.contains("UTXO_AFTER_GENESIS");
        Mode {
            genesis_tx: utxo_after_genesis || set.contains("GENESIS"),
            pregenesis_output: !utxo_after_genesis,
            policy: ["MINIMALDATA", "NULLDUMMY", "CLEANSTACK"]
                .iter()
                .any(|f| set.contains(f)),
            discourage_upgradable_nops: set.contains("DISCOURAGE_UPGRADABLE_NOPS"),
            require_forkid: set.contains("SIGHASH_FORKID"),
            p2sh: set.contains("P2SH"),
        }
    }
}
