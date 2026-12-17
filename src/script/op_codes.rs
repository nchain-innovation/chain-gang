//! Script commands

// --------------------------------------------------------------------------------------------
// Constants
// --------------------------------------------------------------------------------------------

/// Pushes 0 onto the stack
pub const OP_0: u8 = 0;
/// Pushes 0 onto the stack
pub const OP_FALSE: u8 = 0;

/// Offset by n to push n bytes onto the stack, where n: [1-75]
pub const OP_PUSH: u8 = 0;

/// The next byte sets the number of bytes to push onto the stack
pub const OP_PUSHDATA1: u8 = 76;
/// The next two bytes sets the number of bytes to push onto the stack
pub const OP_PUSHDATA2: u8 = 77;
/// The next four bytes sets the number of bytes to push onto the stack
pub const OP_PUSHDATA4: u8 = 78;

/// Pushes -1 onto the stack
pub const OP_1NEGATE: u8 = 79;
/// Pushes 1 onto the stack
pub const OP_1: u8 = 81;
/// Pushes 1 onto the stack
pub const OP_TRUE: u8 = 81;

/// Pushes 2 onto the stack
pub const OP_2: u8 = 82;
/// Pushes 3 onto the stack
pub const OP_3: u8 = 83;
/// Pushes 4 onto the stack
pub const OP_4: u8 = 84;
/// Pushes 5 onto the stack
pub const OP_5: u8 = 85;
/// Pushes 6 onto the stack
pub const OP_6: u8 = 86;
/// Pushes 7 onto the stack
pub const OP_7: u8 = 87;
/// Pushes 8 onto the stack
pub const OP_8: u8 = 88;
/// Pushes 9 onto the stack
pub const OP_9: u8 = 89;
/// Pushes 10 onto the stack
pub const OP_10: u8 = 90;
/// Pushes 11 onto the stack
pub const OP_11: u8 = 91;
/// Pushes 12 onto the stack
pub const OP_12: u8 = 92;
/// Pushes 13 onto the stack
pub const OP_13: u8 = 93;
/// Pushes 14 onto the stack
pub const OP_14: u8 = 94;
/// Pushes 15 onto the stack
pub const OP_15: u8 = 95;
/// Pushes 16 onto the stack
pub const OP_16: u8 = 96;

// --------------------------------------------------------------------------------------------
// Flow Control
// --------------------------------------------------------------------------------------------

/// Does nothing
pub const OP_NOP: u8 = 97;
/// If the top stack is true, statements are executed. Top stack value is removed.
pub const OP_IF: u8 = 99;
/// If the top stack is false, statements are executed. Top stack value is removed.
pub const OP_NOTIF: u8 = 100;
/// If the preceding OP_IF or OP_NOTIF statemetns were not executed, then statements are executed.
pub const OP_ELSE: u8 = 103;
/// Ends an if-else block
pub const OP_ENDIF: u8 = 104;
/// Marks a statement as invalid if the top stack value is false. Top stack value is removed.
pub const OP_VERIFY: u8 = 105;
/// Marks a statements as invalid
pub const OP_RETURN: u8 = 106;

// --------------------------------------------------------------------------------------------
// Stack
// --------------------------------------------------------------------------------------------

/// Moves the top item on the main stack to the alt stack
pub const OP_TOALTSTACK: u8 = 107;
/// Moves the top item on the alt stack to the main stack
pub const OP_FROMALTSTACK: u8 = 108;
/// Duplicates the top stack value if it is not zero
pub const OP_IFDUP: u8 = 115;
/// Puts the number of stack items onto the stack
pub const OP_DEPTH: u8 = 116;
/// Drops the top stack value
pub const OP_DROP: u8 = 117;
/// Duplicates the top stack item
pub const OP_DUP: u8 = 118;
/// Removes the second-to-top stack item
pub const OP_NIP: u8 = 119;
/// Copies the second-to-top stack item to the top
pub const OP_OVER: u8 = 120;
/// The item n back in the stack is copied to the top
pub const OP_PICK: u8 = 121;
/// The item n back in the stack is moved to the top
pub const OP_ROLL: u8 = 122;
/// The top three items on the stack are rotated to the left
pub const OP_ROT: u8 = 123;
/// The top two items on the stack are swapped
pub const OP_SWAP: u8 = 124;
/// The item at the top of the stack is copied and inserted before the second-to-top item
pub const OP_TUCK: u8 = 125;
/// Removes the top two items from the stack
pub const OP_2DROP: u8 = 109;
/// Duplicates the top two stack items
pub const OP_2DUP: u8 = 110;
/// Duplicates the top three stack items
pub const OP_3DUP: u8 = 111;
/// Copies the pair of items two spaces back to the front
pub const OP_2OVER: u8 = 112;
/// The fifth and sixth items back are moved to the top of the stack
pub const OP_2ROT: u8 = 113;
/// Swaps the top two pairs of items
pub const OP_2SWAP: u8 = 114;

// --------------------------------------------------------------------------------------------
// Splice
// --------------------------------------------------------------------------------------------

/// Concatenates two byte sequences
pub const OP_CAT: u8 = 126;
/// Splits the byte sequence at position n
pub const OP_SPLIT: u8 = 127;
/// Returns substring defined by start index and length (Chronicle; opcode 179)
pub const OP_SUBSTR: u8 = 179;
/// Returns leftmost substring of specified length (Chronicle; opcode 180)
pub const OP_LEFT: u8 = 180;
/// Returns rightmost substring of specified length (Chronicle; opcode 181)
pub const OP_RIGHT: u8 = 181;
/// Pushes the byte sequence length of the top stack item without popping it
pub const OP_SIZE: u8 = 130;

// --------------------------------------------------------------------------------------------
// Bitwise Logic
// --------------------------------------------------------------------------------------------

/// Flips all of the bits in the input
pub(crate) const OP_INVERT: u8 = 131;
/// Boolean and between each bit in the inputs
pub const OP_AND: u8 = 132;
/// Boolean or between each bit in the inputs
pub const OP_OR: u8 = 133;
/// Boolean exclusive or between each bit in the inputs
pub const OP_XOR: u8 = 134;
/// Returns 1 if the inputs are exactly equal, 0 otherwise
pub const OP_EQUAL: u8 = 135;
/// Same as OP_EQUAL, but runs OP_VERIFY afterward
pub const OP_EQUALVERIFY: u8 = 136;

// --------------------------------------------------------------------------------------------
// Arithmetic
// --------------------------------------------------------------------------------------------

/// Adds 1 to the input
pub const OP_1ADD: u8 = 139;
/// Subtracts 1 from the input
pub const OP_1SUB: u8 = 140;
/// The sign of the input is flipped
pub const OP_NEGATE: u8 = 143;
/// The input is made positive
pub const OP_ABS: u8 = 144;
/// If the input is 0 or 1, it is flipped. Otherwise, the output will be 0.
pub const OP_NOT: u8 = 145;
/// Returns 0 if the input is 0. 1 otherwise.
pub const OP_0NOTEQUAL: u8 = 146;
/// Adds a to b
pub const OP_ADD: u8 = 147;
/// Subtracts b from a
pub const OP_SUB: u8 = 148;
/// Multiplies a by b
pub(crate) const OP_MUL: u8 = 149;
/// The input is multiplied by 2
pub const OP_2MUL: u8 = 141;
/// Divides a by b
pub const OP_DIV: u8 = 150;
/// The input is divided by 2
pub const OP_2DIV: u8 = 142;
/// Returns the remainder after dividing a by b
pub const OP_MOD: u8 = 151;
/// Shifts a left b bits, preserving sign
pub(crate) const OP_LSHIFT: u8 = 152;
/// Shifts a right b bits, preserving sign
pub(crate) const OP_RSHIFT: u8 = 153;
/// If both a and b are not empty, the output is 1. Otherwise, 0.
pub const OP_BOOLAND: u8 = 154;
/// If a or b is not empty, the output is 1. Otherwise, 0.
pub const OP_BOOLOR: u8 = 155;
/// Returns 1 if the numbers are equal. Otherwise, 0.
pub const OP_NUMEQUAL: u8 = 156;
/// Same as OP_NUMEQUAL, but runs OP_VERIFY afterward
pub const OP_NUMEQUALVERIFY: u8 = 157;
/// Returns 1 if the numbers are not equal. Otherwise, 0.
pub const OP_NUMNOTEQUAL: u8 = 158;
/// Returns 1 if a is less than b. Otherwise, 0.
pub const OP_LESSTHAN: u8 = 159;
/// Returns 1 if a is greater than b. Otherwise, 0.
pub const OP_GREATERTHAN: u8 = 160;
/// Returns 1 if a is less than or equal to b. Otherwise, 0.
pub const OP_LESSTHANOREQUAL: u8 = 161;
/// Returns 1 if a is greater than or equal to b. Otherwise, 0.
pub const OP_GREATERTHANOREQUAL: u8 = 162;
/// Returns the smaller of a and b
pub const OP_MIN: u8 = 163;
/// Returns the larger of a and b
pub const OP_MAX: u8 = 164;
/// Returns 1 if x is within the specified range, left inclusive. Otherwise, 0.
pub const OP_WITHIN: u8 = 165;
/// Converts numeric value a into a byte sequence of length b
pub const OP_NUM2BIN: u8 = 128;
/// Converts byte sequence x into a numeric value
pub const OP_BIN2NUM: u8 = 129;

// --------------------------------------------------------------------------------------------
// Cryptography
// --------------------------------------------------------------------------------------------

/// The input is hashed using RIPEMD-160
pub const OP_RIPEMD160: u8 = 166;
/// The input is hashed using SHA-1
pub const OP_SHA1: u8 = 167;
/// The input is hashed using SHA-256
pub const OP_SHA256: u8 = 168;
/// The input is hashed twice: first with SHA-256 and then with RIPEMD-160
pub const OP_HASH160: u8 = 169;
/// The input is hashed two times with SHA-256
pub const OP_HASH256: u8 = 170;
/// Marks the part of the script after which the signature will begin matching
pub const OP_CODESEPARATOR: u8 = 171;
/// Puts 1 on the stack if the signature authorizes the public key and transaction hash. Otherwise 0.
pub const OP_CHECKSIG: u8 = 172;
/// Same as OP_CHECKSIG, but OP_VERIFY is executed afterward
pub const OP_CHECKSIGVERIFY: u8 = 173;
/// Puts 1 on the stack if m of n signatures authorize the public key and transaction hash. Otherwise 0.
pub const OP_CHECKMULTISIG: u8 = 174;
/// Same as OP_CHECKMULTISIG, but OP_VERIFY is executed afterward
pub const OP_CHECKMULTISIGVERIFY: u8 = 175;

// --------------------------------------------------------------------------------------------
// Locktime
// --------------------------------------------------------------------------------------------

/// Marks transaction as invalid if the top stack item is greater than the transaction's lock_time
pub const OP_CHECKLOCKTIMEVERIFY: u8 = 177;
/// Marks transaction as invalid if the top stack item is less than the transaction's sequence used for relative lock time
pub const OP_CHECKSEQUENCEVERIFY: u8 = 178;

// --------------------------------------------------------------------------------------------
// Pseudo-words
// --------------------------------------------------------------------------------------------

/// Represents a public key hashed with OP_HASH160
pub(crate) const OP_PUBKEYHASH: u8 = 253;
/// Represents a public key compatible with OP_CHECKSIG
pub(crate) const OP_PUBKEY: u8 = 254;
/// Matches any opcode that is not yet assigned
pub(crate) const OP_INVALIDOPCODE: u8 = 255;

// --------------------------------------------------------------------------------------------
// Reserved words
// --------------------------------------------------------------------------------------------

/// Transaction is invalid unless occuring in an unexecuted OP_IF branch
pub(crate) const OP_RESERVED: u8 = 80;
/// Transaction is invalid unless occuring in an unexecuted OP_IF branch
pub const OP_VER: u8 = 98;
/// Transaction is invalid even when occuring in an unexecuted OP_IF branch
pub const OP_VERIF: u8 = 101;
/// Transaction is invalid even when occuring in an unexecuted OP_IF branch
pub const OP_VERNOTIF: u8 = 102;
/// Transaction is invalid unless occuring in an unexecuted OP_IF branch
pub(crate) const OP_RESERVED1: u8 = 137;
/// Transaction is invalid unless occuring in an unexecuted OP_IF branch
pub(crate) const OP_RESERVED2: u8 = 138;
/// The word is ignored. Does not mark transaction as invalid.
pub(crate) const OP_NOP1: u8 = 176;
/// Shifts a left b bits, preserving sign (Chronicle; was OP_NOP7)
pub const OP_LSHIFTNUM: u8 = 182;
/// Shifts a right b bits, preserving sign (Chronicle; was OP_NOP8)
pub const OP_RSHIFTNUM: u8 = 183;
/// The word is ignored. Does not mark transaction as invalid.
pub(crate) const OP_NOP9: u8 = 184;
/// The word is ignored. Does not mark transaction as invalid.
pub(crate) const OP_NOP10: u8 = 185;

/// Words at or above this number are invalid
pub(crate) const OP_INVALID_ABOVE: u8 = 186;

// --------------------------------------------------------------------------------------------
// Disabled words
// --------------------------------------------------------------------------------------------

// --------------------------------------------------------------------------------------------
// Name <-> byte lookup tables
// --------------------------------------------------------------------------------------------

/// What a script's text form calls an opcode byte the node gives no name:
/// 0xba to 0xfe, which includes the node's template-matching pseudo-opcodes.
/// The node prints them all as `OP_UNKNOWN`; chain-gang adds the byte's
/// decimal value, so the text parses back to the same byte.
const UNKNOWN_OPCODE: &str = "OP_UNKNOWN";

/// The text for a non-push opcode byte: its name, or `OP_UNKNOWN` and the
/// byte's decimal value if it has none (`OP_UNKNOWN186`).
pub(crate) fn opcode_text(byte: u8) -> std::borrow::Cow<'static, str> {
    match opcode_name(byte) {
        Some(name) => name.into(),
        None => format!("{UNKNOWN_OPCODE}{byte}").into(),
    }
}

/// The byte for an `OP_UNKNOWN<n>` token, written as [`opcode_text`] writes
/// it, for a byte with no name. Any other spelling is `None`.
pub(crate) fn unknown_opcode_byte(token: &str) -> Option<u8> {
    let byte: u8 = token.strip_prefix(UNKNOWN_OPCODE)?.parse().ok()?;
    // A named byte's text is its name, never OP_UNKNOWN<n>; the push
    // opcodes have no name but are not OP_UNKNOWN either. The two checks
    // overlap: the bound is needed only for the push opcodes, below 0xba.
    (byte >= OP_INVALID_ABOVE && opcode_text(byte) == token).then_some(byte)
}

/// Generates opcode name/byte lookup tables from lists of opcode identifiers.
///
/// Names are produced from the identifiers via `stringify!` and byte values come from the
/// `OP_*` constants above, so a name can never drift from its value. `canonical` opcodes
/// appear in both the byte->name and name->byte directions; `name_only` opcodes (aliases
/// such as `OP_TRUE`, and names the string parser accepts but never emits, such as the
/// push-data opcodes) appear only in the name->byte direction.
macro_rules! opcode_lookup_tables {
    (
        canonical: [$($c:ident),* $(,)?],
        name_only: [$($n:ident),* $(,)?] $(,)?
    ) => {
        /// Returns the canonical name for a known opcode byte (not a direct push), if any.
        pub fn opcode_name(byte: u8) -> Option<&'static str> {
            match byte {
                $( $c => Some(stringify!($c)), )*
                _ => None,
            }
        }

        /// Every `(name, byte)` pair the script-string parser accepts, canonical names first.
        pub static OPCODE_NAME_TO_BYTE: &[(&str, u8)] = &[
            $( (stringify!($c), $c), )*
            $( (stringify!($n), $n), )*
        ];

        /// Returns the byte value for an opcode name (canonical or alias), if known.
        pub fn name_to_byte(name: &str) -> Option<u8> {
            OPCODE_NAME_TO_BYTE
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, b)| *b)
        }
    };
}

opcode_lookup_tables! {
    canonical: [
        OP_0, OP_1NEGATE, OP_1, OP_2, OP_3, OP_4,
        OP_5, OP_6, OP_7, OP_8, OP_9, OP_10,
        OP_11, OP_12, OP_13, OP_14, OP_15, OP_16,
        OP_NOP, OP_VER, OP_IF, OP_NOTIF, OP_VERIF, OP_VERNOTIF,
        OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN, OP_TOALTSTACK, OP_FROMALTSTACK,
        OP_IFDUP, OP_DEPTH, OP_DROP, OP_DUP, OP_NIP, OP_OVER,
        OP_PICK, OP_ROLL, OP_ROT, OP_SWAP, OP_TUCK, OP_2DROP,
        OP_2DUP, OP_3DUP, OP_2OVER, OP_2ROT, OP_2SWAP, OP_CAT,
        OP_SPLIT, OP_SUBSTR, OP_LEFT, OP_RIGHT, OP_SIZE, OP_AND,
        OP_OR, OP_XOR, OP_EQUAL, OP_EQUALVERIFY, OP_1ADD, OP_1SUB,
        OP_NEGATE, OP_ABS, OP_NOT, OP_0NOTEQUAL, OP_ADD, OP_SUB,
        OP_MUL, OP_2MUL, OP_DIV, OP_2DIV, OP_MOD, OP_LSHIFT,
        OP_RSHIFT, OP_LSHIFTNUM, OP_RSHIFTNUM, OP_BOOLAND, OP_BOOLOR, OP_NUMEQUAL,
        OP_NUMEQUALVERIFY, OP_NUMNOTEQUAL, OP_LESSTHAN, OP_GREATERTHAN, OP_LESSTHANOREQUAL, OP_GREATERTHANOREQUAL,
        OP_MIN, OP_MAX, OP_WITHIN, OP_NUM2BIN, OP_BIN2NUM, OP_RIPEMD160,
        OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256, OP_CODESEPARATOR, OP_CHECKSIG,
        OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY,
        OP_RESERVED, OP_RESERVED1, OP_RESERVED2, OP_NOP1, OP_NOP9, OP_NOP10,
        OP_INVERT, OP_INVALIDOPCODE,
    ],
    name_only: [
        OP_FALSE, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_TRUE,
    ],
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every opcode in bitcoin-sv v1.2.3's `enum opcodetype`
    /// (`src/script/opcodes.h`), with the node's value. The node also names
    /// `OP_NOP2` to `OP_NOP8`, as aliases of CLTV, CSV and the five Chronicle
    /// opcodes that took their slots, and four template-matching
    /// pseudo-opcodes, which never appear in a script: `OP_SMALLINTEGER`
    /// (0xfa), `OP_PUBKEYS` (0xfb), `OP_PUBKEYHASH` (0xfd) and `OP_PUBKEY`
    /// (0xfe). chain-gang has the last two, pinned below, and none of the
    /// other nine names.
    ///
    /// It also checks the script-string parser's tables against the node:
    /// every name the parser accepts or prints must be the node's, with the
    /// node's value.
    #[test]
    fn opcodes_are_the_nodes() {
        macro_rules! row {
            ($op:ident, $value:expr) => {
                (stringify!($op), $op, $value)
            };
        }
        let node: &[(&str, u8, u8)] = &[
            row!(OP_0, 0x00),
            row!(OP_FALSE, 0x00),
            row!(OP_PUSHDATA1, 0x4c),
            row!(OP_PUSHDATA2, 0x4d),
            row!(OP_PUSHDATA4, 0x4e),
            row!(OP_1NEGATE, 0x4f),
            row!(OP_RESERVED, 0x50),
            row!(OP_1, 0x51),
            row!(OP_TRUE, 0x51),
            row!(OP_2, 0x52),
            row!(OP_3, 0x53),
            row!(OP_4, 0x54),
            row!(OP_5, 0x55),
            row!(OP_6, 0x56),
            row!(OP_7, 0x57),
            row!(OP_8, 0x58),
            row!(OP_9, 0x59),
            row!(OP_10, 0x5a),
            row!(OP_11, 0x5b),
            row!(OP_12, 0x5c),
            row!(OP_13, 0x5d),
            row!(OP_14, 0x5e),
            row!(OP_15, 0x5f),
            row!(OP_16, 0x60),
            row!(OP_NOP, 0x61),
            row!(OP_VER, 0x62),
            row!(OP_IF, 0x63),
            row!(OP_NOTIF, 0x64),
            row!(OP_VERIF, 0x65),
            row!(OP_VERNOTIF, 0x66),
            row!(OP_ELSE, 0x67),
            row!(OP_ENDIF, 0x68),
            row!(OP_VERIFY, 0x69),
            row!(OP_RETURN, 0x6a),
            row!(OP_TOALTSTACK, 0x6b),
            row!(OP_FROMALTSTACK, 0x6c),
            row!(OP_2DROP, 0x6d),
            row!(OP_2DUP, 0x6e),
            row!(OP_3DUP, 0x6f),
            row!(OP_2OVER, 0x70),
            row!(OP_2ROT, 0x71),
            row!(OP_2SWAP, 0x72),
            row!(OP_IFDUP, 0x73),
            row!(OP_DEPTH, 0x74),
            row!(OP_DROP, 0x75),
            row!(OP_DUP, 0x76),
            row!(OP_NIP, 0x77),
            row!(OP_OVER, 0x78),
            row!(OP_PICK, 0x79),
            row!(OP_ROLL, 0x7a),
            row!(OP_ROT, 0x7b),
            row!(OP_SWAP, 0x7c),
            row!(OP_TUCK, 0x7d),
            row!(OP_CAT, 0x7e),
            row!(OP_SPLIT, 0x7f),
            row!(OP_NUM2BIN, 0x80),
            row!(OP_BIN2NUM, 0x81),
            row!(OP_SIZE, 0x82),
            row!(OP_INVERT, 0x83),
            row!(OP_AND, 0x84),
            row!(OP_OR, 0x85),
            row!(OP_XOR, 0x86),
            row!(OP_EQUAL, 0x87),
            row!(OP_EQUALVERIFY, 0x88),
            row!(OP_RESERVED1, 0x89),
            row!(OP_RESERVED2, 0x8a),
            row!(OP_1ADD, 0x8b),
            row!(OP_1SUB, 0x8c),
            row!(OP_2MUL, 0x8d),
            row!(OP_2DIV, 0x8e),
            row!(OP_NEGATE, 0x8f),
            row!(OP_ABS, 0x90),
            row!(OP_NOT, 0x91),
            row!(OP_0NOTEQUAL, 0x92),
            row!(OP_ADD, 0x93),
            row!(OP_SUB, 0x94),
            row!(OP_MUL, 0x95),
            row!(OP_DIV, 0x96),
            row!(OP_MOD, 0x97),
            row!(OP_LSHIFT, 0x98),
            row!(OP_RSHIFT, 0x99),
            row!(OP_BOOLAND, 0x9a),
            row!(OP_BOOLOR, 0x9b),
            row!(OP_NUMEQUAL, 0x9c),
            row!(OP_NUMEQUALVERIFY, 0x9d),
            row!(OP_NUMNOTEQUAL, 0x9e),
            row!(OP_LESSTHAN, 0x9f),
            row!(OP_GREATERTHAN, 0xa0),
            row!(OP_LESSTHANOREQUAL, 0xa1),
            row!(OP_GREATERTHANOREQUAL, 0xa2),
            row!(OP_MIN, 0xa3),
            row!(OP_MAX, 0xa4),
            row!(OP_WITHIN, 0xa5),
            row!(OP_RIPEMD160, 0xa6),
            row!(OP_SHA1, 0xa7),
            row!(OP_SHA256, 0xa8),
            row!(OP_HASH160, 0xa9),
            row!(OP_HASH256, 0xaa),
            row!(OP_CODESEPARATOR, 0xab),
            row!(OP_CHECKSIG, 0xac),
            row!(OP_CHECKSIGVERIFY, 0xad),
            row!(OP_CHECKMULTISIG, 0xae),
            row!(OP_CHECKMULTISIGVERIFY, 0xaf),
            row!(OP_NOP1, 0xb0),
            row!(OP_CHECKLOCKTIMEVERIFY, 0xb1),
            row!(OP_CHECKSEQUENCEVERIFY, 0xb2),
            row!(OP_SUBSTR, 0xb3),
            row!(OP_LEFT, 0xb4),
            row!(OP_RIGHT, 0xb5),
            row!(OP_LSHIFTNUM, 0xb6),
            row!(OP_RSHIFTNUM, 0xb7),
            row!(OP_NOP9, 0xb8),
            row!(OP_NOP10, 0xb9),
            row!(OP_PUBKEYHASH, 0xfd),
            row!(OP_PUBKEY, 0xfe),
            row!(OP_INVALIDOPCODE, 0xff),
        ];
        assert_eq!(node.len(), 116);
        let value_of = |name: &str| node.iter().find(|r| r.0 == name).map(|r| r.2);
        let mut unparsed = Vec::new();
        for &(name, ours, value) in node {
            assert_eq!(ours, value, "{name}");
            match name_to_byte(name) {
                Some(byte) => assert_eq!(byte, value, "{name} parses"),
                None => unparsed.push(name),
            }
        }
        // The node's names the script-string parser does not accept: the two
        // pseudo-opcodes, which the node's GetOpName doesn't name either
        // (they are OP_UNKNOWN253 and OP_UNKNOWN254)
        assert_eq!(unparsed, ["OP_PUBKEYHASH", "OP_PUBKEY"]);
        // Every name the parser accepts, and every name it prints, is the
        // node's, for the node's value
        for &(name, byte) in OPCODE_NAME_TO_BYTE {
            assert_eq!(value_of(name), Some(byte), "{name}");
        }
        for byte in 0..=u8::MAX {
            if let Some(name) = opcode_name(byte) {
                assert_eq!(value_of(name), Some(byte), "{name}");
            }
        }
        // The node's FIRST_UNDEFINED_OP_VALUE: the value after OP_NOP10.
        assert_eq!(OP_INVALID_ABOVE, 0xba);
    }
}
