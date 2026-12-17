use super::multisig::remove_sig;
use super::*;
use crate::script::op_codes::*;
use crate::script::stack::{
    encode_num, MAX_SCRIPT_NUM_LENGTH_CHRONICLE, MAX_SCRIPT_NUM_LENGTH_GENESIS,
    MAX_SCRIPT_NUM_LENGTH_PREGENESIS,
};
use crate::script::Script;
use hex;
use std::cell::RefCell;

#[test]
fn valid() {
    pass(&[OP_TRUE]);
    pass(&[OP_16]);
    pass(&[OP_PUSH + 1, 1]);
    pass(&[OP_PUSHDATA1, 2, 0, 1]);
    pass(&[OP_PUSHDATA2, 2, 0, 0, 1]);
    pass(&[OP_PUSHDATA4, 2, 0, 0, 0, 0, 1]);
    pass(&[OP_NOP, OP_NOP, OP_NOP, OP_1]);
    pass(&[OP_1, OP_1, OP_IF, OP_ELSE, OP_ENDIF]);
    pass(&[OP_1, OP_1, OP_1, OP_IF, OP_IF, OP_ENDIF, OP_ENDIF]);
    pass(&[OP_1, OP_IF, OP_1, OP_ELSE, OP_0, OP_ENDIF]);
    pass(&[OP_0, OP_IF, OP_0, OP_ELSE, OP_1, OP_ENDIF]);
    pass(&[OP_1, OP_IF, OP_0, OP_1, OP_ENDIF]);
    pass(&[OP_1, OP_IF, OP_0, OP_IF, OP_ELSE, OP_1, OP_ENDIF, OP_ENDIF]);
    pass(&[OP_1, OP_IF, OP_PUSHDATA1, 1, 0, OP_1, OP_ENDIF]);
    pass(&[OP_1, OP_VERIFY, OP_1]);
    pass(&[OP_1, OP_RETURN]);
    pass(&[OP_FALSE, OP_TRUE, OP_RETURN]);
    pass(&[OP_1, OP_0, OP_TOALTSTACK]);
    pass(&[OP_1, OP_TOALTSTACK, OP_FROMALTSTACK]);
    pass(&[OP_1, OP_IFDUP, OP_DROP, OP_DROP, OP_1]);
    pass(&[OP_DEPTH, OP_1]);
    pass(&[OP_0, OP_DEPTH]);
    pass(&[OP_1, OP_0, OP_DROP]);
    pass(&[OP_0, OP_DUP, OP_DROP, OP_DROP, OP_1]);
    pass(&[OP_1, OP_0, OP_0, OP_NIP, OP_DROP]);
    pass(&[OP_1, OP_0, OP_OVER]);
    pass(&[OP_1, OP_0, OP_PICK]);
    pass(&[OP_1, OP_0, OP_0, OP_0, OP_0, OP_4, OP_PICK]);
    pass(&[OP_1, OP_0, OP_ROLL]);
    pass(&[OP_1, OP_0, OP_0, OP_ROLL, OP_DROP]);
    pass(&[OP_1, OP_0, OP_0, OP_0, OP_0, OP_4, OP_ROLL]);
    pass(&[OP_1, OP_0, OP_0, OP_ROT]);
    pass(&[OP_0, OP_1, OP_0, OP_ROT, OP_ROT]);
    pass(&[OP_0, OP_0, OP_1, OP_ROT, OP_ROT, OP_ROT]);
    pass(&[OP_1, OP_0, OP_SWAP]);
    pass(&[OP_0, OP_1, OP_TUCK, OP_DROP, OP_DROP]);
    pass(&[OP_1, OP_0, OP_0, OP_2DROP]);
    pass(&[OP_0, OP_1, OP_2DUP]);
    pass(&[OP_0, OP_1, OP_2DUP, OP_DROP, OP_DROP]);
    pass(&[OP_0, OP_0, OP_1, OP_3DUP]);
    pass(&[OP_0, OP_0, OP_1, OP_3DUP, OP_DROP, OP_DROP, OP_DROP]);
    pass(&[OP_0, OP_1, OP_0, OP_0, OP_2OVER]);
    pass(&[OP_0, OP_0, OP_0, OP_1, OP_2OVER, OP_DROP, OP_DROP]);
    pass(&[OP_0, OP_1, OP_0, OP_0, OP_0, OP_0, OP_2ROT]);
    pass(&[OP_0, OP_0, OP_0, OP_1, OP_0, OP_0, OP_2ROT, OP_2ROT]);
    pass(&[
        OP_0, OP_0, OP_0, OP_0, OP_0, OP_1, OP_2ROT, OP_2ROT, OP_2ROT,
    ]);
    pass(&[OP_1, OP_0, OP_0, OP_0, OP_0, OP_0, OP_2ROT, OP_DROP]);
    pass(&[OP_0, OP_1, OP_0, OP_0, OP_2SWAP]);
    pass(&[OP_1, OP_0, OP_0, OP_0, OP_2SWAP, OP_DROP]);
    pass(&[OP_0, OP_1, OP_CAT]);
    pass(&[OP_1, OP_0, OP_0, OP_2, OP_0, OP_CAT, OP_PICK]);
    pass(&[OP_0, OP_0, OP_CAT, OP_IF, OP_ELSE, OP_1, OP_ENDIF]);
    pass(&[OP_PUSH + 2, OP_0, OP_1, OP_1, OP_SPLIT]);
    pass(&[OP_PUSH + 2, OP_0, OP_1, OP_2, OP_SPLIT, OP_DROP]);
    pass(&[OP_PUSH + 2, OP_0, OP_1, OP_0, OP_SPLIT]);
    pass(&[OP_0, OP_0, OP_SPLIT, OP_1]);
    pass(&[OP_1, OP_1, OP_SPLIT, OP_DROP]);
    pass(&[OP_1, OP_SIZE]);
    pass(&[OP_1, OP_SIZE, OP_DROP]);
    pass(&[OP_1, OP_1, OP_AND]);
    pass(&[OP_1, OP_1, OP_OR]);
    pass(&[OP_1, OP_1, OP_XOR, OP_IF, OP_ELSE, OP_1, OP_ENDIF]);
    pass(&[
        OP_PUSH + 3,
        0xFF,
        0x01,
        0x00,
        OP_INVERT,
        OP_PUSH + 3,
        0x00,
        0xFE,
        0xFF,
        OP_EQUAL,
    ]);
    pass(&[OP_0, OP_0, OP_LSHIFT, OP_0, OP_EQUAL]);
    pass(&[OP_4, OP_2, OP_LSHIFT, OP_16, OP_EQUAL]);
    pass(&[
        OP_PUSH + 2,
        0x12,
        0x34,
        OP_4,
        OP_LSHIFT,
        OP_PUSH + 2,
        0x23,
        0x40,
        OP_EQUAL,
    ]);
    pass(&[OP_0, OP_0, OP_RSHIFT, OP_0, OP_EQUAL]);
    pass(&[OP_4, OP_2, OP_RSHIFT, OP_1, OP_EQUAL]);
    pass(&[
        OP_PUSH + 2,
        0x12,
        0x34,
        OP_4,
        OP_RSHIFT,
        OP_PUSH + 2,
        0x01,
        0x23,
        OP_EQUAL,
    ]);
    pass(&[OP_0, OP_0, OP_EQUAL]);
    pass(&[OP_1, OP_1, OP_EQUAL]);
    pass(&[OP_1, OP_0, OP_0, OP_EQUALVERIFY]);
    pass(&[OP_0, OP_1ADD]);
    pass(&[OP_1, OP_1ADD, OP_2, OP_EQUAL]);
    pass(&[OP_2, OP_1SUB]);
    pass(&[OP_0, OP_1SUB, OP_1NEGATE, OP_EQUAL]);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0x7F];
    v.extend_from_slice(&[OP_1ADD, OP_SIZE, OP_5, OP_EQUAL]);
    pass(&v);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0xFF];
    v.extend_from_slice(&[OP_1SUB, OP_SIZE, OP_5, OP_EQUAL]);
    pass(&v);
    pass(&[OP_1, OP_NEGATE, OP_1NEGATE, OP_EQUAL]);
    pass(&[OP_1NEGATE, OP_NEGATE, OP_1, OP_EQUAL]);
    pass(&[OP_1, OP_ABS, OP_1, OP_EQUAL]);
    pass(&[OP_1NEGATE, OP_ABS, OP_1, OP_EQUAL]);
    pass(&[OP_0, OP_NOT]);
    pass(&[OP_1, OP_NOT, OP_0, OP_EQUAL]);
    pass(&[OP_2, OP_NOT, OP_0, OP_EQUAL]);
    pass(&[OP_1, OP_NOT, OP_NOT]);
    pass(&[OP_1, OP_0NOTEQUAL]);
    pass(&[OP_0, OP_0NOTEQUAL, OP_0, OP_EQUAL]);
    pass(&[OP_2, OP_0NOTEQUAL]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_1ADD]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_1SUB]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_NEGATE, OP_1]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_ABS, OP_1]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_NOT]);
    pass(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_0NOTEQUAL, OP_1]);
    pass(&[OP_0, OP_1, OP_ADD]);
    pass(&[OP_1, OP_0, OP_ADD]);
    pass(&[OP_1, OP_2, OP_ADD, OP_3, OP_EQUAL]);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0xFF];
    v.extend_from_slice(&[OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0xFF]);
    v.extend_from_slice(&[OP_ADD, OP_SIZE, OP_5, OP_EQUAL]);
    pass(&v);
    let mut v = vec![OP_PUSH + 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    v.extend_from_slice(&[OP_PUSH + 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    v.extend_from_slice(&[OP_ADD, OP_SIZE, OP_6, OP_EQUAL]);
    pass(&v);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0x7F];
    v.extend_from_slice(&[OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0xFF]);
    v.extend_from_slice(&[OP_ADD, OP_0, OP_EQUAL]);
    pass(&v);
    pass(&[OP_2, OP_1, OP_SUB]);
    pass(&[OP_1, OP_1, OP_SUB, OP_0, OP_EQUAL]);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0xFF];
    v.extend_from_slice(&[OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0x7F]);
    v.extend_from_slice(&[OP_SUB, OP_SIZE, OP_5, OP_EQUAL]);
    pass(&v);
    let mut v = vec![OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0x7F];
    v.extend_from_slice(&[OP_PUSH + 4, 0xFF, 0xFF, 0xFF, 0x7F]);
    v.extend_from_slice(&[OP_SUB, OP_0, OP_EQUAL]);
    pass(&v);
    pass(&[OP_1, OP_1, OP_MUL, OP_1, OP_EQUAL]);
    pass(&[OP_2, OP_3, OP_MUL, OP_6, OP_EQUAL]);
    pass(&[
        OP_PUSH + 4,
        0xFF,
        0xFF,
        0xFF,
        0x7F,
        OP_PUSH + 4,
        0xFF,
        0xFF,
        0xFF,
        0x7F,
        OP_MUL,
    ]);
    pass(&[OP_1, OP_1NEGATE, OP_MUL, OP_1NEGATE, OP_EQUAL]);
    pass(&[OP_5, OP_2MUL, OP_10, OP_EQUAL]);
    pass(&[OP_1, OP_1, OP_DIV, OP_1, OP_EQUAL]);
    pass(&[OP_5, OP_2, OP_DIV, OP_2, OP_EQUAL]);
    pass(&[OP_2, OP_1NEGATE, OP_DIV, OP_PUSH + 1, 130, OP_EQUAL]);
    pass(&[OP_5, OP_2DIV, OP_2, OP_EQUAL]);
    pass(&[OP_1, OP_1, OP_MOD, OP_0, OP_EQUAL]);
    pass(&[OP_5, OP_2, OP_MOD, OP_1, OP_EQUAL]);
    pass(&[OP_5, OP_PUSH + 1, 130, OP_MOD, OP_1, OP_EQUAL]);
    pass(&[OP_PUSH + 1, 133, OP_2, OP_MOD, OP_1NEGATE, OP_EQUAL]);
    pass(&[OP_1, OP_1, OP_BOOLAND]);
    pass(&[OP_0, OP_1, OP_BOOLAND, OP_0, OP_EQUAL]);
    pass(&[OP_1, OP_0, OP_BOOLOR]);
    pass(&[OP_0, OP_0, OP_BOOLOR, OP_0, OP_EQUAL]);
    pass(&[OP_1, OP_1, OP_NUMEQUAL]);
    pass(&[OP_0, OP_1, OP_NUMEQUAL, OP_NOT]);
    pass(&[OP_1, OP_1, OP_NUMEQUALVERIFY, OP_1]);
    pass(&[OP_1, OP_0, OP_NUMNOTEQUAL]);
    pass(&[OP_1, OP_1, OP_NUMNOTEQUAL, OP_NOT]);
    pass(&[OP_0, OP_1, OP_LESSTHAN]);
    pass(&[OP_1NEGATE, OP_0, OP_LESSTHAN]);
    pass(&[OP_0, OP_0, OP_LESSTHAN, OP_NOT]);
    pass(&[OP_1, OP_0, OP_GREATERTHAN]);
    pass(&[OP_0, OP_1NEGATE, OP_GREATERTHAN]);
    pass(&[OP_0, OP_0, OP_GREATERTHAN, OP_NOT]);
    pass(&[OP_0, OP_1, OP_LESSTHANOREQUAL]);
    pass(&[OP_1NEGATE, OP_0, OP_LESSTHANOREQUAL]);
    pass(&[OP_0, OP_0, OP_LESSTHANOREQUAL]);
    pass(&[OP_1, OP_0, OP_GREATERTHANOREQUAL]);
    pass(&[OP_0, OP_1NEGATE, OP_GREATERTHANOREQUAL]);
    pass(&[OP_0, OP_0, OP_GREATERTHANOREQUAL]);
    pass(&[OP_0, OP_1, OP_MIN, OP_0, OP_EQUAL]);
    pass(&[OP_0, OP_0, OP_MIN, OP_0, OP_EQUAL]);
    pass(&[OP_1NEGATE, OP_0, OP_MIN, OP_1NEGATE, OP_EQUAL]);
    pass(&[OP_0, OP_1, OP_MAX, OP_1, OP_EQUAL]);
    pass(&[OP_0, OP_0, OP_MAX, OP_0, OP_EQUAL]);
    pass(&[OP_1NEGATE, OP_0, OP_MAX, OP_0, OP_EQUAL]);
    pass(&[OP_0, OP_0, OP_1, OP_WITHIN]);
    pass(&[OP_0, OP_1NEGATE, OP_1, OP_WITHIN]);

    pass(&[OP_PUSH + 9, 0, 0, 0, 0, 0, 0, 0, 0, 1, OP_BIN2NUM]);

    //pass(&[OP_PUSH + 4, 128, 0, 0, 1, OP_BIN2NUM, OP_1NEGATE, OP_EQUAL]);

    pass(&[OP_PUSH + 7, 0, 0, 0, 0, 0, 0, 0, OP_BIN2NUM, OP_0, OP_EQUAL]);
    pass(&[OP_PUSH + 5, 129, 0, 0, 0, 0, OP_BIN2NUM]);
    pass(&[OP_1, OP_16, OP_NUM2BIN]);
    pass(&[OP_0, OP_4, OP_NUM2BIN, OP_0, OP_NUMEQUAL]);

    pass(&[OP_1, OP_DUP, OP_16, OP_NUM2BIN, OP_BIN2NUM, OP_EQUAL]);
    pass(&[OP_1NEGATE, OP_DUP, OP_16, OP_NUM2BIN, OP_BIN2NUM, OP_EQUAL]);

    pass(&[OP_1, OP_PUSH + 5, 129, 0, 0, 0, 0, OP_NUM2BIN]);

    let mut v = Vec::new();
    v.push(OP_1);
    v.push(OP_PUSH + 2);
    v.extend_from_slice(&encode_num(520).unwrap());
    v.push(OP_NUM2BIN);
    pass(&v);
    pass(&[OP_1, OP_RIPEMD160]);
    pass(&[OP_0, OP_RIPEMD160]);
    let mut s = Script::new();
    let h = "cea1b21f1a739fba68d1d4290437d2c5609be1d3";
    s.append_data(&hex::decode(h).unwrap());
    s.append_data(&hex::decode("0123456789abcdef").unwrap());
    s.append_slice(&[OP_RIPEMD160, OP_EQUAL]);
    pass(&s.0);
    pass(&[OP_1, OP_SHA1]);
    pass(&[OP_0, OP_SHA1]);
    let mut s = Script::new();
    let h = "0ca2eadb529ac2e63abf9b4ae3df8ee121f10547";
    s.append_data(&hex::decode(h).unwrap());
    s.append_data(&hex::decode("0123456789abcdef").unwrap());
    s.append_slice(&[OP_SHA1, OP_EQUAL]);
    pass(&s.0);
    pass(&[OP_1, OP_SHA256]);
    pass(&[OP_0, OP_SHA256]);
    let mut s = Script::new();
    let h = "55c53f5d490297900cefa825d0c8e8e9532ee8a118abe7d8570762cd38be9818";
    s.append_data(&hex::decode(h).unwrap());
    s.append_data(&hex::decode("0123456789abcdef").unwrap());
    s.append_slice(&[OP_SHA256, OP_EQUAL]);
    pass(&s.0);
    pass(&[OP_1, OP_HASH160]);
    pass(&[OP_0, OP_HASH160]);
    let mut s = Script::new();
    let h = "a956ed79819901b1b2c7b3ec045081f749c588ed";
    s.append_data(&hex::decode(h).unwrap());
    s.append_data(&hex::decode("0123456789abcdef").unwrap());
    s.append_slice(&[OP_HASH160, OP_EQUAL]);
    pass(&s.0);
    pass(&[OP_1, OP_HASH256]);
    pass(&[OP_0, OP_HASH256]);
    let mut s = Script::new();
    let h = "137ad663f79da06e282ed0abbec4d70523ced5ff8e39d5c2e5641d978c5925aa";
    s.append_data(&hex::decode(h).unwrap());
    s.append_data(&hex::decode("0123456789abcdef").unwrap());
    s.append_slice(&[OP_HASH256, OP_EQUAL]);
    pass(&s.0);
    // The mock accepts any signature, but LOW_S still needs one in DER form.
    let sig = [&[NULLFAIL_SIGNATURE.len() as u8][..], NULLFAIL_SIGNATURE].concat();
    pass(&[&sig[..], &[OP_1, OP_CHECKSIG]].concat());
    pass(&[&sig[..], &[OP_1, OP_CHECKSIGVERIFY, OP_1]].concat());
    pass(&[OP_0, OP_0, OP_0, OP_CHECKMULTISIG]);
    pass(&[OP_0, OP_0, OP_9, OP_9, OP_9, OP_3, OP_CHECKMULTISIG]);
    pass(&[&[OP_0][..], &sig, &[OP_1, OP_9, OP_1, OP_CHECKMULTISIG]].concat());
    pass(
        &[
            &[OP_0][..],
            &sig,
            &[OP_1, OP_9, OP_9, OP_9, OP_3, OP_CHECKMULTISIG],
        ]
        .concat(),
    );
    let mut c = MockChecker::sig_checks(vec![true]);
    assert!(eval(
        &[&[OP_0][..], &sig, &[OP_1, OP_9, OP_1, OP_CHECKMULTISIG]].concat(),
        &mut c,
        NO_FLAGS
    )
    .is_ok());
    let mut c = MockChecker::sig_checks(vec![false, true, true]);
    let mut s = [&[OP_0][..], &sig, &sig, &[OP_2, OP_9, OP_9, OP_9, OP_3]].concat();
    s.push(OP_CHECKMULTISIG);
    assert!(eval(&s, &mut c, NO_FLAGS).is_ok());
    pass_pregenesis(&[OP_0, OP_CHECKLOCKTIMEVERIFY, OP_1]);
    pass(&[OP_CHECKLOCKTIMEVERIFY, OP_1]);
    pass_pregenesis(&[OP_0, OP_CHECKSEQUENCEVERIFY, OP_1]);
    pass(&[OP_CHECKSEQUENCEVERIFY, OP_1]);
    pass(&[OP_NOP1, OP_1]);
    pass(&[OP_NOP9, OP_1]);
    pass(&[OP_NOP10, OP_1]);
    let mut v = vec![OP_DEPTH; 501];
    v.push(OP_1);
    pass(&v);
    pass(&vec![OP_1; 10001]);
}

#[test]
fn invalid() {
    fail(&[]);
    fail(&[OP_FALSE]);
    fail(&[OP_PUSH + 1]);
    fail(&[OP_PUSH + 3, 0, 1]);
    fail(&[OP_PUSHDATA1, 0]);
    fail(&[OP_PUSHDATA1, 1]);
    fail(&[OP_PUSHDATA1, 10, 0]);
    fail(&[OP_PUSHDATA2, 20, 0]);
    fail(&[OP_PUSHDATA4, 30, 0]);
    fail(&[OP_IF, OP_ENDIF]);
    fail(&[OP_1, OP_1, OP_IF]);
    fail(&[OP_1, OP_1, OP_NOTIF]);
    fail(&[OP_1, OP_ELSE]);
    fail(&[OP_1, OP_ENDIF]);
    fail(&[OP_1, OP_1, OP_IF, OP_ELSE]);
    fail(&[OP_1, OP_1, OP_IF, OP_IF, OP_ENDIF]);
    fail(&[OP_0, OP_IF, OP_1, OP_ELSE, OP_0, OP_ENDIF]);
    fail(&[OP_0, OP_IF, OP_PUSHDATA1, 1, 1, OP_1, OP_ENDIF]);
    fail(&[OP_VERIFY]);
    fail(&[OP_0, OP_VERIFY]);
    fail(&[OP_RETURN]);
    fail(&[OP_FALSE, OP_RETURN]);
    fail_pregenesis(&[OP_RETURN]);
    fail_pregenesis(&[OP_1, OP_RETURN, OP_1]);
    fail(&[OP_TOALTSTACK]);
    fail(&[OP_FROMALTSTACK]);
    fail(&[OP_0, OP_TOALTSTACK, OP_1, OP_FROMALTSTACK]);
    fail(&[OP_IFDUP]);
    fail(&[OP_DROP]);
    fail(&[OP_1, OP_DROP, OP_DROP]);
    fail(&[OP_DUP]);
    fail(&[OP_NIP]);
    fail(&[OP_1, OP_NIP]);
    fail(&[OP_OVER]);
    fail(&[OP_1, OP_OVER]);
    fail(&[OP_PICK]);
    fail(&[OP_0, OP_PICK]);
    fail(&[OP_0, OP_1, OP_PICK]);
    fail(&[OP_ROLL]);
    fail(&[OP_0, OP_ROLL]);
    fail(&[OP_0, OP_1, OP_ROLL]);
    fail(&[OP_ROT]);
    fail(&[OP_1, OP_ROT]);
    fail(&[OP_1, OP_1, OP_ROT]);
    fail(&[OP_0, OP_1, OP_1, OP_ROT]);
    fail(&[OP_SWAP]);
    fail(&[OP_1, OP_SWAP]);
    fail(&[OP_0, OP_1, OP_SWAP]);
    fail(&[OP_TUCK]);
    fail(&[OP_1, OP_TUCK]);
    fail(&[OP_1, OP_0, OP_TUCK]);
    fail(&[OP_2DROP]);
    fail(&[OP_1, OP_2DROP]);
    fail(&[OP_1, OP_1, OP_2DROP]);
    fail(&[OP_2DUP]);
    fail(&[OP_1, OP_2DUP]);
    fail(&[OP_1, OP_0, OP_2DUP]);
    fail(&[OP_3DUP]);
    fail(&[OP_1, OP_3DUP]);
    fail(&[OP_1, OP_1, OP_3DUP]);
    fail(&[OP_1, OP_1, OP_0, OP_3DUP]);
    fail(&[OP_2OVER]);
    fail(&[OP_1, OP_2OVER]);
    fail(&[OP_1, OP_1, OP_2OVER]);
    fail(&[OP_1, OP_1, OP_1, OP_2OVER]);
    fail(&[OP_1, OP_0, OP_1, OP_1, OP_2OVER]);
    fail(&[OP_2ROT]);
    fail(&[OP_1, OP_2ROT]);
    fail(&[OP_1, OP_1, OP_2ROT]);
    fail(&[OP_1, OP_1, OP_1, OP_2ROT]);
    fail(&[OP_1, OP_1, OP_1, OP_1, OP_2ROT]);
    fail(&[OP_1, OP_1, OP_1, OP_1, OP_1, OP_2ROT]);
    fail(&[OP_1, OP_0, OP_1, OP_1, OP_1, OP_1, OP_2ROT]);
    fail(&[OP_2SWAP]);
    fail(&[OP_1, OP_2SWAP]);
    fail(&[OP_1, OP_1, OP_2SWAP]);
    fail(&[OP_1, OP_1, OP_1, OP_2SWAP]);
    fail(&[OP_1, OP_0, OP_1, OP_1, OP_2SWAP]);
    fail(&[OP_CAT]);
    fail(&[OP_1, OP_CAT]);
    fail(&[OP_1, OP_0, OP_0, OP_CAT]);
    fail(&[OP_SPLIT]);
    fail(&[OP_1, OP_SPLIT]);
    fail(&[OP_0, OP_1, OP_SPLIT]);
    fail(&[OP_1, OP_2, OP_SPLIT]);
    fail(&[OP_1, OP_1NEGATE, OP_SPLIT]);
    fail(&[OP_0, OP_SIZE]);
    fail(&[OP_AND]);
    fail(&[OP_0, OP_AND]);
    fail(&[OP_0, OP_1, OP_AND]);
    fail(&[OP_OR]);
    fail(&[OP_0, OP_OR]);
    fail(&[OP_0, OP_1, OP_OR]);
    fail(&[OP_XOR]);
    fail(&[OP_0, OP_XOR]);
    fail(&[OP_0, OP_1, OP_XOR]);
    fail(&[OP_LSHIFT]);
    fail(&[OP_1, OP_LSHIFT]);
    fail(&[OP_1, OP_1NEGATE, OP_LSHIFT]);
    fail(&[OP_RSHIFT]);
    fail(&[OP_1, OP_RSHIFT]);
    fail(&[OP_1, OP_1NEGATE, OP_RSHIFT]);
    fail(&[OP_INVERT]);
    fail(&[OP_EQUAL]);
    fail(&[OP_0, OP_EQUAL]);
    fail(&[OP_1, OP_0, OP_EQUAL]);
    fail(&[OP_1, OP_0, OP_EQUALVERIFY, OP_1]);
    fail(&[OP_1ADD]);
    fail(&[OP_1SUB]);
    fail(&[OP_NEGATE]);
    fail(&[OP_ABS]);
    fail(&[OP_NOT]);
    fail(&[OP_0NOTEQUAL]);
    fail(&[OP_ADD]);
    fail(&[OP_1, OP_ADD]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_ADD]);
    fail(&[OP_SUB]);
    fail(&[OP_1, OP_SUB]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_SUB]);
    fail(&[OP_MUL]);
    fail(&[OP_1, OP_MUL]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_MUL]);
    fail(&[OP_PUSH + 2, 0, 0, OP_PUSH + 2, 0, 0, OP_MUL]);
    fail(&[OP_DIV]);
    fail(&[OP_2MUL]);
    fail(&[OP_1, OP_DIV]);
    fail(&[OP_2DIV]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_DIV]);
    fail(&[OP_1, OP_0, OP_DIV]);
    fail(&[OP_MOD]);
    fail(&[OP_1, OP_MOD]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_MOD]);
    fail(&[OP_1, OP_0, OP_MOD]);
    fail(&[OP_BOOLAND]);
    fail(&[OP_1, OP_BOOLAND]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_BOOLAND]);
    fail(&[OP_BOOLOR]);
    fail(&[OP_1, OP_BOOLOR]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_BOOLOR]);
    fail(&[OP_NUMEQUAL]);
    fail(&[OP_1, OP_NUMEQUAL]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_NUMEQUAL]);
    fail(&[OP_0, OP_1, OP_NUMEQUAL]);
    fail(&[OP_NUMEQUALVERIFY]);
    fail(&[OP_1, OP_NUMEQUALVERIFY]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_NUMEQUALVERIFY]);
    fail(&[OP_1, OP_2, OP_NUMEQUALVERIFY]);
    fail(&[OP_NUMNOTEQUAL]);
    fail(&[OP_1, OP_NUMNOTEQUAL]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_NUMNOTEQUAL]);
    fail(&[OP_1, OP_1, OP_NUMNOTEQUAL]);
    fail(&[OP_LESSTHAN]);
    fail(&[OP_1, OP_LESSTHAN]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_LESSTHAN]);
    fail(&[OP_1, OP_0, OP_LESSTHAN]);
    fail(&[OP_GREATERTHAN]);
    fail(&[OP_1, OP_GREATERTHAN]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_GREATERTHAN]);
    fail(&[OP_0, OP_1, OP_GREATERTHAN]);
    fail(&[OP_LESSTHANOREQUAL]);
    fail(&[OP_1, OP_LESSTHANOREQUAL]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_LESSTHANOREQUAL]);
    fail(&[OP_1, OP_0, OP_LESSTHANOREQUAL]);
    fail(&[OP_GREATERTHANOREQUAL]);
    fail(&[OP_1, OP_GREATERTHANOREQUAL]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_GREATERTHANOREQUAL]);
    fail(&[OP_0, OP_1, OP_GREATERTHANOREQUAL]);
    fail(&[OP_MIN]);
    fail(&[OP_1, OP_MIN]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_MIN]);
    fail(&[OP_MAX]);
    fail(&[OP_1, OP_MAX]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_MAX]);
    fail(&[OP_WITHIN]);
    fail(&[OP_1, OP_WITHIN]);
    fail(&[OP_1, OP_1, OP_WITHIN]);
    fail(&[OP_PUSH + 5, 0, 0, 0, 0, 0, OP_WITHIN]);
    fail(&[OP_0, OP_1, OP_2, OP_WITHIN]);
    fail(&[OP_0, OP_1NEGATE, OP_0, OP_WITHIN]);
    fail(&[OP_BIN2NUM]);
    fail(&[OP_NUM2BIN]);
    fail(&[OP_1, OP_NUM2BIN]);
    fail(&[OP_1, OP_0, OP_NUM2BIN]);
    fail(&[OP_1, OP_1NEGATE, OP_NUM2BIN]);
    fail(&[OP_PUSH + 5, 129, 0, 0, 0, 0, OP_1, OP_NUM2BIN]);
    fail(&[OP_RIPEMD160]);
    fail(&[OP_SHA1]);
    fail(&[OP_SHA256]);
    fail(&[OP_HASH160]);
    fail(&[OP_HASH256]);
    fail(&[OP_CHECKSIG]);
    fail(&[OP_1, OP_CHECKSIG]);
    let mut c = MockChecker::sig_checks(vec![false; 1]);
    assert!(eval(&[OP_1, OP_1, OP_CHECKSIG], &mut c, NO_FLAGS).is_err());
    fail(&[OP_CHECKSIGVERIFY]);
    fail(&[OP_1, OP_CHECKSIGVERIFY]);
    let mut c = MockChecker::sig_checks(vec![false; 1]);
    assert!(eval(&[OP_1, OP_1, OP_CHECKSIGVERIFY, OP_1], &mut c, NO_FLAGS).is_err());
    fail(&[OP_CHECKMULTISIG]);
    fail(&[OP_1, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_0, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_0, OP_1NEGATE, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_1NEGATE, OP_0, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_0, OP_1, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_0, OP_PUSH + 1, 21, OP_CHECKMULTISIG]);
    fail(&[OP_0, OP_9, OP_9, OP_2, OP_9, OP_1, OP_CHECKMULTISIG]);
    let mut c = MockChecker::sig_checks(vec![false; 1]);
    assert!(eval(
        &[OP_0, OP_9, OP_1, OP_9, OP_1, OP_CHECKMULTISIG],
        &mut c,
        NO_FLAGS
    )
    .is_err());
    let mut c = MockChecker::sig_checks(vec![true, false]);
    let s = [OP_0, OP_9, OP_9, OP_2, OP_9, OP_9, OP_2, OP_CHECKMULTISIG];
    assert!(eval(&s, &mut c, NO_FLAGS).is_err());
    let mut c = MockChecker::sig_checks(vec![false, true, false]);
    let mut s = vec![OP_0, OP_9, OP_9, OP_2, OP_9, OP_9, OP_9, OP_3];
    s.push(OP_CHECKMULTISIG);
    assert!(eval(&s, &mut c, NO_FLAGS).is_err());
    fail_pregenesis(&[OP_CHECKLOCKTIMEVERIFY, OP_1]);
    fail_pregenesis(&[
        OP_PUSH + 6,
        129,
        0,
        0,
        0,
        0,
        0,
        OP_CHECKLOCKTIMEVERIFY,
        OP_1,
    ]);
    let mut c = MockChecker::locktime_checks(vec![false]);
    assert!(eval(
        &[OP_0, OP_CHECKLOCKTIMEVERIFY, OP_1],
        &mut c,
        PREGENESIS_RULES
    )
    .is_err());
    fail_pregenesis(&[OP_CHECKSEQUENCEVERIFY, OP_1]);
    fail_pregenesis(&[
        OP_PUSH + 6,
        129,
        0,
        0,
        0,
        0,
        0,
        OP_CHECKSEQUENCEVERIFY,
        OP_1,
    ]);
    let mut c = MockChecker::sequence_checks(vec![false]);
    assert!(eval(
        &[OP_0, OP_CHECKSEQUENCEVERIFY, OP_1],
        &mut c,
        PREGENESIS_RULES
    )
    .is_err());
    fail(&[OP_RESERVED, OP_1]);
    fail(&[OP_VER, OP_1]);
    fail(&[OP_VERIF, OP_1]);
    fail(&[OP_VERNOTIF, OP_1]);
    fail(&[OP_RESERVED1, OP_1]);
    fail(&[OP_RESERVED2, OP_1]);
    fail(&[OP_INVERT, OP_1]);
    fail(&[OP_MUL, OP_1]);
    fail(&[OP_LSHIFT, OP_1]);
    fail(&[OP_RSHIFT, OP_1]);
    fail(&[OP_INVALID_ABOVE, OP_1]);
    fail(&[OP_PUBKEYHASH, OP_1]);
    fail(&[OP_PUBKEY, OP_1]);
    fail(&[OP_INVALIDOPCODE, OP_1]);
}

#[test]
fn next_op_tests() {
    let script = [];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_0, OP_CHECKSIG, OP_ADD];
    assert!(next_op(0, &script) == 1);
    assert!(next_op(1, &script) == 2);
    assert!(next_op(2, &script) == script.len());

    let script = [OP_1, OP_PUSH + 4, 1, 2, 3, 4, OP_1];
    assert!(next_op(0, &script) == 1);
    assert!(next_op(1, &script) == 6);
    assert!(next_op(6, &script) == script.len());

    let script = [OP_1, OP_PUSHDATA1, 2, 3, 4, OP_1];
    assert!(next_op(0, &script) == 1);
    assert!(next_op(1, &script) == 5);
    assert!(next_op(5, &script) == script.len());

    let script = [OP_1, OP_PUSHDATA2, 2, 0, 3, 4, OP_1];
    assert!(next_op(0, &script) == 1);
    assert!(next_op(1, &script) == 6);
    assert!(next_op(6, &script) == script.len());

    let script = [OP_1, OP_PUSHDATA4, 2, 0, 0, 0, 3, 4, OP_1];
    assert!(next_op(0, &script) == 1);
    assert!(next_op(1, &script) == 8);
    assert!(next_op(8, &script) == script.len());

    // Parse failures

    let script = [OP_PUSH + 1];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSH + 3, 1, 2];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA1];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA1, 2, 1];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA2];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA2, 0];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA2, 2, 0, 1];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA4];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA4, 1, 2, 3];
    assert!(next_op(0, &script) == script.len());

    let script = [OP_PUSHDATA4, 2, 0, 0, 0, 1];
    assert!(next_op(0, &script) == script.len());
}

#[test]
fn remove_sig_tests() {
    assert!(remove_sig(&[], &[]).is_empty());
    assert!(remove_sig(&[], &[OP_0]).is_empty());
    // A data byte inside a push is not an opcode boundary.
    assert_eq!(remove_sig(&[], &[1, OP_0]), vec![1, OP_0]);
    assert_eq!(remove_sig(&[OP_0], &[OP_0]), vec![OP_0]);
    assert!(remove_sig(&[OP_0], &[1, OP_0]).is_empty());
    let sig = [0x30, 1];
    assert_eq!(
        remove_sig(&sig, &[2, 0x30, 1, OP_DROP, 2, 0x30, 1]),
        vec![OP_DROP]
    );
    // A nonminimal PUSHDATA1 alias is not the serialized CScript(sig) target.
    assert_eq!(
        remove_sig(&sig, &[OP_PUSHDATA1, 2, 0x30, 1]),
        vec![OP_PUSHDATA1, 2, 0x30, 1]
    );
    assert_eq!(remove_sig(&sig, &[3, 2, 0x30, 1]), vec![3, 2, 0x30, 1]);
}

/// A test run that doesn't do signature checks and expects failure
fn pass(script: &[u8]) {
    let mut c = MockChecker::new();
    assert!(eval(script, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn truncated_pushes_are_not_push_only() {
    // The node's GetOp fails on a push whose data runs past the end, so its
    // IsPushOnly is false. chain-gang used to step over the missing bytes.
    for script in [
        &[0x1a][..],
        &[OP_1, 2, 0xaa],
        &[OP_PUSHDATA1],
        &[OP_PUSHDATA1, 2, 0xaa],
        &[OP_PUSHDATA2, 1],
        &[OP_PUSHDATA2, 2, 0, 0xaa],
        &[OP_PUSHDATA4, 1, 0, 0],
        &[OP_PUSHDATA4, 2, 0, 0, 0, 0xaa],
    ] {
        assert!(!is_push_only(script), "{script:02x?} counted as push-only");
    }
}

#[test]
fn complete_pushes_are_push_only() {
    for script in [
        &[][..],
        &[OP_0, OP_1NEGATE, OP_RESERVED, OP_1, OP_16],
        &[2, 0xaa, 0xbb],
        &[OP_PUSHDATA1, 0],
        &[OP_PUSHDATA1, 1, 0xaa],
        &[OP_PUSHDATA2, 1, 0, 0xaa],
        &[OP_PUSHDATA4, 1, 0, 0, 0, 0xaa],
    ] {
        assert!(
            is_push_only(script),
            "{script:02x?} not counted as push-only"
        );
    }
    assert!(!is_push_only(&[OP_1, OP_DUP]));
}

#[test]
fn unlock_cannot_take_bytes_from_lock() {
    // A push of 26 bytes with none present. Evaluated as one script with the
    // lock it took OP_CODESEPARATOR and a 25-byte P2PKH lock as its data and
    // left a true value; evaluated on its own, as the node does, it fails.
    let mut lock = vec![OP_DUP, OP_HASH160, 20];
    lock.extend([0x11; 20]);
    lock.extend([OP_EQUALVERIFY, OP_CHECKSIG]);
    for flags in [NO_FLAGS, PREGENESIS_RULES] {
        let mut c = MockChecker::new();
        assert!(eval_unlock_then_lock(&[0x1a], &lock, &mut c, flags).is_err());
    }
}

#[test]
fn unlock_and_lock_are_evaluated_separately() {
    let mut c = MockChecker::new();
    assert!(eval_unlock_then_lock(&[OP_1], &[OP_1, OP_EQUAL], &mut c, NO_FLAGS).is_ok());
    // An IF cannot span the two scripts (node: UNBALANCED_CONDITIONAL)
    let mut c = MockChecker::new();
    assert!(eval_unlock_then_lock(&[OP_1, OP_IF], &[OP_1, OP_ENDIF], &mut c, NO_FLAGS).is_err());
    // The alt stack is not shared (node: INVALID_ALTSTACK_OPERATION)
    let mut c = MockChecker::new();
    let (unlock, lock) = ([OP_1, OP_TOALTSTACK], [OP_FROMALTSTACK]);
    assert!(eval_unlock_then_lock(&unlock, &lock, &mut c, NO_FLAGS).is_err());
}

/// A test run that doesn't do signature checks and expects failure
fn fail(script: &[u8]) {
    let mut c = MockChecker::new();
    assert!(eval(script, &mut c, NO_FLAGS).is_err());
}

/// Pre-genesis versions of the above checks
fn pass_pregenesis(script: &[u8]) {
    let mut c = MockChecker::new();
    assert!(eval(script, &mut c, PREGENESIS_RULES).is_ok());
}

/// A test run that doesn't do signature checks and expects failure
fn fail_pregenesis(script: &[u8]) {
    let mut c = MockChecker::new();
    assert!(eval(script, &mut c, PREGENESIS_RULES).is_err());
}

/// Mocks a transaction checker to always return a set of values
struct MockChecker {
    sig_checks: RefCell<Vec<bool>>,
    locktime_checks: RefCell<Vec<bool>>,
    sequence_checks: RefCell<Vec<bool>>,
    tx_version: Option<i32>,
}

impl MockChecker {
    fn new() -> MockChecker {
        MockChecker {
            sig_checks: RefCell::new(vec![true; 32]),
            locktime_checks: RefCell::new(vec![true; 32]),
            sequence_checks: RefCell::new(vec![true; 32]),
            tx_version: None,
        }
    }

    fn with_tx_version(version: i32) -> MockChecker {
        MockChecker {
            sig_checks: RefCell::new(vec![true; 32]),
            locktime_checks: RefCell::new(vec![true; 32]),
            sequence_checks: RefCell::new(vec![true; 32]),
            tx_version: Some(version),
        }
    }

    fn sig_checks(sig_checks: Vec<bool>) -> MockChecker {
        MockChecker {
            sig_checks: RefCell::new(sig_checks),
            locktime_checks: RefCell::new(vec![true; 32]),
            sequence_checks: RefCell::new(vec![true; 32]),
            tx_version: None,
        }
    }

    fn locktime_checks(locktime_checks: Vec<bool>) -> MockChecker {
        MockChecker {
            sig_checks: RefCell::new(vec![true; 32]),
            locktime_checks: RefCell::new(locktime_checks),
            sequence_checks: RefCell::new(vec![true; 32]),
            tx_version: None,
        }
    }

    fn sequence_checks(sequence_checks: Vec<bool>) -> MockChecker {
        MockChecker {
            sig_checks: RefCell::new(vec![true; 32]),
            locktime_checks: RefCell::new(vec![true; 32]),
            sequence_checks: RefCell::new(sequence_checks),
            tx_version: None,
        }
    }
}

impl Checker for MockChecker {
    fn check_sig(
        &mut self,
        _sig: &[u8],
        _pubkey: &[u8],
        _script: &[u8],
    ) -> Result<bool, ChainGangError> {
        Ok(self.sig_checks.borrow_mut().pop().unwrap())
    }

    fn check_locktime(&self, _locktime: i64) -> Result<bool, ChainGangError> {
        Ok(self.locktime_checks.borrow_mut().pop().unwrap())
    }

    fn check_sequence(&self, _sequence: i64) -> Result<bool, ChainGangError> {
        Ok(self.sequence_checks.borrow_mut().pop().unwrap())
    }

    fn tx_version(&self) -> Result<i32, ChainGangError> {
        self.tx_version.ok_or_else(|| {
            ChainGangError::IllegalState("Illegal transaction version check".to_string())
        })
    }
}

/// A script evaluated on its own is not held to the node's 500 kB mempool
/// policy, which transaction validation applies (tests/script_size_policy.rs)
#[test]
fn bare_evaluation_has_no_script_size_policy() {
    let mut script = vec![OP_1, OP_RETURN];
    script.resize(500_001, 0);
    eval(
        &script,
        &mut crate::script::TransactionlessChecker {},
        NO_FLAGS,
    )
    .unwrap();
}

fn pass_with_version(script: &[u8], version: i32) {
    let mut c = MockChecker::with_tx_version(version);
    assert!(eval(script, &mut c, NO_FLAGS).is_ok());
}

/// An invalid opcode, which fails only if executed
const OP_UNDEFINED: u8 = 0xba;

#[test]
fn second_else_rejected_after_genesis() {
    // node: UNBALANCED_CONDITIONAL, whichever branch runs and in every era
    for script in [
        &[OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_1, OP_ENDIF][..],
        &[OP_0, OP_IF, OP_0, OP_ELSE, OP_1, OP_ELSE, OP_0, OP_ENDIF],
        &[OP_1, OP_IF, OP_1, OP_ELSE, OP_0, OP_ELSE, OP_ENDIF],
        // In a branch that does not run
        &[
            OP_0, OP_IF, OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_ENDIF, OP_ENDIF, OP_1,
        ],
        // After an OP_RETURN has stopped execution
        &[OP_1, OP_1, OP_IF, OP_RETURN, OP_ELSE, OP_ELSE, OP_ENDIF],
    ] {
        for version in [1, 2] {
            let mut c = MockChecker::with_tx_version(version);
            let err = eval(script, &mut c, NO_FLAGS).unwrap_err().to_string();
            assert!(err.contains("Second ELSE"), "{script:02x?}: {err}");
        }
    }
}

#[test]
fn each_else_switches_branch_before_genesis() {
    pass_pregenesis(&[OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_1, OP_ENDIF]);
    pass_pregenesis(&[
        OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_ELSE, OP_ELSE, OP_1, OP_ENDIF,
    ]);
    // The second ELSE switches back to the IF's branch
    pass_pregenesis(&[OP_1, OP_IF, OP_1, OP_ELSE, OP_0, OP_ELSE, OP_ENDIF]);
    fail_pregenesis(&[OP_0, OP_IF, OP_1, OP_ELSE, OP_0, OP_ELSE, OP_ENDIF]);
}

#[test]
fn op_return_in_branch_stops_execution_after_genesis() {
    pass(&[OP_1, OP_DUP, OP_IF, OP_RETURN, OP_ENDIF]);
    // Nothing runs after it, an invalid opcode included
    pass(&[OP_1, OP_1, OP_IF, OP_RETURN, OP_UNDEFINED, OP_0, OP_ENDIF]);
    pass(&[OP_1, OP_1, OP_IF, OP_RETURN, OP_ENDIF, OP_0]);
    fail(&[OP_0, OP_1, OP_IF, OP_RETURN, OP_ENDIF, OP_1]);
    pass(&[
        OP_0, OP_IF, OP_RETURN, 1, 0xd1, OP_ELSE, OP_1, OP_RETURN, 1, 0xd2, OP_ENDIF,
    ]);
    // Nested: the outer ENDIF is still needed
    pass(&[
        OP_1, OP_1, OP_1, OP_IF, OP_IF, OP_RETURN, OP_ENDIF, OP_ENDIF,
    ]);
    fail(&[OP_1, OP_1, OP_1, OP_IF, OP_IF, OP_RETURN, OP_ENDIF]);
}

#[test]
fn op_return_in_branch_still_balances_conditionals() {
    // node: UNBALANCED_CONDITIONAL
    fail(&[OP_1, OP_1, OP_IF, OP_RETURN]);
    fail(&[OP_1, OP_1, OP_IF, OP_RETURN, OP_ENDIF, OP_ENDIF]);
    fail(&[OP_1, OP_1, OP_IF, OP_RETURN, OP_IF, OP_ENDIF]);
}

#[test]
fn top_level_op_return_after_branch_return_ends_script() {
    // The script ends successfully at the top-level OP_RETURN, so the bytes
    // after it are not read, even an unclosed IF
    pass(&[
        OP_1,
        OP_IF,
        OP_5,
        OP_RETURN,
        OP_ENDIF,
        OP_5,
        OP_RETURN,
        OP_UNDEFINED,
    ]);
    pass(&[
        OP_1, OP_IF, OP_5, OP_RETURN, OP_ENDIF, OP_5, OP_RETURN, OP_IF,
    ]);
}

#[test]
fn op_return_fails_before_genesis_only_if_executed() {
    fail_pregenesis(&[OP_1, OP_IF, OP_RETURN, OP_ENDIF, OP_1]);
    pass_pregenesis(&[OP_0, OP_IF, OP_RETURN, OP_ENDIF, OP_1]);
}

#[test]
fn chronicle_version_opcodes_compare_raw_four_bytes() {
    pass_with_version(&[OP_VER, 4, 2, 0, 0, 0, OP_EQUAL], 2);
    pass_with_version(&[4, 2, 0, 0, 0, OP_VERIF, OP_1, OP_ELSE, OP_0, OP_ENDIF], 2);
    pass_with_version(&[4, 1, 0, 0, 0, OP_VERIF, OP_0, OP_ELSE, OP_1, OP_ENDIF], 2);
    pass_with_version(&[OP_2, OP_VERNOTIF, OP_1, OP_ELSE, OP_0, OP_ENDIF], 2);
}

#[test]
fn chronicle_op_substr_left_right() {
    let mut s = Script::new();
    s.append_data(b"BSV Blockchain");
    s.append(OP_4);
    s.append(OP_5);
    s.append(OP_SUBSTR);
    s.append_data(b"Block");
    s.append(OP_EQUALVERIFY);
    s.append_data(b"BSV Blockchain");
    s.append(OP_3);
    s.append(OP_LEFT);
    s.append_data(b"BSV");
    s.append(OP_EQUALVERIFY);
    s.append_data(b"BSV Blockchain");
    s.append(OP_5);
    s.append(OP_RIGHT);
    s.append_data(b"chain");
    s.append(OP_EQUAL);
    pass(&s.0);
}

#[test]
fn chronicle_op_lshiftnum_rshiftnum() {
    pass(&[OP_4, OP_2, OP_LSHIFTNUM, OP_16, OP_EQUAL]);
    pass(&[OP_4, OP_2, OP_RSHIFTNUM, OP_1, OP_EQUAL]);
}

/// Before Chronicle the node runs the shift opcodes as NOP7 and NOP8, and
/// pre-Genesis rules imply a pre-Chronicle output. Shifting here instead was
/// also unbounded: `1 << 0x7fffffff` built a number of about 268 MB (#265).
#[test]
fn pregenesis_shifts_are_nops() {
    // Under consensus rules: policy discourages them as upgradable NOPs (#310).
    let pregenesis = |script: &[u8]| {
        eval(
            script,
            &mut MockChecker::new(),
            PREGENESIS_RULES | CONSENSUS_ONLY,
        )
    };
    let max_shift = [OP_PUSH + 4, 0xff, 0xff, 0xff, 0x7f];
    for shift in [OP_LSHIFTNUM, OP_RSHIFTNUM] {
        // Both operands are left on the stack untouched.
        let mut script = vec![OP_1];
        script.extend_from_slice(&max_shift);
        script.push(shift);
        script.extend_from_slice(&max_shift);
        script.extend_from_slice(&[OP_EQUALVERIFY, OP_1, OP_EQUAL]);
        assert!(pregenesis(&script).is_ok(), "opcode {shift:#x}");
    }
    // Repeating the shift that used to allocate is now cheap.
    let mut script = vec![OP_1];
    for _ in 0..20 {
        script.extend_from_slice(&max_shift);
        script.extend_from_slice(&[OP_LSHIFTNUM, OP_DROP]);
    }
    assert!(pregenesis(&script).is_ok());
}

#[test]
fn uses_two_phase_eval_gated_on_version() {
    assert!(!uses_two_phase_eval(1));
    assert!(uses_two_phase_eval(2));
}

#[test]
fn chronicle_two_phase_carries_stack() {
    let unlock = [OP_2, OP_3, OP_ADD];
    let lock = [OP_5, OP_EQUAL];
    let mut c = MockChecker::new();
    assert!(eval_two_phase(&unlock, &lock, &mut c, NO_FLAGS).is_ok());
    let mut c2 = MockChecker::new();
    let (stack, _) = eval_two_phase_with_stack(&unlock, &lock, &mut c2, NO_FLAGS).unwrap();
    assert_eq!(stack.len(), 1);
}

#[test]
fn chronicle_two_phase_clears_alt_stack() {
    let unlock = [OP_1, OP_TOALTSTACK, OP_2, OP_3, OP_ADD];
    let lock = [OP_5, OP_EQUAL];
    let mut c = MockChecker::new();
    assert!(eval_two_phase(&unlock, &lock, &mut c, NO_FLAGS).is_ok());
}

struct ScriptRecordingChecker {
    sig_checks: RefCell<Vec<bool>>,
    scripts: RefCell<Vec<Vec<u8>>>,
}

impl ScriptRecordingChecker {
    fn new(sig_checks: Vec<bool>) -> Self {
        ScriptRecordingChecker {
            sig_checks: RefCell::new(sig_checks),
            scripts: RefCell::new(Vec::new()),
        }
    }
}

impl Checker for ScriptRecordingChecker {
    fn check_sig(
        &mut self,
        _sig: &[u8],
        _pubkey: &[u8],
        script: &[u8],
    ) -> Result<bool, ChainGangError> {
        self.scripts.borrow_mut().push(script.to_vec());
        Ok(self.sig_checks.borrow_mut().pop().unwrap())
    }

    fn check_locktime(&self, _locktime: i64) -> Result<bool, ChainGangError> {
        Ok(true)
    }

    fn check_sequence(&self, _sequence: i64) -> Result<bool, ChainGangError> {
        Ok(true)
    }

    /// A Chronicle transaction, exempt from LOW_S, so the placeholder
    /// signatures below are not read as DER.
    fn tx_version(&self) -> Result<i32, ChainGangError> {
        Ok(2)
    }
}

#[test]
fn chronicle_two_phase_unlock_checksig_script_code() {
    let mut unlock = Script::new();
    unlock.append_data(b"s0");
    unlock.append_data(b"s1");
    unlock.append(OP_CODESEPARATOR);
    unlock.append_data(b"p1");
    unlock.append(OP_CHECKSIG);

    let mut lock = Script::new();
    lock.append_data(b"p0");
    lock.append(OP_CHECKSIG);

    let mut expected_unlock_code = Script::new();
    expected_unlock_code.append_data(b"p1");
    expected_unlock_code.append(OP_CHECKSIG);
    expected_unlock_code.append_data(b"p0");
    expected_unlock_code.append(OP_CHECKSIG);

    let mut expected_lock_code = Script::new();
    expected_lock_code.append_data(b"p0");
    expected_lock_code.append(OP_CHECKSIG);

    let mut checker = ScriptRecordingChecker::new(vec![true, true]);
    assert!(eval_two_phase(&unlock.0, &lock.0, &mut checker, NO_FLAGS).is_ok());

    let scripts = checker.scripts.borrow();
    assert_eq!(scripts.len(), 2);
    assert_eq!(scripts[0], expected_unlock_code.0);
    assert_eq!(scripts[1], expected_lock_code.0);
}

#[test]
fn uses_relaxed_malleability_gated_on_version() {
    assert!(!uses_relaxed_malleability(1));
    assert!(uses_relaxed_malleability(2));
}

#[test]
fn chronicle_relaxed_clean_stack_allows_extra_items() {
    let mut c = MockChecker::with_tx_version(2);
    assert!(eval(&[OP_1, OP_1], &mut c, NO_FLAGS).is_ok());
}

#[test]
fn strict_clean_stack_rejects_extra_items() {
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&[OP_1, OP_1], &mut c, NO_FLAGS).is_err());
}

#[test]
fn chronicle_minimalif_allows_non_minimal_true_operand() {
    let mut s = Script::new();
    s.append_data(&[0, 0, 0, 127]);
    s.append(OP_IF);
    s.append(OP_1);
    s.append(OP_ENDIF);
    s.append(OP_1);
    let mut c = MockChecker::with_tx_version(2);
    assert!(eval(&s.0, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn strict_minimalif_rejects_non_minimal_true_operand() {
    let mut s = Script::new();
    s.append_data(&[0, 0, 0, 127]);
    s.append(OP_IF);
    s.append(OP_1);
    s.append(OP_ENDIF);
    s.append(OP_1);
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&s.0, &mut c, NO_FLAGS).is_err());
}

#[test]
fn chronicle_nullfail_allows_failed_checksig_with_nonempty_sig() {
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(2),
    };
    let mut script = Script::new();
    script.append_data(&[0xaa, 0xbb]);
    script.append_data(&[0xcc, 0xdd]);
    script.append(OP_CHECKSIG);
    script.append(OP_DROP);
    script.append(OP_1);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

// DER-canonical R=S=1 and SIGHASH_ALL | SIGHASH_FORKID reach the mock ECDSA failure.
const NULLFAIL_SIGNATURE: &[u8] = &[0x30, 6, 2, 1, 1, 2, 1, 1, 0x41];

#[test]
fn strict_nullfail_rejects_failed_checksig_with_nonempty_sig() {
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(1),
    };
    let mut script = Script::new();
    script.append_data(NULLFAIL_SIGNATURE);
    script.append_data(&[0xcc, 0xdd]);
    script.append(OP_CHECKSIG);
    match eval(&script.0, &mut c, NO_FLAGS) {
        Err(ChainGangError::ScriptError(e)) => assert!(e.contains("NULLFAIL"), "{e}"),
        r => panic!("expected NULLFAIL, got {r:?}"),
    }
}

/// A checker that cannot give the transaction version is treated as a
/// non-malleable transaction, so NULLFAIL applies to it as to version 1 (#310).
#[test]
fn nullfail_applies_without_a_transaction_version() {
    let mut script = Script::new();
    script.append_data(NULLFAIL_SIGNATURE);
    script.append_data(&[0xcc, 0xdd]);
    script.append(OP_CHECKSIG);
    script.append(OP_NOT);
    for flags in [NO_FLAGS, CONSENSUS_ONLY] {
        let mut c = MockChecker::sig_checks(vec![false]);
        match eval(&script.0, &mut c, flags) {
            Err(ChainGangError::ScriptError(e)) => assert!(e.contains("NULLFAIL"), "{e}"),
            r => panic!("expected NULLFAIL with flags {flags:#x}, got {r:?}"),
        }
        let mut c = MockChecker::sig_checks(vec![false, false]);
        match eval(
            &one_of_two_multisig_not(NULLFAIL_SIGNATURE).0,
            &mut c,
            flags,
        ) {
            Err(ChainGangError::ScriptError(e)) => assert!(e.contains("NULLFAIL"), "{e}"),
            r => panic!("expected multisig NULLFAIL with flags {flags:#x}, got {r:?}"),
        }
    }
}

/// `<sig with S = 0x7fff...ff> <key> CHECKSIG NOT`. That S is above half the
/// curve order, so LOW_S rejects it before the signature is checked.
fn high_s_checksig_not() -> Script {
    let mut sig = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20, 0x7f];
    sig.extend_from_slice(&[0xff; 31]);
    sig.push(0x41);
    let mut script = Script::new();
    script.append_data(&sig);
    script.append_data(&[0xcc, 0xdd]);
    script.append(OP_CHECKSIG);
    script.append(OP_NOT);
    script
}

/// LOW_S applies to a checker without a transaction version too (#310).
#[test]
fn low_s_applies_without_a_transaction_version() {
    for flags in [NO_FLAGS, CONSENSUS_ONLY] {
        let mut c = MockChecker::sig_checks(vec![false]);
        match eval(&high_s_checksig_not().0, &mut c, flags) {
            Err(ChainGangError::ScriptError(e)) => {
                assert!(e.contains("S value is unnecessarily high"), "{e}")
            }
            r => panic!("expected LOW_S with flags {flags:#x}, got {r:?}"),
        }
    }
    // A version 2 transaction after Chronicle is exempt, as in the node.
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(2),
    };
    assert!(eval(&high_s_checksig_not().0, &mut c, NO_FLAGS).is_ok());
}

/// Pre-Genesis rules imply a pre-Chronicle output, so the Chronicle opcode
/// gate applies whether or not the checker knows the output's era, and
/// whatever the transaction version (#310).
#[test]
fn pregenesis_rules_gate_chronicle_opcodes_without_an_era() {
    let checkers = || {
        [
            MockChecker::new(),
            MockChecker::with_tx_version(1),
            MockChecker::with_tx_version(2),
        ]
    };
    let consensus = PREGENESIS_RULES | CONSENSUS_ONLY;
    for mut c in checkers() {
        let mut run = |script: &[u8], flags| eval(script, &mut c, flags);
        for flags in [PREGENESIS_RULES, consensus] {
            // Disabled, even in a branch that does not run
            for op in [OP_2MUL, OP_2DIV] {
                assert!(run(&[OP_1, op, OP_2, OP_EQUAL], flags).is_err(), "{op:#x}");
                assert!(
                    run(&[OP_0, OP_IF, op, OP_ENDIF, OP_1], flags).is_err(),
                    "{op:#x}"
                );
            }
            // Reserved
            assert!(run(&[OP_VER, OP_DROP, OP_1], flags).is_err());
            assert!(run(&[OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_ENDIF, OP_1], flags).is_err());
        }
        // Upgradable NOPs: no-ops under consensus, discouraged by policy
        for op in [OP_SUBSTR, OP_LEFT, OP_RIGHT, OP_LSHIFTNUM, OP_RSHIFTNUM] {
            assert!(run(&[OP_1, op], consensus).is_ok(), "{op:#x}");
            assert!(run(&[OP_1, op], PREGENESIS_RULES).is_err(), "{op:#x}");
        }
    }
    // After Genesis, a checker without an era still takes the output to be
    // post-Chronicle, as docs/Chronicle.md describes.
    for mut c in checkers() {
        assert!(eval(&[OP_1, OP_2MUL, OP_2, OP_EQUAL], &mut c, NO_FLAGS).is_ok());
    }
}

/// `0 <sig> 1 <key> <key> 2 CHECKMULTISIG NOT`, a 1-of-2 multisig
fn one_of_two_multisig_not(sig: &[u8]) -> Script {
    let mut script = Script::new();
    script.append(OP_0);
    script.append_data(sig);
    script.append_slice(&[OP_1, OP_9, OP_9, OP_2, OP_CHECKMULTISIG, OP_NOT]);
    script
}

#[test]
fn strict_nullfail_rejects_failed_checkmultisig_when_keys_run_out() {
    // Neither key matches, so the keys run out before the signature does.
    // chain-gang used to return false there without the NULLFAIL check.
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false, false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(1),
    };
    let script = one_of_two_multisig_not(NULLFAIL_SIGNATURE);
    match eval(&script.0, &mut c, NO_FLAGS) {
        Err(ChainGangError::ScriptError(e)) => assert!(e.contains("NULLFAIL"), "{e}"),
        r => panic!("expected NULLFAIL, got {r:?}"),
    }
}

#[test]
fn strict_nullfail_allows_failed_checkmultisig_with_empty_sig() {
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false, false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(1),
    };
    let script = one_of_two_multisig_not(&[]);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn chronicle_nullfail_allows_failed_checkmultisig_with_nonempty_sig() {
    let mut c = MockChecker {
        sig_checks: RefCell::new(vec![false, false]),
        locktime_checks: RefCell::new(vec![true; 32]),
        sequence_checks: RefCell::new(vec![true; 32]),
        tx_version: Some(2),
    };
    let script = one_of_two_multisig_not(&[0xaa, 0xbb]);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn checkmultisig_stops_when_sigs_outnumber_keys() {
    // 2-of-2 whose first check fails: two signatures remain for one key, so
    // the node stops without checking the second pair. The mock has a single
    // result and panics on a second check.
    let mut c = MockChecker::sig_checks(vec![false]);
    let s = [
        OP_0,
        OP_0,
        OP_0,
        OP_2,
        OP_9,
        OP_9,
        OP_2,
        OP_CHECKMULTISIG,
        OP_NOT,
    ];
    assert!(eval(&s, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn is_push_only_accepts_data_pushes() {
    let mut script = Script::new();
    script.append_data(b"sig");
    script.append_data(b"pubkey");
    assert!(is_push_only(&script.0));
}

#[test]
fn is_push_only_rejects_functional_opcodes() {
    assert!(!is_push_only(&[OP_2, OP_3, OP_ADD]));
}

#[test]
fn max_script_num_length_by_context() {
    let c1 = MockChecker::with_tx_version(1);
    assert_eq!(
        max_script_num_length(&c1, NO_FLAGS),
        MAX_SCRIPT_NUM_LENGTH_GENESIS
    );
    let c2 = MockChecker::with_tx_version(2);
    assert_eq!(
        max_script_num_length(&c2, NO_FLAGS),
        MAX_SCRIPT_NUM_LENGTH_CHRONICLE
    );
    let c3 = MockChecker::new();
    assert_eq!(
        max_script_num_length(&c3, NO_FLAGS),
        MAX_SCRIPT_NUM_LENGTH_GENESIS
    );
    assert_eq!(
        max_script_num_length(&c3, PREGENESIS_RULES),
        MAX_SCRIPT_NUM_LENGTH_PREGENESIS
    );
}

/// A checker that only reports an output era and a numeric policy limit
struct EraChecker {
    post_chronicle: bool,
    policy_limit: Option<usize>,
}

impl Checker for EraChecker {
    fn utxo_after_chronicle(&self) -> Option<bool> {
        Some(self.post_chronicle)
    }
    fn script_num_policy_limit(&self) -> Option<usize> {
        self.policy_limit
    }
    fn check_sig(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Result<bool, ChainGangError> {
        unreachable!()
    }
    fn check_locktime(&self, _: i64) -> Result<bool, ChainGangError> {
        unreachable!()
    }
    fn check_sequence(&self, _: i64) -> Result<bool, ChainGangError> {
        unreachable!()
    }
}

/// A policy limit can tighten the consensus limit for the output's era but
/// never loosen it, though the node's `-maxscriptnumlengthpolicy` can (#246)
#[test]
fn script_num_policy_limit_capped_at_consensus() {
    for (post_chronicle, consensus) in [
        (false, MAX_SCRIPT_NUM_LENGTH_GENESIS),
        (true, MAX_SCRIPT_NUM_LENGTH_CHRONICLE),
    ] {
        let limit = |policy_limit, flags| {
            max_script_num_length(
                &EraChecker {
                    post_chronicle,
                    policy_limit,
                },
                flags,
            )
        };
        assert_eq!(limit(None, NO_FLAGS), consensus);
        assert_eq!(limit(Some(64 * 1024 * 1024), NO_FLAGS), consensus);
        assert_eq!(limit(Some(usize::MAX), NO_FLAGS), consensus);
        assert_eq!(limit(Some(consensus + 1), NO_FLAGS), consensus);
        assert_eq!(limit(Some(600_000), NO_FLAGS), 600_000);
        // 0 means no policy limit, as in the node
        assert_eq!(limit(Some(0), NO_FLAGS), consensus);
        assert_eq!(limit(Some(600_000), CONSENSUS_ONLY), consensus);
        assert_eq!(limit(Some(usize::MAX), CONSENSUS_ONLY), consensus);
    }
}

/// A minimally encoded number of `len` bytes: zeros, then a 1 in the top byte,
/// so BIN2NUM can strip nothing and the length is the number's own.
fn minimal_number_push(len: usize) -> Script {
    let mut script = Script::new();
    script.append(OP_PUSHDATA4);
    script.append_slice(&(len as u32).to_le_bytes());
    script.0.extend(std::iter::repeat_n(0u8, len - 1));
    script.0.push(1);
    script
}

/// The Genesis limit applies to BIN2NUM's result. A 750,001-byte minimal
/// number exceeds it; the script then drops the result and leaves a lone 1, so
/// the only way it can fail is BIN2NUM itself. (The earlier version of this
/// test pushed zeros and left two items on the stack. Once BIN2NUM checked its
/// result, as the node does, the zeros became a valid zero and the test went on
/// passing only through a clean-stack violation — #36.)
#[test]
fn genesis_script_num_limit_rejects_oversized_bin2num() {
    let mut script = minimal_number_push(750_001);
    script.append(OP_BIN2NUM);
    script.append(OP_DROP);
    script.append(OP_1);
    let mut c = MockChecker::with_tx_version(1);
    let err = eval(&script.0, &mut c, NO_FLAGS).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum length of 750000"),
        "failed for the wrong reason: {err}"
    );
}

/// The same 750,001-byte number is within Chronicle's limit.
#[test]
fn chronicle_script_num_limit_accepts_bin2num_genesis_rejects() {
    let mut script = minimal_number_push(750_001);
    script.append(OP_BIN2NUM);
    script.append(OP_DROP);
    script.append(OP_1);
    let mut c = MockChecker::with_tx_version(2);
    eval(&script.0, &mut c, NO_FLAGS).unwrap();
}

/// BIN2NUM checks the length of the number it produces, not of its input
/// (#36). The node minimally encodes and then checks (`MinimallyEncode`, then
/// `IsMinimallyEncoded` against the limit), because padding is exactly what the
/// opcode removes. chain-gang checked the input first, so under the pre-Genesis
/// 4-byte limit it rejected every 5-byte padded input — eight rows of
/// bitcoin-sv's own `script_tests.json`, quoted here with the node's result.
#[test]
fn bin2num_limits_the_result_not_the_input() {
    let pregenesis = |script: &[u8]| eval(script, &mut MockChecker::new(), PREGENESIS_RULES);
    let push5 = |bytes: [u8; 5]| {
        let mut s = vec![OP_PUSH + 5];
        s.extend_from_slice(&bytes);
        s.push(OP_BIN2NUM);
        s
    };
    let equals = |mut s: Vec<u8>, expected: &[u8]| {
        s.push(OP_PUSH + expected.len() as u8);
        s.extend_from_slice(expected);
        s.push(OP_EQUAL);
        s
    };

    // "0x05 0x0100000000 BIN2NUM 1 EQUAL" -> OK
    pregenesis(&equals(push5([0x01, 0, 0, 0, 0]), &[0x01])).unwrap();
    // "0x05 0xFE00000000 BIN2NUM 254 EQUAL" -> OK; 0xfe needs a sign byte
    pregenesis(&equals(push5([0xfe, 0, 0, 0, 0]), &[0xfe, 0x00])).unwrap();
    // "0x05 0x0500000080 BIN2NUM 0x01 0x85 EQUAL" -> OK
    pregenesis(&equals(push5([0x05, 0, 0, 0, 0x80]), &[0x85])).unwrap();
    // "0x05 0xffffff7f80 BIN2NUM -2147483647 EQUAL" -> OK; exactly 4 bytes
    pregenesis(&equals(
        push5([0xff, 0xff, 0xff, 0x7f, 0x80]),
        &[0xff, 0xff, 0xff, 0xff],
    ))
    .unwrap();
    // "0x05 0x0100800000 BIN2NUM 8388609 EQUAL" -> OK; the significant zero stays
    pregenesis(&equals(
        push5([0x01, 0x00, 0x80, 0x00, 0x00]),
        &[0x01, 0x00, 0x80, 0x00],
    ))
    .unwrap();
    // "0x05 0xffffffff00 BIN2NUM 2147483647 EQUAL" -> INVALID_NUMBER_RANGE:
    // already minimal at 5 bytes, so the result itself is over the limit
    let err = pregenesis(&equals(
        push5([0xff, 0xff, 0xff, 0xff, 0x00]),
        &[0xff, 0xff, 0xff, 0x7f],
    ))
    .unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum length of 4"),
        "{err}"
    );

    // At Genesis the same rule: 750,001 zero bytes are a valid zero.
    let mut zeros = Script::new();
    zeros.append(OP_PUSHDATA4);
    zeros.append_slice(&(750_001_u32).to_le_bytes());
    zeros.0.extend(std::iter::repeat_n(0u8, 750_001));
    zeros.append(OP_BIN2NUM);
    zeros.append(OP_0);
    zeros.append(OP_EQUAL);
    eval(&zeros.0, &mut MockChecker::with_tx_version(1), NO_FLAGS).unwrap();
}

/// The examples from #36, with what the node returns. The bytes are little
/// endian in script order: `00 02` is 512 and already minimal, `02 00` is 2 with
/// a padding byte, `05 80` is -5 with the sign in a padding byte. The uahf spec
/// writes the same examples most significant byte first, which is how
/// `0x0000000002 -> 0x02` reads there and why it looked wrong here.
#[test]
fn bin2num_issue_36_examples() {
    for (input, node) in [
        (&[0x00, 0x02][..], &[0x00, 0x02][..]),
        (&[0x02, 0x00][..], &[0x02][..]),
        (&[0x05, 0x80][..], &[0x85][..]),
    ] {
        let mut script = vec![OP_PUSH + input.len() as u8];
        script.extend_from_slice(input);
        script.push(OP_BIN2NUM);
        script.push(OP_PUSH + node.len() as u8);
        script.extend_from_slice(node);
        script.push(OP_EQUAL);
        eval(&script, &mut MockChecker::new(), NO_FLAGS)
            .unwrap_or_else(|e| panic!("{input:02x?} BIN2NUM should be {node:02x?}: {e}"));
    }
}

/// Regression: minimal encoding is a script *number* rule, so it must not be
/// applied to arbitrary data pushes. A 33-byte pubkey or a 20-byte hash hits
/// the non-minimal byte pattern by chance, which rejected roughly one in 128
/// otherwise standard P2PKH spends. See issue #166.
#[test]
fn data_push_is_not_subject_to_minimal_number_encoding() {
    for last in [0x01u8, 0x80, 0x00] {
        let mut script = Script::new();
        script.append_data(&{
            let mut data = [0x11u8; 33];
            data[32] = last;
            data
        });
        script.append(OP_DROP);
        script.append(OP_1);
        let mut c = MockChecker::with_tx_version(1);
        assert!(
            eval(&script.0, &mut c, NO_FLAGS).is_ok(),
            "33-byte push ending {last:02x} should be accepted"
        );
    }
}

/// The real-world case from issue #166: a public key ending `09 80`.
#[test]
fn pubkey_ending_in_0x80_is_pushable() {
    let pubkey =
        hex::decode("02662669564a4f4e579f92fe785cc66d60761c0b8a1cb28d0c23241ea244090980").unwrap();
    let mut script = Script::new();
    script.append_data(&pubkey);
    script.append(OP_HASH160);
    script.append(OP_DROP);
    script.append(OP_1);
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

/// Dropping the push-time check must not lose minimal-number enforcement: it
/// still applies wherever a stack item is consumed as a number.
#[test]
fn numeric_operands_still_require_minimal_encoding() {
    // Bigint arithmetic operand.
    let mut script = Script::new();
    script.append_data(&[0x00u8, 0x00]);
    script.append(OP_1ADD);
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_err());

    // Two non-minimal operands to a binary op.
    let mut script = Script::new();
    script.append_data(&[0x01u8, 0x00]);
    script.append_data(&[0x01u8, 0x00]);
    script.append(OP_ADD);
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_err());

    // The minimally encoded equivalent is fine.
    let mut script = Script::new();
    script.append_data(&[0x11u8]);
    script.append(OP_1ADD);
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

/// Chronicle (tx version > 1) relaxes the malleability rules, so non-minimal
/// numeric operands are accepted there as before.
#[test]
fn chronicle_does_not_require_minimal_numeric_operands() {
    let mut script = Script::new();
    script.append_data(&[0x01u8, 0x00]);
    script.append(OP_1ADD);
    let mut c = MockChecker::with_tx_version(2);
    assert!(eval(&script.0, &mut c, NO_FLAGS).is_ok());
}

/// BIP-62 minimal *push* enforcement is unchanged.
#[test]
fn minimal_push_rule_still_enforced() {
    // OP_PUSHDATA1 used for a length that a direct push encodes.
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&[OP_PUSHDATA1, 1, 0x11, OP_DROP, OP_1], &mut c, NO_FLAGS).is_err());
    // A 1-byte push of 0x01 must use OP_1.
    let mut c = MockChecker::with_tx_version(1);
    assert!(eval(&[OP_PUSH + 1, 0x01, OP_DROP, OP_1], &mut c, NO_FLAGS).is_err());
}

/// Evaluates `<push> OP_DROP OP_1` with malleability rules enforced (a version
/// 1 transaction), so the only thing that can fail it is the push itself.
fn eval_push(push: &[u8], tx_version: i32) -> Result<(), ChainGangError> {
    let mut script = push.to_vec();
    script.push(OP_DROP);
    script.push(OP_1);
    eval(
        &script,
        &mut MockChecker::with_tx_version(tx_version),
        NO_FLAGS,
    )
}

fn assert_non_minimal(push: &[u8]) {
    match eval_push(push, 1) {
        Err(e) if e.to_string().contains("Non-minimal push") => {}
        other => panic!("{push:02x?} should be non-minimal, got {other:?}"),
    }
}

/// Single-byte pushes, against the node's `CheckMinimalPush` (#203).
///
/// A byte an opcode can push by itself must use it: 1..=16 (OP_1..OP_16) and
/// 0x81, which is what OP_1NEGATE pushes. Every other byte, 0x00 included,
/// takes a one-byte push, because OP_0 pushes empty data rather than a zero
/// byte. This used to reject 0x00 and 0x4f (OP_1NEGATE's opcode, not its value)
/// and accept 0x81.
///
/// Checked against bitcoin-sv's `script_tests.json`: every one of its 21
/// MINIMALDATA push rows agrees, including "0x01 0x81 DROP 1" -> MINIMALDATA,
/// which this accepted before.
#[test]
fn single_byte_minimal_pushes_match_the_node() {
    for byte in 1..=16u8 {
        assert_non_minimal(&[1, byte]);
    }
    assert_non_minimal(&[1, 0x81]);

    for byte in [0x00, 0x11, 0x4f, 0x80, 0x82, 0xff] {
        eval_push(&[1, byte], 1).unwrap_or_else(|e| panic!("01 {byte:02x} is minimal: {e}"));
    }
}

/// The PUSHDATA forms are minimal only above the size the next smaller form
/// can carry, as in the node. Unchanged by #203; pinned here alongside it.
#[test]
fn pushdata_minimal_boundaries_match_the_node() {
    let pushdata = |op: u8, len: usize| {
        let mut push = vec![op];
        match op {
            OP_PUSHDATA1 => push.push(len as u8),
            OP_PUSHDATA2 => push.extend_from_slice(&(len as u16).to_le_bytes()),
            _ => push.extend_from_slice(&(len as u32).to_le_bytes()),
        }
        push.extend(std::iter::repeat_n(0x5a, len));
        push
    };
    assert_non_minimal(&pushdata(OP_PUSHDATA1, 75));
    eval_push(&pushdata(OP_PUSHDATA1, 76), 1).unwrap();
    assert_non_minimal(&pushdata(OP_PUSHDATA2, 255));
    eval_push(&pushdata(OP_PUSHDATA2, 256), 1).unwrap();
    assert_non_minimal(&pushdata(OP_PUSHDATA4, 65_535));
    eval_push(&pushdata(OP_PUSHDATA4, 65_536), 1).unwrap();
}

/// Malleable transactions (version > 1) are not held to minimal pushes, as the
/// node's `EnforceNonMalleability` has it under Chronicle.
#[test]
fn malleable_transactions_skip_the_minimal_push_rule() {
    eval_push(&[1, 0x05], 2).unwrap();
    eval_push(&[1, 0x81], 2).unwrap();
}

/// `data` as the shortest push, followed by `ops`.
fn push_then(data: &[u8], ops: &[u8]) -> Vec<u8> {
    let mut script = Script::new();
    script.append_data(data);
    script.append_slice(ops);
    script.0
}

/// Before Genesis the node limits numeric operands to 4 bytes but not
/// results: two 4-byte operands add to 5 bytes and multiply to 8, and the
/// result compares as bytes (bitcoin-sv's script_tests.json rows 313, 438 and
/// 985 to 988). Only using such a result as a number again fails. After
/// Genesis the limit is far above either, so nothing changes there.
#[test]
fn pregenesis_arithmetic_results_may_exceed_four_bytes() {
    let max = [0xff, 0xff, 0xff, 0x7f]; // 2147483647
    let mut add = push_then(&max, &[OP_DUP, OP_ADD]);
    add.extend(push_then(&[0xfe, 0xff, 0xff, 0xff, 0x00], &[OP_EQUAL]));
    let mut mul = push_then(&max, &[OP_DUP, OP_MUL]);
    mul.extend(push_then(
        &[0x01, 0, 0, 0, 0xff, 0xff, 0xff, 0x3f],
        &[OP_EQUAL],
    ));
    let mut negative = push_then(&max, &[OP_NEGATE, OP_1SUB]);
    negative.extend(push_then(&[0, 0, 0, 0x80, 0x80], &[OP_EQUAL]));
    for script in [&add, &mul, &negative] {
        pass_pregenesis(script);
        pass(script);
    }

    // The 5-byte sum is not a pre-Genesis operand.
    let reuse = push_then(&max, &[OP_DUP, OP_ADD, OP_1ADD, OP_DROP, OP_1]);
    let err = eval(&reuse, &mut MockChecker::new(), PREGENESIS_RULES).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum length of 4"),
        "{err}"
    );
    pass(&reuse);
}

/// A boolean is read at any length, in every era, as the node's `CastToBool`
/// does (script_tests.json row 182: `1 0x05 0x0100000000 VERIFY`). VERIFY and
/// IF used to reject anything over 4 bytes.
#[test]
fn booleans_are_read_at_any_length() {
    let five_true = [0x01, 0, 0, 0, 0];
    let five_false = [0, 0, 0, 0, 0x80]; // negative zero
    let mut long_true = [0u8; 520];
    long_true[519] = 0x01;
    for flags in [NO_FLAGS, PREGENESIS_RULES] {
        let run = |script: &[u8]| eval(script, &mut MockChecker::new(), flags);
        run(&push_then(&five_true, &[OP_VERIFY, OP_1])).unwrap();
        run(&push_then(&long_true, &[OP_VERIFY, OP_1])).unwrap();
        run(&push_then(
            &five_true,
            &[OP_IF, OP_1, OP_ELSE, OP_0, OP_ENDIF],
        ))
        .unwrap();
        run(&push_then(
            &five_false,
            &[OP_NOTIF, OP_1, OP_ELSE, OP_0, OP_ENDIF],
        ))
        .unwrap();
        let err = run(&push_then(&five_false, &[OP_VERIFY, OP_1])).unwrap_err();
        assert!(err.to_string().contains("OP_VERIFY failed"), "{err}");
    }
}

/// OP_CHECKLOCKTIMEVERIFY and OP_CHECKSEQUENCEVERIFY read their operand as up
/// to 5 bytes and leave it on the stack, as the node does (BIP 65, BIP 112).
/// chain-gang used to pop it and read it as a 4-byte number.
#[test]
fn locktime_operands_are_five_bytes_and_stay_on_the_stack() {
    let run =
        |script: &[u8], mut checker: MockChecker| eval(script, &mut checker, PREGENESIS_RULES);

    // 2147483648 CHECKSEQUENCEVERIFY (row 709): bit 31 is the disable flag,
    // so it is a NOP and the transaction is not consulted. The operand it
    // leaves is the true value the script ends on.
    let disabled = push_then(&[0, 0, 0, 0x80, 0], &[OP_CHECKSEQUENCEVERIFY]);
    run(&disabled, MockChecker::sequence_checks(vec![false])).unwrap();

    // 4294967296 has bit 31 clear, so the transaction is checked (row 1475).
    let above = push_then(&[0, 0, 0, 0, 0x01], &[OP_CHECKSEQUENCEVERIFY]);
    run(&above, MockChecker::new()).unwrap();
    assert!(run(&above, MockChecker::sequence_checks(vec![false])).is_err());

    // The operand stays: a script ending on it ends on its value.
    for op in [OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY] {
        run(&[OP_1, op], MockChecker::new()).unwrap();
        let err = run(&[OP_0, op], MockChecker::new()).unwrap_err();
        assert!(err.to_string().contains("Top of stack is false"), "{err}");
        let err = run(&[OP_1NEGATE, op, OP_1], MockChecker::new()).unwrap_err();
        assert!(err.to_string().contains("Negative lock time"), "{err}");
        // Not minimally encoded, where the policy rules apply.
        let padded = push_then(&[0x01, 0x00], &[op]);
        run(&padded, MockChecker::new()).unwrap();
        let err = run(&padded, MockChecker::with_tx_version(1)).unwrap_err();
        assert!(err.to_string().contains("minimally encoded"), "{err}");
    }

    // A 5-byte lock time is checked like any other.
    let cltv = push_then(&[0x81, 0, 0, 0, 0], &[OP_CHECKLOCKTIMEVERIFY]);
    run(&cltv, MockChecker::new()).unwrap();
    assert!(run(&cltv, MockChecker::locktime_checks(vec![false])).is_err());
    // So is one past i32, a timestamp from 2038 on.
    let past_i32 = push_then(&[0, 0, 0, 0x80, 0], &[OP_CHECKLOCKTIMEVERIFY]);
    run(&past_i32, MockChecker::new()).unwrap();
    assert!(run(&past_i32, MockChecker::locktime_checks(vec![false])).is_err());
}

/// OP_NUM2BIN as the node does it, in every era: the number is minimally
/// encoded first, so a padded number can shrink and negative zero fits in no
/// bytes, and the sign goes on the last byte of the result (script_tests.json
/// rows 843 to 855). chain-gang used to put the sign on the first byte and
/// reject sizes below the number's padded length, including size 0.
#[test]
fn num2bin_matches_the_node() {
    let num2bin = |n: &[u8], size: usize| {
        let mut script = push_then(n, &[]);
        script.extend(push_then(&encode_num(size as i64).unwrap(), &[OP_NUM2BIN]));
        script
    };
    let equals = |mut script: Vec<u8>, expected: &[u8]| {
        script.extend(push_then(expected, &[OP_EQUAL]));
        script
    };
    let mut minus_42_in_10 = [0u8; 10];
    minus_42_in_10[0] = 0x2a;
    minus_42_in_10[9] = 0x80;
    for flags in [NO_FLAGS, PREGENESIS_RULES] {
        let run = |script: &[u8]| eval(script, &mut MockChecker::new(), flags);
        for (n, size, expected) in [
            (&[][..], 0, &[][..]),
            (&[], 7, &[0; 7]),
            (&[0xaa], 2, &[0x2a, 0x80]),
            (&[0xaa], 10, &minus_42_in_10),
            (
                &[0xab, 0xcd, 0xef, 0x42, 0x80],
                4,
                &[0xab, 0xcd, 0xef, 0xc2],
            ),
            (&[0x01, 0x00, 0x00], 1, &[0x01]),
            (&[0x80], 0, &[]),
            (&[0x80], 3, &[0, 0, 0]),
        ] {
            run(&equals(num2bin(n, size), expected)).unwrap_or_else(|e| {
                panic!("flags {flags:#x}: {n:02x?} {size} NUM2BIN should be {expected:02x?}: {e}")
            });
        }
        // Too short for the number, even minimally encoded.
        for (n, size) in [(&[0x01][..], 0), (&[0xff, 0x00], 1), (&[0xff, 0x80], 1)] {
            let err = run(&num2bin(n, size)).unwrap_err();
            assert!(err.to_string().contains("does not fit"), "{err}");
        }
        let err = run(&[OP_1, OP_1NEGATE, OP_NUM2BIN]).unwrap_err();
        assert!(err.to_string().contains("out of range"), "{err}");
    }
}

/// Before Genesis the size can reach the node's 520-byte element limit, past
/// the 4-byte number limit chain-gang used to apply (rows 845, 849 and 850),
/// and no further. After Genesis it can reach i32::MAX.
#[test]
fn pregenesis_num2bin_reaches_520_bytes() {
    let num2bin = |size: i64| push_then(&encode_num(size).unwrap(), &[OP_NUM2BIN]);
    let mut at_limit = vec![OP_1NEGATE];
    at_limit.extend(num2bin(520));
    pass_pregenesis(&at_limit);
    let mut over = vec![OP_1NEGATE];
    over.extend(num2bin(521));
    let err = eval(&over, &mut MockChecker::new(), PREGENESIS_RULES).unwrap_err();
    assert!(err.to_string().contains("out of range"), "{err}");
    pass(&over);
}

/// Fails before Genesis with `reason`, and passes after it, where the node's
/// size limits are gone.
fn assert_pregenesis_limit(script: &[u8], reason: &str) {
    match eval(script, &mut MockChecker::new(), PREGENESIS_RULES) {
        Err(e) if e.to_string().contains(reason) => {}
        other => panic!("before Genesis, expected {reason:?}, got {other:?}"),
    }
    pass(script);
}

/// Before Genesis the node limits a push, and an OP_CAT result, to 520 bytes,
/// and checks a push in a branch that does not execute too (script_tests.json
/// rows 827, 1179 and 1180).
#[test]
fn pregenesis_elements_are_limited_to_520_bytes() {
    let push = |len: usize, ops: &[u8]| push_then(&vec![0x5a; len], ops);
    let skipped = |len: usize| {
        let mut script = vec![OP_0, OP_IF];
        script.extend(push(len, &[OP_ENDIF, OP_1]));
        script
    };
    let cat = |a: usize, b: usize| {
        let mut script = push(a, &[]);
        script.extend(push(b, &[OP_CAT]));
        script
    };

    pass_pregenesis(&push(520, &[]));
    pass_pregenesis(&skipped(520));
    pass_pregenesis(&cat(260, 260));
    assert_pregenesis_limit(&push(521, &[]), "Push of 521 bytes");
    assert_pregenesis_limit(&skipped(521), "Push of 521 bytes");
    // OP_PUSHDATA2 and OP_PUSHDATA4, the forms that can carry that much.
    for len in [521, 70_000] {
        assert_pregenesis_limit(&push(len, &[OP_DROP, OP_1]), "exceeds the pre-Genesis");
        assert_pregenesis_limit(&skipped(len), "exceeds the pre-Genesis");
    }
    assert_pregenesis_limit(&cat(260, 261), "OP_CAT result");
}

/// Before Genesis the node allows at most 1,000 items on the stack and alt
/// stack together (rows 1183 and 1184).
#[test]
fn pregenesis_stacks_are_limited_to_1000_items() {
    let ones = |n: usize, ops: &[u8]| {
        let mut script = vec![OP_1; n];
        script.extend_from_slice(ops);
        script
    };
    pass_pregenesis(&ones(1_000, &[]));
    pass_pregenesis(&ones(1_000, &[OP_TOALTSTACK]));
    assert_pregenesis_limit(&ones(1_001, &[]), "1000 items");
    assert_pregenesis_limit(&ones(1_000, &[OP_TOALTSTACK, OP_1]), "1000 items");
    assert_pregenesis_limit(&ones(1_000, &[OP_DUP, OP_DROP]), "1000 items");
}

/// Before Genesis the node rejects a script over 10,000 bytes (row 1185).
#[test]
fn pregenesis_scripts_are_limited_to_10000_bytes() {
    // Empty pushes in a skipped branch: under the opcode limit, and nothing
    // on the stack.
    let script = |len: usize| {
        let mut script = vec![OP_0, OP_IF];
        script.extend(vec![OP_0; len - 4]);
        script.extend_from_slice(&[OP_ENDIF, OP_1]);
        script
    };
    pass_pregenesis(&script(10_000));
    assert_pregenesis_limit(&script(10_001), "Script of 10001 bytes");
}

/// Before Genesis the node allows an OP_CHECKMULTISIG at most 20 keys (row
/// 1268).
#[test]
fn pregenesis_multisig_is_limited_to_20_keys() {
    let zero_of = |keys: u8, op: u8| {
        let mut script = vec![OP_0, OP_0];
        script.extend(vec![OP_1; keys as usize]);
        script.extend(push_then(&[keys], &[op]));
        script.push(OP_1);
        script
    };
    for op in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
        pass_pregenesis(&zero_of(20, op));
        assert_pregenesis_limit(&zero_of(21, op), "20 keys");
    }
}

/// Before Genesis the node allows a script 500 opcodes above OP_16, counted as
/// it reads them, executed or not. Pushes and small numbers are free, and an
/// OP_CHECKMULTISIG adds its keys. `script_tests.json` has no row for this.
#[test]
fn pregenesis_scripts_are_limited_to_500_opcodes() {
    let script = |prefix: &[u8], nops: usize, suffix: &[u8]| {
        let mut script = prefix.to_vec();
        script.extend(vec![OP_NOP; nops]);
        script.extend_from_slice(suffix);
        script.push(OP_1);
        script
    };
    pass_pregenesis(&script(&[], 500, &[]));
    assert_pregenesis_limit(&script(&[], 501, &[]), "500 opcodes");

    // Pushes and small numbers do not count.
    let mut free = vec![OP_1; 600];
    free.extend(push_then(&[0x5a; 10], &[OP_DROP]));
    pass_pregenesis(&script(&free, 499, &[]));
    assert_pregenesis_limit(&script(&free, 500, &[]), "500 opcodes");

    // A skipped branch counts, its IF and ENDIF included.
    pass_pregenesis(&script(&[OP_0, OP_IF], 498, &[OP_ENDIF]));
    assert_pregenesis_limit(&script(&[OP_0, OP_IF], 499, &[OP_ENDIF]), "500 opcodes");

    // A 0-of-20 multisig counts 21: the opcode and its keys.
    let mut multisig = vec![OP_0, OP_0];
    multisig.extend(vec![OP_1; 20]);
    multisig.extend(push_then(&[20], &[OP_CHECKMULTISIG, OP_DROP]));
    pass_pregenesis(&script(&multisig, 478, &[]));
    assert_pregenesis_limit(&script(&multisig, 479, &[]), "500 opcodes");
}

/// Runs `script` under consensus rules only, where operands need not be
/// minimally encoded.
fn eval_consensus(script: &[u8]) -> Result<(), ChainGangError> {
    eval(script, &mut MockChecker::new(), CONSENSUS_ONLY)
}

/// Asserts that the policy rules reject `script` for a padded number.
fn assert_policy_rejects_padding(script: &[u8]) {
    let err = eval(script, &mut MockChecker::with_tx_version(1), NO_FLAGS).unwrap_err();
    assert!(err.to_string().contains("not minimally encoded"), "{err}");
}

/// After Genesis the node reads the operands of OP_PICK, OP_ROLL, OP_SPLIT,
/// OP_LSHIFT and OP_RSHIFT as script numbers up to the era's length limit,
/// as it does arithmetic operands. chain-gang read them as 4-byte numbers, so
/// it rejected a 5-byte operand the node accepts (#280).
#[test]
fn post_genesis_index_operands_take_the_script_number_limit() {
    // 2^32, minimally encoded in 5 bytes.
    let two_pow_32 = [OP_PUSH + 5, 0, 0, 0, 0, 1];
    // 1, padded to 5 bytes: not minimal, so only consensus accepts it.
    let padded_one = [OP_PUSH + 5, 1, 0, 0, 0, 0];

    // A shift past every bit of the value clears it, as the node's
    // `n >= values.size() * 8` arm does.
    // 2^72 is past usize on any target.
    let two_pow_72 = [OP_PUSH + 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for op in [OP_LSHIFT, OP_RSHIFT] {
        for count in [&two_pow_32[..], &two_pow_72] {
            let mut script = vec![OP_PUSH + 1, 0xff];
            script.extend(count);
            script.extend([op, OP_PUSH + 1, 0x00, OP_EQUAL]);
            pass(&script);
            fail_pregenesis(&script);
        }
    }
    // A padded shift count is the number it encodes.
    for (op, expected) in [(OP_LSHIFT, [0x02, 0x00]), (OP_RSHIFT, [0x00, 0x80])] {
        let mut script = vec![OP_PUSH + 2, 0x01, 0x00];
        script.extend(padded_one);
        script.extend([op, OP_PUSH + 2, expected[0], expected[1], OP_EQUAL]);
        eval_consensus(&script).unwrap_or_else(|e| panic!("{op:#x}: {e}"));
        assert_policy_rejects_padding(&script);
    }

    // OP_PICK and OP_ROLL with a padded index: [1 2] 1 PICK is [1 2 1], and
    // [1 2] 1 ROLL is [2 1].
    let mut pick = vec![OP_1, OP_2];
    pick.extend(padded_one);
    pick.extend([OP_PICK, OP_1, OP_EQUALVERIFY, OP_2, OP_EQUALVERIFY]);
    let mut roll = vec![OP_1, OP_2];
    roll.extend(padded_one);
    roll.extend([OP_ROLL, OP_1, OP_EQUALVERIFY, OP_2, OP_EQUALVERIFY, OP_1]);
    for script in [&pick, &roll] {
        eval_consensus(script).unwrap();
        assert_policy_rejects_padding(script);
        fail_pregenesis(script);
    }
    // An index past the stack fails, however large, without a panic. 2^64 - 1
    // is usize::MAX on a 64-bit target, and 2^64 and 2^72 saturate to it, so
    // `n + 1` must not overflow.
    let two_pow_64_less_1 = [
        OP_PUSH + 9,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0xff,
        0,
    ];
    let two_pow_64 = [OP_PUSH + 9, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    for op in [OP_PICK, OP_ROLL] {
        for index in [
            &two_pow_32[..],
            &two_pow_64_less_1,
            &two_pow_64,
            &two_pow_72,
        ] {
            let mut script = vec![OP_1, OP_2];
            script.extend(index);
            script.push(op);
            let err = eval_consensus(&script).unwrap_err();
            assert!(err.to_string().contains("Stack too small"), "{err}");
        }
        // -2^32.
        let script = [OP_1, OP_2, OP_PUSH + 5, 0, 0, 0, 0, 0x81, op];
        let err = eval_consensus(&script).unwrap_err();
        assert!(err.to_string().contains("negative"), "{err}");
    }

    // OP_SPLIT at a padded position, and past the data.
    let mut split = vec![OP_PUSH + 3, 1, 2, 3];
    split.extend(padded_one);
    split.extend([OP_SPLIT, OP_PUSH + 2, 2, 3, OP_EQUALVERIFY]);
    split.extend([OP_PUSH + 1, 1, OP_EQUAL]);
    eval_consensus(&split).unwrap();
    assert_policy_rejects_padding(&split);
    fail_pregenesis(&split);
    let mut split = vec![OP_PUSH + 3, 1, 2, 3];
    split.extend(two_pow_32);
    split.push(OP_SPLIT);
    let err = eval_consensus(&split).unwrap_err();
    assert!(err.to_string().contains("out of range"), "{err}");
}

/// After Genesis the node lets OP_NUM2BIN's size reach i32::MAX. chain-gang
/// capped it at the script number limit, which rejected sizes past 750,000
/// bytes on a pre-Chronicle output (#280); a post-Chronicle output already
/// allowed 32,000,000. The size is an operand: only a number used as a
/// number again is held to that limit.
#[test]
fn post_genesis_num2bin_size_reaches_i32_max() {
    let num2bin = |size: i64| push_then(&encode_num(size).unwrap(), &[OP_NUM2BIN]);
    let past_limit = MAX_SCRIPT_NUM_LENGTH_GENESIS as i64 + 1;
    let mut script = vec![OP_0];
    script.extend(num2bin(past_limit));
    script.push(OP_SIZE);
    script.extend(push_then(
        &encode_num(past_limit).unwrap(),
        &[OP_EQUALVERIFY, OP_DROP, OP_1],
    ));
    pass(&script);

    // 2^31, one past i32::MAX.
    let over = [OP_0, OP_PUSH + 5, 0, 0, 0, 0x80, 0, OP_NUM2BIN];
    let err = eval_consensus(&over).unwrap_err();
    assert!(err.to_string().contains("out of range"), "{err}");
}

// ---- Stack memory limit (#298) ----

/// A checker with chosen stack memory limits, and no signatures
struct MemoryLimitChecker {
    policy: u64,
    consensus: u64,
    version: i32,
}

impl MemoryLimitChecker {
    fn policy(limit: u64) -> Self {
        MemoryLimitChecker {
            policy: limit,
            consensus: u64::MAX,
            version: 1,
        }
    }
}

impl Checker for MemoryLimitChecker {
    fn max_stack_memory_usage(&self, consensus: bool) -> u64 {
        if consensus {
            self.consensus
        } else {
            self.policy
        }
    }
    fn check_sig(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Result<bool, ChainGangError> {
        Ok(false)
    }
    fn check_locktime(&self, _: i64) -> Result<bool, ChainGangError> {
        Ok(true)
    }
    fn check_sequence(&self, _: i64) -> Result<bool, ChainGangError> {
        Ok(true)
    }
    fn tx_version(&self) -> Result<i32, ChainGangError> {
        Ok(self.version)
    }
}

/// A minimal push of `data`
fn push_data(data: &[u8]) -> Vec<u8> {
    let mut v = match data.len() {
        n if n < OP_PUSHDATA1 as usize => vec![n as u8],
        n if n <= 0xff => vec![OP_PUSHDATA1, n as u8],
        n => {
            let mut v = vec![OP_PUSHDATA2];
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v
        }
    };
    v.extend_from_slice(data);
    v
}

fn run_with_limit(
    script: &[u8],
    checker: &mut MemoryLimitChecker,
    flags: u32,
) -> Result<(), ChainGangError> {
    core_eval(script, checker, flags, None, None, None, None, None).map(|_| ())
}

fn is_memory_error(result: Result<(), ChainGangError>) -> bool {
    matches!(result, Err(ref e) if e.to_string().contains("Stack memory usage"))
}

#[test]
fn stack_memory_counts_length_plus_32() {
    // One item of 68 bytes uses exactly 100
    let mut c = MemoryLimitChecker::policy(100);
    assert!(run_with_limit(&push_data(&[1; 68]), &mut c, NO_FLAGS).is_ok());
    assert!(is_memory_error(run_with_limit(
        &push_data(&[1; 69]),
        &mut c,
        NO_FLAGS
    )));
    // An empty item still costs 32: three fit in 100, four do not
    assert!(run_with_limit(&[OP_0, OP_0, OP_0], &mut c, NO_FLAGS).is_ok());
    assert!(is_memory_error(run_with_limit(
        &[OP_0, OP_0, OP_0, OP_0],
        &mut c,
        NO_FLAGS
    )));
}

#[test]
fn stack_memory_counts_both_stacks_together() {
    // 68 on the alt stack and 32 on the main stack make 100
    let mut c = MemoryLimitChecker::policy(100);
    let mut script = push_data(&[1; 36]);
    script.extend([OP_TOALTSTACK, OP_0]);
    assert!(run_with_limit(&script, &mut c, NO_FLAGS).is_ok());
    script.pop();
    script.push(OP_1);
    assert!(is_memory_error(run_with_limit(&script, &mut c, NO_FLAGS)));
    // Moving an item between the stacks changes nothing
    let mut script = push_data(&[1; 68]);
    script.extend([OP_TOALTSTACK, OP_FROMALTSTACK, OP_TOALTSTACK]);
    assert!(run_with_limit(&script, &mut c, NO_FLAGS).is_ok());
}

#[test]
fn stack_memory_num2bin_counts_its_result() {
    // `OP_0 <size> OP_NUM2BIN` leaves one item of `size` bytes: the node pops
    // the size first, then pads, so the result alone counts
    let mut c = MemoryLimitChecker::policy(100);
    assert!(run_with_limit(&[OP_0, OP_PUSH + 1, 68, OP_NUM2BIN], &mut c, NO_FLAGS).is_ok());
    assert!(is_memory_error(run_with_limit(
        &[OP_0, OP_PUSH + 1, 69, OP_NUM2BIN],
        &mut c,
        NO_FLAGS
    )));
}

#[test]
fn stack_memory_policy_default_stops_a_2gb_num2bin() {
    // Without a limit this asks for 2 GB in one opcode (#297). The node's
    // default policy limit, 100 MB, fails it before anything is allocated.
    let mut script = vec![OP_0];
    script.extend(push_data(&encode_num(i32::MAX as i64).unwrap()));
    script.push(OP_NUM2BIN);
    let mut c = MockChecker::new();
    let err = eval(&script, &mut c, NO_FLAGS).unwrap_err();
    assert!(err.to_string().contains("Stack memory usage"), "{err}");
    // 100 MB less the item's overhead is the largest that fits
    let fits = DEFAULT_STACK_MEMORY_USAGE_POLICY - STACK_ELEMENT_OVERHEAD;
    let mut script = vec![OP_1];
    script.extend(push_data(&encode_num(fits as i64).unwrap()));
    script.push(OP_NUM2BIN);
    assert!(eval(&script, &mut c, NO_FLAGS).is_ok());
    let over = encode_num(fits as i64 + 1).unwrap();
    let mut script = vec![OP_1];
    script.extend(push_data(&over));
    script.push(OP_NUM2BIN);
    assert!(eval(&script, &mut c, NO_FLAGS).is_err());
}

#[test]
fn stack_memory_policy_default_stops_dup_cat_doubling() {
    // The issue's other example: OP_1 then OP_DUP OP_CAT doubles the item.
    // After 26 rounds it is 64 MB; the 27th OP_DUP would make 128 MB.
    let mut c = MockChecker::new();
    let rounds = |n: usize| {
        let mut script = vec![OP_1];
        for _ in 0..n {
            script.extend([OP_DUP, OP_CAT]);
        }
        script
    };
    assert!(eval(&rounds(26), &mut c, NO_FLAGS).is_ok());
    let err = eval(&rounds(27), &mut c, NO_FLAGS).unwrap_err();
    assert!(err.to_string().contains("Stack memory usage"), "{err}");
}

#[test]
fn stack_memory_limit_follows_the_mode() {
    let over = push_data(&[1; 69]);
    // Consensus mode uses the consensus limit, by default none
    let mut c = MemoryLimitChecker::policy(100);
    assert!(run_with_limit(&over, &mut c, CONSENSUS_ONLY).is_ok());
    c.consensus = 100;
    assert!(is_memory_error(run_with_limit(
        &over,
        &mut c,
        CONSENSUS_ONLY
    )));
    // No limit before Genesis, as in the node, whatever the checker says
    let mut c = MemoryLimitChecker::policy(100);
    assert!(run_with_limit(&over, &mut c, PREGENESIS_RULES).is_ok());
    // The policy limit applies to malleable transactions too: the node's
    // mempool limits every script
    let mut c = MemoryLimitChecker::policy(100);
    c.version = 2;
    assert!(is_memory_error(run_with_limit(&over, &mut c, NO_FLAGS)));
    // The policy limit is capped at the consensus limit
    let mut c = MemoryLimitChecker::policy(u64::MAX);
    c.consensus = 100;
    assert!(is_memory_error(run_with_limit(&over, &mut c, NO_FLAGS)));
    c.policy = 1000;
    assert!(is_memory_error(run_with_limit(&over, &mut c, NO_FLAGS)));
    assert!(run_with_limit(&push_data(&[1; 68]), &mut c, NO_FLAGS).is_ok());
    // Without a configured limit, the default trait method is the node's
    let c = crate::script::TransactionlessChecker {};
    assert_eq!(c.max_stack_memory_usage(false), 100_000_000);
    assert_eq!(c.max_stack_memory_usage(true), u64::MAX);
}

#[test]
fn stack_memory_counts_the_unlocking_scripts_alt_stack_in_the_lock_phase() {
    // The node keeps one stack object for both scripts, and the alt stack's
    // items stay in its count after the unlocking script ends. Unlock leaves
    // 68 bytes on the alt stack and [01] (33) on the main stack: 101.
    let mut unlock = push_data(&[1; 36]);
    unlock.extend([OP_TOALTSTACK, OP_1]);
    let lock = |n: usize| {
        let mut lock = push_data(&vec![1; n]);
        lock.push(OP_DROP);
        lock
    };
    let mut c = MemoryLimitChecker::policy(200);
    c.version = 2;
    // 101 + 67 + 32 = 200
    assert!(eval_two_phase(&unlock, &lock(67), &mut c, NO_FLAGS).is_ok());
    assert!(eval_two_phase(&unlock, &lock(68), &mut c, NO_FLAGS).is_err());
    assert!(eval_unlock_then_lock(&unlock, &lock(67), &mut c, NO_FLAGS).is_ok());
    assert!(eval_unlock_then_lock(&unlock, &lock(68), &mut c, NO_FLAGS).is_err());
    // The Python two-phase helpers use eval_two_phase_with_stack
    let (stack, _) = eval_two_phase_with_stack(&unlock, &lock(67), &mut c, NO_FLAGS).unwrap();
    assert_eq!(stack, vec![vec![1]]);
    let err = eval_two_phase_with_stack(&unlock, &lock(68), &mut c, NO_FLAGS).unwrap_err();
    assert!(is_memory_error(Err(err)));
    // Without the leftover, 68 fits
    let mut c2 = MemoryLimitChecker::policy(200);
    c2.version = 2;
    assert!(eval_two_phase(&[OP_1], &lock(68), &mut c2, NO_FLAGS).is_ok());
}

/// One random instruction, with its operands where it needs them
fn random_instruction(state: &mut u64) -> Vec<u8> {
    let mut next = || {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    };
    let r = next();
    let small = (next() % 6) as u8;
    match r % 35 {
        0..=5 => {
            let len = [0usize, 1, 3, 20, 75, 90][small as usize];
            push_data(&vec![(next() % 255 + 1) as u8; len])
        }
        6 => vec![OP_1 + small],
        7 => vec![OP_1 + small, OP_PICK],
        8 => vec![OP_1 + small, OP_ROLL],
        9 => vec![OP_0, OP_ROLL],
        10 => vec![OP_1 + small, OP_SPLIT],
        11 => vec![OP_PUSH + 1, 10 + small * 9, OP_NUM2BIN],
        12 => vec![OP_DUP],
        13 => vec![OP_2DUP],
        14 => vec![OP_3DUP],
        15 => vec![OP_OVER],
        16 => vec![OP_2OVER],
        17 => vec![OP_ROT],
        18 => vec![OP_2ROT],
        19 => vec![OP_SWAP],
        20 => vec![OP_2SWAP],
        21 => vec![OP_NIP],
        22 => vec![OP_TUCK],
        23 => vec![OP_DROP],
        24 => vec![OP_2DROP],
        25 => vec![OP_CAT],
        26 => vec![OP_TOALTSTACK],
        27 => vec![OP_FROMALTSTACK],
        28 => vec![OP_SIZE],
        29 => vec![OP_DEPTH],
        30 => vec![OP_SHA256],
        31 => vec![OP_BIN2NUM],
        32 => vec![OP_IFDUP],
        33 => vec![OP_INVERT],
        _ => {
            // A 0-of-n multisig: it pops n + 3 items, deeper than any other
            // opcode reaches, and pushes one
            let mut v = vec![OP_0, OP_0];
            for _ in 0..small + 4 {
                v.extend(push_data(&[2; 33]));
            }
            v.extend([OP_1 + small + 3, OP_CHECKMULTISIG]);
            v
        }
    }
}

#[test]
fn stack_memory_matches_a_full_recount_after_every_opcode() {
    // Random scripts, stepped one instruction at a time with `break_at` and
    // no limit, with both stacks counted from scratch at each step. A limit
    // must then fail the script exactly when some step goes over it.
    let full_count = |stack: &Stack, alt: &Stack| -> u64 {
        stack
            .iter()
            .chain(alt.iter())
            .map(|item| item.len() as u64 + STACK_ELEMENT_OVERHEAD)
            .sum()
    };
    let mut state = 0x853c_49e6_748f_ea9b;
    let mut scripts_checked = 0;
    let mut longest = 0;
    for _ in 0..400 {
        // Build up a script while each new instruction still runs
        let mut script = Vec::new();
        for _ in 0..40 {
            let instruction = random_instruction(&mut state);
            let mut candidate = script.clone();
            candidate.extend(&instruction);
            let mut unlimited = MemoryLimitChecker::policy(u64::MAX);
            match core_eval(
                &candidate,
                &mut unlimited,
                CONSENSUS_ONLY,
                None,
                None,
                None,
                None,
                None,
            ) {
                Ok(_) => script = candidate,
                Err(_) => continue,
            }
        }
        // Usage after every opcode, operand pushes included
        let mut usages = vec![0];
        let mut i = 0;
        while i < script.len() {
            i = crate::script::next_op(i, &script);
            let mut unlimited = MemoryLimitChecker::policy(u64::MAX);
            let (stack, alt, _) = core_eval(
                &script,
                &mut unlimited,
                CONSENSUS_ONLY,
                None,
                Some(i),
                None,
                None,
                None,
            )
            .unwrap();
            usages.push(full_count(&stack, &alt));
        }
        longest = longest.max(usages.len());
        let peak = *usages.iter().max().unwrap();
        let mut limits = vec![peak, peak.saturating_sub(1)];
        limits.extend(usages.iter().copied());
        limits.extend(usages.iter().map(|u| u.saturating_sub(1)));
        for limit in limits {
            let mut c = MemoryLimitChecker::policy(u64::MAX);
            c.consensus = limit;
            let result = core_eval(
                &script,
                &mut c,
                CONSENSUS_ONLY,
                None,
                None,
                None,
                None,
                None,
            )
            .map(|_| ());
            if peak <= limit {
                assert!(
                    result.is_ok(),
                    "limit {limit}, peak {peak}, {}",
                    hex::encode(&script)
                );
            } else {
                assert!(
                    is_memory_error(result),
                    "limit {limit}, peak {peak}, {}",
                    hex::encode(&script)
                );
            }
        }
        scripts_checked += 1;
    }
    assert_eq!(scripts_checked, 400);
    assert!(longest > 20, "scripts too short: {longest}");
}
