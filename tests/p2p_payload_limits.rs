//! P2P payload size limits on receive, per command (#277).
//!
//! The node sets a limit per command (`GetMaxMessageLength`, bitcoin-sv
//! v1.2.3 `src/protocol.cpp`):
//! - `tx` and `datareftx`: the consensus maximum transaction size after
//!   Genesis, 1 GB;
//! - block-like commands (`block`, `cmpctblock`, `blocktxn`, `hdrsen`): the
//!   maximum block size, except `hdrsen` (below);
//! - `getblocktxn`: an estimate from the maximum block size, plus a header;
//! - everything else: the configured receive limit.
//!
//! chain-gang follows this, `datareftx` included. It keeps `hdrsen` to the
//! default: it never asks for one, an honest node cuts one at the limit we
//! advertise, and one parses into some nine times its size.
//!
//! chain-gang used to exempt only `block` from its 32 MiB limit, so a valid
//! `tx`, `cmpctblock` or `blocktxn` over 32 MiB made it drop the peer.

use std::io::Cursor;

use chain_gang::messages::{
    commands, BlockHeader, Blocktxn, Cmpctblock, Message, MessageHeader, OutPoint, Tx, TxIn, TxOut,
    MAX_GETBLOCKTXN_PAYLOAD_SIZE, MAX_PAYLOAD_SIZE, MAX_TX_PAYLOAD_SIZE,
};
use chain_gang::script::Script;
use chain_gang::util::{ChainGangError, Hash256};

const MAGIC: [u8; 4] = [0xe3, 0xe1, 0xf3, 0xe8];

fn command(name: &str) -> [u8; 12] {
    let mut c = [0u8; 12];
    c[..name.len()].copy_from_slice(name.as_bytes());
    c
}

fn header(command: [u8; 12], payload_size: u32) -> MessageHeader {
    MessageHeader {
        magic: MAGIC,
        command,
        payload_size,
        checksum: [0; 4],
        extended: None,
    }
}

fn is_bad_size(r: Result<(), ChainGangError>) -> bool {
    matches!(r, Err(ChainGangError::BadData(ref m)) if m.starts_with("Bad size"))
}

/// A transaction with one input and one output whose locking script makes it
/// larger than the 32 MiB default limit.
fn large_tx() -> Tx {
    let mut lock = Script::new();
    lock.0 = vec![0x6a; MAX_PAYLOAD_SIZE as usize + 1024];
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([1; 32]),
                index: 0,
            },
            unlock_script: Script::new(),
            sequence: 0xffffffff,
        }],
        outputs: vec![TxOut {
            satoshis: 0,
            lock_script: lock,
        }],
        lock_time: 0,
    }
}

fn round_trip(m: &Message) -> Message {
    let mut bytes = Vec::new();
    m.write(&mut bytes, MAGIC).unwrap();
    assert!(bytes.len() > MAX_PAYLOAD_SIZE as usize + MessageHeader::SIZE);
    Message::read(&mut Cursor::new(&bytes), MAGIC).unwrap()
}

#[test]
fn a_tx_over_32_mib_is_received() {
    let tx = large_tx();
    match round_trip(&Message::Tx(tx.clone())) {
        Message::Tx(t) => assert_eq!(t, tx),
        other => panic!("expected Tx, got {other:?}"),
    }
}

#[test]
fn a_blocktxn_over_32_mib_is_received() {
    let m = Blocktxn {
        blockhash: Hash256([2; 32]),
        transactions: vec![large_tx()],
    };
    match round_trip(&Message::Blocktxn(m.clone())) {
        Message::Blocktxn(b) => assert_eq!(b, m),
        other => panic!("expected Blocktxn, got {other:?}"),
    }
}

#[test]
fn a_cmpctblock_over_32_mib_is_received() {
    use chain_gang::messages::PrefilledTransaction;
    let m = Cmpctblock {
        header: BlockHeader::default(),
        nonce: 7,
        shortids: vec![],
        prefilledtxn: vec![PrefilledTransaction {
            index: 0,
            tx: large_tx(),
        }],
    };
    match round_trip(&Message::Cmpctblock(m.clone())) {
        Message::Cmpctblock(c) => assert_eq!(c, m),
        other => panic!("expected Cmpctblock, got {other:?}"),
    }
}

#[test]
fn tx_and_datareftx_are_limited_to_the_consensus_tx_size() {
    assert_eq!(MAX_TX_PAYLOAD_SIZE, 1_000_000_000);
    for c in [commands::TX, commands::DATAREFTX] {
        assert!(header(c, MAX_TX_PAYLOAD_SIZE)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_ok());
        assert!(is_bad_size(
            header(c, MAX_TX_PAYLOAD_SIZE + 1).validate(MAGIC, MAX_PAYLOAD_SIZE)
        ));
        // The consensus limit holds whatever the caller's default is.
        assert!(is_bad_size(
            header(c, MAX_TX_PAYLOAD_SIZE + 1).validate(MAGIC, u32::MAX)
        ));
    }
}

#[test]
fn block_like_commands_are_not_limited_by_the_default() {
    for c in [commands::BLOCK, commands::CMPCTBLOCK, commands::BLOCKTXN] {
        assert!(
            header(c, u32::MAX)
                .validate(MAGIC, MAX_PAYLOAD_SIZE)
                .is_ok(),
            "{c:?}"
        );
    }
}

#[test]
fn getblocktxn_is_limited_by_an_estimate_from_the_largest_block() {
    // As the node: max block size / 215-byte minimum tx * 6-byte short id,
    // plus the 24-byte message header (protocol.cpp:86). A block payload
    // cannot exceed u32::MAX bytes.
    let limit = (u64::from(u32::MAX) / 215 * 6 + 24) as u32;
    assert_eq!(limit, MAX_GETBLOCKTXN_PAYLOAD_SIZE);
    let c = commands::GETBLOCKTXN;
    assert!(header(c, limit).validate(MAGIC, MAX_PAYLOAD_SIZE).is_ok());
    assert!(is_bad_size(
        header(c, limit + 1).validate(MAGIC, MAX_PAYLOAD_SIZE)
    ));
}

#[test]
fn other_commands_keep_the_default_limit() {
    for c in [
        commands::INV,
        commands::HEADERS,
        commands::ADDR,
        commands::DSDETECTED,
        commands::HDRSEN,
        command("unknown"),
    ] {
        assert!(header(c, MAX_PAYLOAD_SIZE)
            .validate(MAGIC, MAX_PAYLOAD_SIZE)
            .is_ok());
        assert!(
            is_bad_size(header(c, MAX_PAYLOAD_SIZE + 1).validate(MAGIC, MAX_PAYLOAD_SIZE)),
            "{c:?}"
        );
    }
}

#[test]
fn a_command_name_must_match_exactly() {
    // "tx" followed by anything other than NUL padding is another command.
    let mut c = command("tx");
    c[11] = b'x';
    assert!(is_bad_size(
        header(c, MAX_PAYLOAD_SIZE + 1).validate(MAGIC, MAX_PAYLOAD_SIZE)
    ));
}
