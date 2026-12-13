//! `BlockHeader::validate` agrees with the node (#279).
//!
//! Before, it masked no sign bit in `bits`, accepted a timestamp equal to the
//! median time past, checked the proof of work against a hash the caller
//! passed in, and had no network, so no proof-of-work limit.

use chain_gang::messages::BlockHeader;
use chain_gang::network::Network;
use chain_gang::util::Hash256;

fn regtest_header(timestamp: u32) -> BlockHeader {
    let mut h = BlockHeader {
        version: 1,
        prev_hash: Hash256([0; 32]),
        merkle_root: Hash256([3; 32]),
        timestamp,
        bits: 0x207fffff,
        nonce: 0,
    };
    // About half of all hashes meet regtest's limit; give up rather than
    // loop for ever if the check is broken.
    for _ in 0..1_000 {
        if h.check_proof_of_work(Network::BSV_Regtest).is_ok() {
            return h;
        }
        h.nonce += 1;
    }
    panic!("no nonce in 1000 tries meets the target");
}

/// `n` headers with timestamps 1000, 1001, ...
fn history(n: u32) -> Vec<BlockHeader> {
    (0..n).map(|i| regtest_header(1000 + i)).collect()
}

fn err(h: &BlockHeader, net: Network, prev: &[BlockHeader]) -> String {
    h.validate(net, prev).unwrap_err().to_string()
}

#[test]
fn every_genesis_header_is_valid_on_its_network() {
    for net in [
        Network::BSV_Mainnet,
        Network::BSV_Testnet,
        Network::BSV_STN,
        Network::BSV_Regtest,
    ] {
        net.genesis_block()
            .header
            .validate(net, &[])
            .unwrap_or_else(|e| panic!("{net:?}: {e}"));
    }
}

#[test]
fn the_timestamp_must_be_after_the_median_time_past() {
    // Median of 1000..=1010 is 1005; the node rejects <= (time-too-old).
    let prev = history(11);
    for ts in [1004, 1005] {
        let e = err(&regtest_header(ts), Network::BSV_Regtest, &prev);
        assert!(e.contains("time-too-old"), "{ts}: {e}");
    }
    regtest_header(1006)
        .validate(Network::BSV_Regtest, &prev)
        .unwrap();
}

#[test]
fn the_median_uses_only_the_last_11_headers() {
    // 20 headers, 1000..=1019: the last 11 are 1009..=1019, median 1014.
    let prev = history(20);
    assert!(err(&regtest_header(1014), Network::BSV_Regtest, &prev).contains("time-too-old"));
    regtest_header(1015)
        .validate(Network::BSV_Regtest, &prev)
        .unwrap();
}

#[test]
fn the_median_sorts_timestamps_that_are_out_of_order() {
    // Timestamps need not rise from block to block. The last 11 below sort to
    // 1000..=1010, median 1005; unsorted, the middle one is 1002. The 12th
    // from last, 5000, is not among them: counted in, the median would be
    // 1006.
    let prev: Vec<BlockHeader> = [
        5000, 1010, 1000, 1009, 1001, 1008, 1002, 1007, 1003, 1006, 1004, 1005,
    ]
    .into_iter()
    .map(regtest_header)
    .collect();
    assert!(err(&regtest_header(1005), Network::BSV_Regtest, &prev).contains("time-too-old"));
    regtest_header(1006)
        .validate(Network::BSV_Regtest, &prev)
        .unwrap();
}

#[test]
fn with_fewer_than_11_headers_the_median_is_of_those_given() {
    // 4 headers, 1000..=1003: the node's median is the element at 4 / 2,
    // 1002.
    let prev = history(4);
    assert!(err(&regtest_header(1002), Network::BSV_Regtest, &prev).contains("time-too-old"));
    regtest_header(1003)
        .validate(Network::BSV_Regtest, &prev)
        .unwrap();
}

#[test]
fn the_proof_of_work_is_checked_on_the_headers_own_hash() {
    // Before, the caller passed the hash, so any header passed with a zero
    // hash. Now an unmined header fails whatever the caller knows.
    let mut h = regtest_header(1000);
    h.bits = 0x03000001; // target 1
    assert!(err(&h, Network::BSV_Regtest, &[]).contains("high-hash"));

    // Mainnet block 1's real header passes; with another nonce it fails.
    let mut block1 = BlockHeader {
        version: 1,
        prev_hash: Network::BSV_Mainnet.genesis_hash(),
        merkle_root: Hash256::decode(
            "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
        )
        .unwrap(),
        timestamp: 1231469665,
        bits: 0x1d00ffff,
        nonce: 2573394689,
    };
    block1.validate(Network::BSV_Mainnet, &[]).unwrap();
    block1.nonce += 1;
    assert!(err(&block1, Network::BSV_Mainnet, &[]).contains("high-hash"));
}

#[test]
fn the_sign_bit_of_bits_makes_the_target_invalid() {
    // 0x1d80ffff used to read as a target 129 times easier than 0x1d00ffff.
    // The node reads it as negative and rejects it.
    let mut h = regtest_header(1000);
    h.bits = 0x1d80ffff;
    assert!(err(&h, Network::BSV_Mainnet, &[]).contains("Bad compact target"));
    h.bits = 0x20ffffff;
    assert!(err(&h, Network::BSV_Regtest, &[]).contains("Bad compact target"));
}

#[test]
fn the_target_may_not_be_easier_than_the_networks_limit() {
    // A regtest header meets regtest's limit and nothing else's.
    let h = Network::BSV_Regtest.genesis_block().header;
    h.validate(Network::BSV_Regtest, &[]).unwrap();
    for net in [Network::BSV_Mainnet, Network::BSV_Testnet, Network::BSV_STN] {
        assert!(
            err(&h, net, &[]).contains("easier than the network allows"),
            "{net:?}"
        );
    }
}

#[test]
fn proof_of_work_is_checked_before_the_timestamp() {
    // A header failing both is reported as the node reports it: high-hash,
    // from CheckBlockHeader, which runs before ContextualCheckBlockHeader.
    let mut h = regtest_header(900);
    h.bits = 0x03000001;
    let e = err(&h, Network::BSV_Regtest, &history(11));
    assert!(e.contains("high-hash"), "{e}");
}

#[test]
fn with_no_previous_headers_the_timestamp_is_not_checked() {
    regtest_header(0)
        .validate(Network::BSV_Regtest, &[])
        .unwrap();
}
