//! The BTC and BCH networks carry their parameters for P2P framing and
//! connections, but validation follows BSV's rules only (#318). chain-gang
//! reads no segwit transactions and applies none of BTC's or BCH's own
//! rules, so validating against a BTC or BCH network is refused rather than
//! answered by BSV's rules. Before, it was accepted.

use std::collections::{HashMap, HashSet};

use chain_gang::chronicle::ChronicleValidationContext;
use chain_gang::messages::{Coin, OutPoint, Tx, TxIn, TxOut};
use chain_gang::network::Network;
use chain_gang::script::Script;
use chain_gang::util::{ChainGangError, Hash256};
use chain_gang::wallet::{master_extended_key_from_seed, HdWallet};
use linked_hash_map::LinkedHashMap;

const BSV: [Network; 4] = [
    Network::BSV_Mainnet,
    Network::BSV_Testnet,
    Network::BSV_STN,
    Network::BSV_Regtest,
];

const OTHERS: [Network; 4] = [
    Network::BTC_Mainnet,
    Network::BTC_Testnet,
    Network::BCH_Mainnet,
    Network::BCH_Testnet,
];

fn is_scope_error<T: std::fmt::Debug>(result: &Result<T, ChainGangError>) -> bool {
    matches!(result, Err(ChainGangError::BadArgument(m)) if m.contains("not a BSV network"))
}

fn assert_refused<T: std::fmt::Debug>(result: Result<T, ChainGangError>, network: Network) {
    assert!(
        is_scope_error(&result),
        "{network}: expected a BadArgument, got {result:?}"
    );
}

#[test]
fn only_the_bsv_networks_are_bsv() {
    for network in BSV {
        assert!(network.is_bsv(), "{network}");
    }
    for network in OTHERS {
        assert!(!network.is_bsv(), "{network}");
    }
}

/// Each of the six block validators refuses BTC and BCH, and checks BSV
#[test]
fn block_validation_refuses_btc_and_bch() {
    let utxos = LinkedHashMap::new();
    let pregenesis = HashSet::new();
    let heights = HashMap::new();
    let context = ChronicleValidationContext::new(0, 0, &heights, None);
    let coins: HashMap<OutPoint, Coin> = HashMap::new();
    for network in BSV.into_iter().chain(OTHERS) {
        let block = network.genesis_block();
        let results = [
            block.validate(0, network, &[], &utxos, &pregenesis),
            block.validate_unmined(0, network, &[], &utxos, &pregenesis),
            block.validate_with_chronicle_context(0, network, &[], &utxos, &pregenesis, &context),
            block.validate_unmined_with_chronicle_context(
                0,
                network,
                &[],
                &utxos,
                &pregenesis,
                &context,
            ),
            block.validate_with_coins(0, network, &[], &utxos, &pregenesis, &coins, None),
            block.validate_unmined_with_coins(0, network, &[], &utxos, &pregenesis, &coins, None),
        ];
        for result in results {
            if network.is_bsv() {
                assert!(!is_scope_error(&result), "{network}: {result:?}");
            } else {
                assert_refused(result, network);
            }
        }
    }
}

/// The transaction validators that take a network refuse BTC and BCH
#[test]
fn transaction_validation_at_a_height_refuses_btc_and_bch() {
    let prev = OutPoint {
        hash: Hash256([1; 32]),
        index: 0,
    };
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: prev.clone(),
            unlock_script: Script(vec![]),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            satoshis: 1,
            lock_script: Script(vec![0x51]),
        }],
        lock_time: 0,
    };
    let mut utxos = LinkedHashMap::new();
    utxos.insert(
        prev,
        TxOut {
            satoshis: 2,
            lock_script: Script(vec![0x51]),
        },
    );
    let pregenesis = HashSet::new();
    for network in BSV.into_iter().chain(OTHERS) {
        let results = [
            tx.validate_at_height(true, true, &utxos, &pregenesis, 1_000_000, network),
            tx.validate_at_height_consensus(true, true, &utxos, &pregenesis, 1_000_000, network),
        ];
        for result in results {
            if network.is_bsv() {
                assert!(result.is_ok(), "{network}: {result:?}");
            } else {
                assert_refused(result, network);
            }
        }
    }
}

/// The refusal comes before the proof of work, so it does not depend on the
/// block: a BTC block that fails its proof of work is refused for its network
#[test]
fn a_block_is_refused_before_its_proof_of_work() {
    let utxos = LinkedHashMap::new();
    let pregenesis = HashSet::new();
    let heights = HashMap::new();
    let context = ChronicleValidationContext::new(0, 0, &heights, None);
    let coins: HashMap<OutPoint, Coin> = HashMap::new();
    for network in OTHERS {
        let mut block = network.genesis_block();
        block.header.nonce = block.header.nonce.wrapping_add(1);
        assert!(block.header.check_proof_of_work(network).is_err());
        assert_refused(
            block.validate(0, network, &[], &utxos, &pregenesis),
            network,
        );
        assert_refused(
            block.validate_with_chronicle_context(0, network, &[], &utxos, &pregenesis, &context),
            network,
        );
        assert_refused(
            block.validate_with_coins(0, network, &[], &utxos, &pregenesis, &coins, None),
            network,
        );
        // The unmined forms skip the proof of work, so they refuse it too
        assert_refused(
            block.validate_unmined(0, network, &[], &utxos, &pregenesis),
            network,
        );
        assert_refused(
            block.validate_unmined_with_chronicle_context(
                0,
                network,
                &[],
                &utxos,
                &pregenesis,
                &context,
            ),
            network,
        );
        assert_refused(
            block.validate_unmined_with_coins(0, network, &[], &utxos, &pregenesis, &coins, None),
            network,
        );
    }
}

/// The refusal comes before the Chronicle context's height is checked, so a
/// BTC or BCH call with a context for another height gets the refusal, not
/// the height error, from every validator that takes a context. On BSV the
/// same calls give the height error.
#[test]
fn a_block_is_refused_before_its_chronicle_context_height() {
    let utxos = LinkedHashMap::new();
    let pregenesis = HashSet::new();
    let heights = HashMap::new();
    // For height 1, where the block is validated at height 0
    let context = ChronicleValidationContext::new(1, 0, &heights, None);
    let coins: HashMap<OutPoint, Coin> = HashMap::new();
    for network in BSV.into_iter().chain(OTHERS) {
        let block = network.genesis_block();
        let results = [
            block.validate_with_chronicle_context(0, network, &[], &utxos, &pregenesis, &context),
            block.validate_unmined_with_chronicle_context(
                0,
                network,
                &[],
                &utxos,
                &pregenesis,
                &context,
            ),
            block.validate_with_coins(0, network, &[], &utxos, &pregenesis, &coins, Some(&context)),
            block.validate_unmined_with_coins(
                0,
                network,
                &[],
                &utxos,
                &pregenesis,
                &coins,
                Some(&context),
            ),
        ];
        for result in results {
            if network.is_bsv() {
                assert!(
                    matches!(&result, Err(ChainGangError::BadArgument(m))
                        if m.contains("block height differs from Chronicle context")),
                    "{network}: {result:?}"
                );
            } else {
                assert_refused(result, network);
            }
        }
    }
}

/// An HD wallet's addresses are BSV's, so it refuses BTC and BCH. A BIP-32
/// key on its own works on every network.
#[test]
fn an_hd_wallet_refuses_btc_and_bch() {
    let seed = [7u8; 32];
    for network in BSV {
        HdWallet::from_seed(network, &seed).unwrap_or_else(|e| panic!("{network}: {e:?}"));
    }
    for network in OTHERS {
        assert_refused(HdWallet::from_seed(network, &seed), network);
        assert!(
            master_extended_key_from_seed(network, &seed).is_ok(),
            "{network}"
        );
    }
}
