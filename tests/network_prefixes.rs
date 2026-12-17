//! Each BSV network's base58 prefixes, as the node's chainparams set them
//! (bitcoin-sv v1.2.3, `chainparams.cpp`), through every entry point that
//! writes them (#317).
//!
//! The prefixes live in more than one table: `wallet::public_key_to_address`
//! has its own, `address::addr_encode` uses `Network::addr_pubkeyhash_flag`
//! and `addr_script_flag`, `encode_wif` uses `wif_prefix`, and
//! `ExtendedKey` matches on the network for its version bytes. Testnet, STN
//! and regtest share every prefix.

use chain_gang::address::{addr_encode, AddressType};
use chain_gang::network::Network;
use chain_gang::util::hash160;
use chain_gang::wallet::base58_checksum::decode_base58_checksum;
use chain_gang::wallet::{
    encode_wif, master_extended_key_from_seed, public_key_to_address, ExtendedKey,
};
use k256::ecdsa::SigningKey;

struct Prefixes {
    pubkey_address: u8,
    script_address: u8,
    secret_key: u8,
    ext_public: u32,
    ext_secret: u32,
    ext_public_text: &'static str,
    ext_secret_text: &'static str,
}

const MAINNET: Prefixes = Prefixes {
    pubkey_address: 0x00,
    script_address: 0x05,
    secret_key: 0x80,
    ext_public: 0x0488B21E,
    ext_secret: 0x0488ADE4,
    ext_public_text: "xpub",
    ext_secret_text: "xprv",
};

// CTestNetParams, CStnParams and CRegTestParams
const TESTNET: Prefixes = Prefixes {
    pubkey_address: 0x6f,
    script_address: 0xc4,
    secret_key: 0xef,
    ext_public: 0x043587CF,
    ext_secret: 0x04358394,
    ext_public_text: "tpub",
    ext_secret_text: "tprv",
};

const NETWORKS: [(Network, Prefixes); 4] = [
    (Network::BSV_Mainnet, MAINNET),
    (Network::BSV_Testnet, TESTNET),
    (Network::BSV_STN, TESTNET),
    (Network::BSV_Regtest, TESTNET),
];

/// The version byte of a base58check string.
fn version_byte(encoded: &str) -> u8 {
    decode_base58_checksum(encoded).unwrap()[0]
}

#[test]
fn every_entry_point_writes_the_nodes_prefixes() {
    let key = SigningKey::from_slice(&[1u8; 32]).unwrap();
    let public_key = key.verifying_key().to_sec1_point(true);
    let public_key = public_key.as_bytes();
    let hash = hash160(public_key);
    let seed = [7u8; 32];

    for (network, node) in NETWORKS {
        let address = public_key_to_address(public_key, network).unwrap();
        assert_eq!(version_byte(&address), node.pubkey_address, "{network}");

        let p2pkh = addr_encode(&hash, AddressType::P2PKH, network);
        assert_eq!(version_byte(&p2pkh), node.pubkey_address, "{network}");
        // The two P2PKH tables agree
        assert_eq!(p2pkh, address, "{network}");

        let p2sh = addr_encode(&hash, AddressType::P2SH, network);
        assert_eq!(version_byte(&p2sh), node.script_address, "{network}");

        for compressed in [true, false] {
            let wif = encode_wif(&key, network, compressed).unwrap();
            assert_eq!(version_byte(&wif), node.secret_key, "{network}");
        }

        let xprv = master_extended_key_from_seed(network, &seed).unwrap();
        assert_eq!(xprv.version(), node.ext_secret, "{network}");
        assert!(xprv.encode().starts_with(node.ext_secret_text), "{network}");
        let xpub = xprv.extended_public_key().unwrap();
        assert_eq!(xpub.version(), node.ext_public, "{network}");
        assert!(xpub.encode().starts_with(node.ext_public_text), "{network}");

        // The constructors directly: extended_public_key passes on the
        // network the version bytes give, which is testnet for STN and
        // regtest, so it does not reach their arms
        let chain_code = [3u8; 32];
        let secret =
            ExtendedKey::new_private_key(network, 0, &[0; 4], 0, &chain_code, &[1u8; 32]).unwrap();
        assert_eq!(secret.version(), node.ext_secret, "{network}");
        let public =
            ExtendedKey::new_public_key(network, 0, &[0; 4], 0, &chain_code, public_key).unwrap();
        assert_eq!(public.version(), node.ext_public, "{network}");
        assert!(
            public.encode().starts_with(node.ext_public_text),
            "{network}"
        );
    }
}

/// An extended key's version bytes cannot tell testnet, STN and regtest
/// apart, so a key made for STN or regtest reads back as testnet.
#[test]
fn stn_and_regtest_extended_keys_read_back_as_testnet() {
    let seed = [7u8; 32];
    for network in [Network::BSV_STN, Network::BSV_Regtest] {
        let xprv = master_extended_key_from_seed(network, &seed).unwrap();
        assert_eq!(xprv.network().unwrap(), Network::BSV_Testnet, "{network}");
        let xpub = xprv.extended_public_key().unwrap();
        assert_eq!(xpub.network().unwrap(), Network::BSV_Testnet, "{network}");
    }
    let xprv = master_extended_key_from_seed(Network::BSV_Mainnet, &seed).unwrap();
    assert_eq!(xprv.network().unwrap(), Network::BSV_Mainnet);
}
