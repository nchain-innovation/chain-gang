//! Constants pinned to bitcoin-sv v1.2.3, each with the node's own value and
//! where the node defines it (#320).
//!
//! The opcode table is pinned in `src/script/op_codes.rs`, since most of its
//! names are crate-private. The activation heights are pinned by
//! `activation_heights_are_the_nodes` in `src/network/network.rs`.

use chain_gang::messages::commands;
use chain_gang::messages::{
    Addr, BLOOM_UPDATE_ALL, BLOOM_UPDATE_NONE, BLOOM_UPDATE_P2PUBKEY_ONLY, INV_VECT_BLOCK,
    INV_VECT_COMPACT_BLOCK, INV_VECT_ERROR, INV_VECT_FILTERED_BLOCK, INV_VECT_TX,
    MAX_FILTER_ADD_DATA_SIZE, NODE_BITCOIN_CASH, NODE_BLOOM, NODE_GETUTXO, NODE_NETWORK, NODE_NONE,
    NODE_XTHIN, REJECT_CHECKPOINT, REJECT_DUPLICATE, REJECT_DUST, REJECT_INSUFFICIENT_FEE,
    REJECT_INVALID, REJECT_MALFORMED, REJECT_NONSTANDARD, REJECT_OBSOLETE, REJECT_RATE_EXCEEDED,
    REJECT_SOFT_CONSENSUS_FREEZE, REJECT_STREAM_SETUP, REJECT_TOOBUSY,
};
use chain_gang::network::Network;
use chain_gang::util::Serializable;
use chain_gang::util::{BLOOM_FILTER_MAX_FILTER_SIZE, BLOOM_FILTER_MAX_HASH_FUNCS};
use chain_gang::wallet::{
    wif_prefix, MAINNET_PRIVATE_EXTENDED_KEY, MAINNET_PUBLIC_EXTENDED_KEY,
    TESTNET_PRIVATE_EXTENDED_KEY, TESTNET_PUBLIC_EXTENDED_KEY,
};
use std::io::Cursor;

const BSV_NETWORKS: [Network; 4] = [
    Network::BSV_Mainnet,
    Network::BSV_Testnet,
    Network::BSV_STN,
    Network::BSV_Regtest,
];

/// A command as it goes on the wire: the name, NUL-padded to 12 bytes.
fn wire(name: &str) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// `NetMsgType` in `src/protocol.cpp`, except the node's BSV-only
/// `gethdrsen`, `hdrsen`, `sendhdrsen`, `dsdetected`, `extmsg`, `revokemid`,
/// `authresp` and `datareftx`, which #330 adds and pins
/// (`bsv_commands_are_the_nodes`). chain-gang also defines `alert`, which the
/// node no longer handles, though it still sends a final alert to a peer at
/// protocol version 70012 or lower.
#[test]
fn commands_are_the_nodes() {
    let ours = [
        (commands::VERSION, "version"),
        (commands::VERACK, "verack"),
        (commands::ADDR, "addr"),
        (commands::INV, "inv"),
        (commands::GETDATA, "getdata"),
        (commands::MERKLEBLOCK, "merkleblock"),
        (commands::GETBLOCKS, "getblocks"),
        (commands::GETHEADERS, "getheaders"),
        (commands::TX, "tx"),
        (commands::HEADERS, "headers"),
        (commands::BLOCK, "block"),
        (commands::GETADDR, "getaddr"),
        (commands::MEMPOOL, "mempool"),
        (commands::PING, "ping"),
        (commands::PONG, "pong"),
        (commands::NOTFOUND, "notfound"),
        (commands::FILTERLOAD, "filterload"),
        (commands::FILTERADD, "filteradd"),
        (commands::FILTERCLEAR, "filterclear"),
        (commands::REJECT, "reject"),
        (commands::SENDHEADERS, "sendheaders"),
        (commands::FEEFILTER, "feefilter"),
        (commands::SENDCMPCT, "sendcmpct"),
        (commands::CMPCTBLOCK, "cmpctblock"),
        (commands::GETBLOCKTXN, "getblocktxn"),
        (commands::BLOCKTXN, "blocktxn"),
        (commands::PROTOCONF, "protoconf"),
        (commands::CREATESTRM, "createstrm"),
        (commands::STREAMACK, "streamack"),
        (commands::AUTHCH, "authch"),
        (commands::ALERT, "alert"),
    ];
    for (command, node) in ours {
        assert_eq!(command, wire(node), "{node}");
    }
}

/// `GetDataMsg` in `src/protocol.h`, except the node's `MSG_DATAREF_TX` (5),
/// which #339 adds with `datareftx` and pins in `src/messages/inv_vect.rs`.
#[test]
fn inv_types_are_the_nodes() {
    assert_eq!(
        [
            INV_VECT_ERROR,
            INV_VECT_TX,
            INV_VECT_BLOCK,
            INV_VECT_FILTERED_BLOCK,
            INV_VECT_COMPACT_BLOCK
        ],
        [0, 1, 2, 3, 4]
    );
}

/// `ServiceFlags` in `src/protocol.h`: every flag the node defines.
#[test]
fn service_flags_are_the_nodes() {
    assert_eq!(NODE_NONE, 0);
    assert_eq!(NODE_NETWORK, 1 << 0);
    assert_eq!(NODE_GETUTXO, 1 << 1);
    assert_eq!(NODE_BLOOM, 1 << 2);
    assert_eq!(NODE_XTHIN, 1 << 4);
    assert_eq!(NODE_BITCOIN_CASH, 1 << 5);
}

/// The `reject` codes in `src/consensus/validation.h`, and
/// `REJECT_STREAM_SETUP` in `src/net/net_types.h`: every code the node sends.
#[test]
fn reject_codes_are_the_nodes() {
    assert_eq!(REJECT_MALFORMED, 0x01);
    assert_eq!(REJECT_INVALID, 0x10);
    assert_eq!(REJECT_OBSOLETE, 0x11);
    assert_eq!(REJECT_DUPLICATE, 0x12);
    assert_eq!(REJECT_SOFT_CONSENSUS_FREEZE, 0x13);
    assert_eq!(REJECT_NONSTANDARD, 0x40);
    assert_eq!(REJECT_DUST, 0x41);
    assert_eq!(REJECT_INSUFFICIENT_FEE, 0x42);
    assert_eq!(REJECT_CHECKPOINT, 0x43);
    assert_eq!(REJECT_TOOBUSY, 0x44);
    assert_eq!(REJECT_RATE_EXCEEDED, 0x45);
    assert_eq!(REJECT_STREAM_SETUP, 0x60);
}

/// `src/chainparams.cpp`: `netMagic`, `nDefaultPort`, the genesis hash,
/// `powLimit`, `nSubsidyHalvingInterval` and `base58Prefixes`, for the four
/// BSV networks.
#[test]
fn chain_parameters_are_the_nodes() {
    struct Node {
        magic: [u8; 4],
        port: u16,
        genesis: &'static str,
        pow_limit: &'static str,
        halving: i32,
        pubkey_address: u8,
        script_address: u8,
        secret_key: u8,
        ext_public: u32,
        ext_secret: u32,
    }
    const MAIN_POW: &str = "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const TESTNET_GENESIS: &str =
        "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943";
    let test = |magic, port| Node {
        magic,
        port,
        genesis: TESTNET_GENESIS,
        pow_limit: MAIN_POW,
        halving: 210_000,
        pubkey_address: 111,
        script_address: 196,
        secret_key: 239,
        ext_public: 0x043587CF,
        ext_secret: 0x04358394,
    };
    let node = [
        // CMainParams
        Node {
            magic: [0xe3, 0xe1, 0xf3, 0xe8],
            port: 8333,
            genesis: "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            pow_limit: MAIN_POW,
            halving: 210_000,
            pubkey_address: 0,
            script_address: 5,
            secret_key: 128,
            ext_public: 0x0488B21E,
            ext_secret: 0x0488ADE4,
        },
        // CTestNetParams
        test([0xf4, 0xe5, 0xf3, 0xf4], 18333),
        // CStnParams, which reuses testnet's genesis block
        test([0xfb, 0xce, 0xc4, 0xf9], 9333),
        // CRegTestParams
        Node {
            genesis: "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            pow_limit: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            halving: 150,
            ..test([0xda, 0xb5, 0xbf, 0xfa], 18444)
        },
    ];
    for (network, node) in BSV_NETWORKS.iter().zip(node) {
        assert_eq!(network.magic(), node.magic, "{network} magic");
        assert_eq!(network.port(), node.port, "{network} port");
        assert_eq!(network.genesis_hash().encode(), node.genesis, "{network}");
        assert_eq!(
            network.genesis_block().header.hash().encode(),
            node.genesis,
            "{network} genesis block"
        );
        assert_eq!(network.pow_limit().encode(), node.pow_limit, "{network}");
        assert_eq!(
            network.subsidy_halving_interval(),
            node.halving,
            "{network}"
        );
        assert_eq!(
            network.addr_pubkeyhash_flag(),
            node.pubkey_address,
            "{network}"
        );
        assert_eq!(network.addr_script_flag(), node.script_address, "{network}");
        assert_eq!(wif_prefix(*network).unwrap(), node.secret_key, "{network}");
        let (public, secret) = if *network == Network::BSV_Mainnet {
            (MAINNET_PUBLIC_EXTENDED_KEY, MAINNET_PRIVATE_EXTENDED_KEY)
        } else {
            (TESTNET_PUBLIC_EXTENDED_KEY, TESTNET_PRIVATE_EXTENDED_KEY)
        };
        assert_eq!(
            (public, secret),
            (node.ext_public, node.ext_secret),
            "{network}"
        );
    }
}

/// BCH's mainnet and testnet message magic are BSV's: the two chains split
/// in 2018 without changing it. A peer's magic does not say which chain it
/// follows; its user agent and headers do.
#[test]
fn bsv_and_bch_share_message_magic() {
    assert_eq!(Network::BCH_Mainnet.magic(), Network::BSV_Mainnet.magic());
    assert_eq!(Network::BCH_Testnet.magic(), Network::BSV_Testnet.magic());
}

/// The node bans a peer whose user agent contains any of
/// `DEFAULT_CLIENTUA_BAN_PATTERNS` (`src/policy/policy.h`), ignoring case
/// (`GlobalConfig::IsClientUABanned`). chain-gang's BSV user agent must not,
/// or no BSV node would talk to it. Its BCH user agent does, which is right:
/// it names a BCH client.
#[test]
fn bsv_user_agent_is_not_banned_by_the_node() {
    let banned = |ua: &str| {
        let ua = ua.to_lowercase();
        ["abc", "cash", "bch"].iter().any(|p| ua.contains(p))
    };
    for network in BSV_NETWORKS {
        assert!(!banned(network.user_agent()), "{network}");
    }
    assert!(banned(Network::BCH_Mainnet.user_agent()));
}

/// `MAX_BLOOM_FILTER_SIZE` and `MAX_HASH_FUNCS` (`src/bloom.h`), the
/// `bloomflags` values, and the `filteradd` element limit, which is the
/// pre-Genesis `MAX_SCRIPT_ELEMENT_SIZE_BEFORE_GENESIS` (`src/script/script.h`).
#[test]
fn bloom_filter_limits_are_the_nodes() {
    assert_eq!(BLOOM_FILTER_MAX_FILTER_SIZE, 36_000);
    assert_eq!(BLOOM_FILTER_MAX_HASH_FUNCS, 50);
    assert_eq!(
        [
            BLOOM_UPDATE_NONE,
            BLOOM_UPDATE_ALL,
            BLOOM_UPDATE_P2PUBKEY_ONLY
        ],
        [0, 1, 2]
    );
    assert_eq!(MAX_FILTER_ADD_DATA_SIZE, 520);
}

/// The node's limit on an `addr` is 1000 entries (`net_processing.cpp`,
/// `vAddr.size() > 1000`), and chain-gang's is the same.
///
/// What happens over the limit differs. The node reads the whole message,
/// ignores it, adds 20 misbehaviour points ("oversized-addr") and keeps the
/// peer. chain-gang refuses to read it, so `Peer` disconnects. A node never
/// sends more than 1000, so only a peer that is not a node meets this.
#[test]
fn addr_holds_at_most_1000_entries() {
    // Each entry: a 4-byte time, then a 26-byte network address.
    let addr = |count: u16| {
        let mut bytes = vec![0xfd];
        bytes.extend(count.to_le_bytes());
        bytes.extend(vec![0u8; 30 * count as usize]);
        Addr::read(&mut Cursor::new(bytes))
    };
    assert_eq!(addr(1000).unwrap().addrs.len(), 1000);
    assert!(addr(1001).is_err());
}
