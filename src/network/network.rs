use crate::messages::{Block, BlockHeader, OutPoint, Tx, TxIn, TxOut};
use crate::network::SeedIter;
use crate::script::Script;
use crate::util::{
    Hash256, BITCOIN_CASH_FORK_HEIGHT_MAINNET, BITCOIN_CASH_FORK_HEIGHT_TESTNET,
    GENESIS_UPGRADE_HEIGHT_MAINNET, GENESIS_UPGRADE_HEIGHT_TESTNET,
};
use hex;
use std::fmt;

/// The coinbase transaction shared by every genesis block in the Bitcoin family.
///
/// All of these chains inherit Bitcoin's original genesis coinbase verbatim, so
/// the transaction is identical and only the header differs between networks.
fn genesis_coinbase() -> Tx {
    Tx {
        version: 1,
        inputs: vec![TxIn {
            prev_output: OutPoint {
                hash: Hash256([0; 32]),
                index: 0xffffffff,
            },
            unlock_script: Script(hex::decode("04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73").unwrap()),
            sequence: 0xffffffff,
        }],
        outputs: vec![TxOut {
            satoshis: 5000000000,
            lock_script: Script(hex::decode("4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac").unwrap()),
        }],
        lock_time: 0,
    }
}

/// Merkle root of every genesis block in the Bitcoin family, being the txid of
/// [`genesis_coinbase`].
const GENESIS_MERKLE_ROOT: &str =
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

#[allow(non_camel_case_types)]
/// Network type
///
/// The BTC and BCH networks have their parameters (magic, ports, seeds,
/// genesis block, proof-of-work limit and the like) for P2P framing and
/// connections, block header checks and BIP-32 extended keys. chain-gang
/// does not read segwit transactions or encode bech32 or cashaddr
/// addresses, and its transaction and block validation, addresses, WIFs and
/// HD wallets follow BSV's rules: they refuse a BTC or BCH network rather
/// than give a BSV answer for it (#318).
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
pub enum Network {
    // BSV
    /// Bitcoin SV mainnet
    BSV_Mainnet,
    /// Bitcoin SV testnet
    BSV_Testnet,
    /// Bitcoin SV scaling test network (STN)
    BSV_STN,
    /// Bitcoin SV regression test network (regtest), a private local chain
    BSV_Regtest,
    // BTC
    /// Bitcoin (BTC) mainnet
    BTC_Mainnet,
    /// Bitcoin (BTC) testnet
    BTC_Testnet,
    // BCH
    /// Bitcoin Cash mainnet
    BCH_Mainnet,
    /// Bitcoin Cash testnet
    BCH_Testnet,
}

/// Display the network name
impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            Network::BSV_Mainnet => "BSV_Mainnet",
            Network::BSV_Testnet => "BSV_Testnet",
            Network::BSV_STN => "BSV_STN",
            Network::BSV_Regtest => "BSV_Regtest",
            Network::BTC_Mainnet => "BTC_Mainnet",
            Network::BTC_Testnet => "BTC_Testnet",
            Network::BCH_Mainnet => "BCH_Mainnet",
            Network::BCH_Testnet => "BCH_Testnet",
        };
        write!(f, "{s}")
    }
}

/// Parse a network from its canonical name (the inverse of [`std::fmt::Display`]).
impl std::str::FromStr for Network {
    type Err = crate::util::ChainGangError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "BSV_Mainnet" => Ok(Network::BSV_Mainnet),
            "BSV_Testnet" => Ok(Network::BSV_Testnet),
            "BSV_STN" => Ok(Network::BSV_STN),
            "BSV_Regtest" => Ok(Network::BSV_Regtest),
            "BTC_Mainnet" => Ok(Network::BTC_Mainnet),
            "BTC_Testnet" => Ok(Network::BTC_Testnet),
            "BCH_Mainnet" => Ok(Network::BCH_Mainnet),
            "BCH_Testnet" => Ok(Network::BCH_Testnet),
            _ => Err(crate::util::ChainGangError::BadData(format!(
                "Unknown network: {s}"
            ))),
        }
    }
}

impl Network {
    /// Converts an integer to a network type
    /// `pub fn from_u8(x: u8) -> Result<Network> {`
    /// Deleted as considered too dangerous!
    /// As it was hardcoding u8 -> network mappings
    ///
    /// Returns the default TCP port
    pub fn port(&self) -> u16 {
        match self {
            Network::BSV_Mainnet => 8333,
            Network::BSV_Testnet => 18333,
            Network::BSV_STN => 9333,
            // regtest listens on 18444, as it does on BTC
            Network::BSV_Regtest => 18444,

            Network::BTC_Mainnet => 8333,
            Network::BTC_Testnet => 18333,
            // Network::BTC_SigNet => 38333,
            // Network::BTC_RegTest => 18444,
            Network::BCH_Mainnet => 8333,
            Network::BCH_Testnet => 18333,
            // Network::BCH_Testnet4 => 28333,
            // Network::BCH_ScaleNet => 38333,
            // Network::BCH_RegTest => 18444,
        }
    }

    /// Return a user_agent string for the network
    pub fn user_agent(&self) -> &str {
        match self {
            Network::BSV_Mainnet
            | Network::BSV_Testnet
            | Network::BSV_STN
            | Network::BSV_Regtest => "/Bitcoin SV:1.0.10/",
            Network::BTC_Mainnet | Network::BTC_Testnet => "/Satoshi:23.0.0/",
            Network::BCH_Mainnet | Network::BCH_Testnet => "/Bitcoin Cash Node:24.1.0(EB32.0)/",
        }
    }

    /// Returns the magic bytes for the message headers
    pub fn magic(&self) -> [u8; 4] {
        match self {
            Network::BSV_Mainnet | Network::BCH_Mainnet => [0xe3, 0xe1, 0xf3, 0xe8],
            Network::BSV_Testnet | Network::BCH_Testnet => [0xf4, 0xe5, 0xf3, 0xf4],
            Network::BSV_STN => [0xfb, 0xce, 0xc4, 0xf9],
            // Inherited from Bitcoin Cash, not Bitcoin Core's 0xfabfb5da.
            // Verified against a bitcoin-sv 1.2.2 regtest node: 0xfabfb5da is
            // rejected as INVALID MESSAGESTART, and the node bans on the spot.
            Network::BSV_Regtest => [0xda, 0xb5, 0xbf, 0xfa],

            Network::BTC_Mainnet => [0xf9, 0xbe, 0xb4, 0xd9],
            Network::BTC_Testnet => [0x0b, 0x11, 0x09, 0x07],
        }
    }

    /// Returns the genesis block
    pub fn genesis_block(&self) -> Block {
        // Only timestamp, bits and nonce differ between these chains
        let (timestamp, bits, nonce) = match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => {
                (1231006505, 0x1d00ffff, 2083236893)
            }
            Network::BSV_Testnet
            | Network::BSV_STN
            | Network::BTC_Testnet
            | Network::BCH_Testnet => (1296688602, 0x1d00ffff, 414098458),
            // Regtest keeps the testnet timestamp but mines at minimum
            // difficulty, so it reaches a valid hash at nonce 2
            Network::BSV_Regtest => (1296688602, 0x207fffff, 2),
        };

        Block {
            header: BlockHeader {
                version: 1,
                prev_hash: Hash256([0; 32]),
                merkle_root: Hash256::decode(GENESIS_MERKLE_ROOT).unwrap(),
                timestamp,
                bits,
                nonce,
            },
            txns: vec![genesis_coinbase()],
        }
    }

    /// Returns the genesis block hash
    pub fn genesis_hash(&self) -> Hash256 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => {
                Hash256::decode("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
                    .unwrap()
            }
            Network::BSV_Testnet
            | Network::BSV_STN
            | Network::BTC_Testnet
            | Network::BCH_Testnet => {
                Hash256::decode("000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943")
                    .unwrap()
            }
            Network::BSV_Regtest => {
                Hash256::decode("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
                    .unwrap()
            }
        }
    }

    /// Returns the version byte flag for P2PKH-type addresses
    pub fn addr_pubkeyhash_flag(&self) -> u8 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 0x00,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 0x6f,
            Network::BSV_STN | Network::BSV_Regtest => 0x6f,
        }
    }

    /// Returns the version byte flag for P2SH-type addresses
    pub fn addr_script_flag(&self) -> u8 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 0x05,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 0xc4,
            Network::BSV_STN | Network::BSV_Regtest => 0xc4,
        }
    }

    /// Returns a list of DNS seeds for finding initial nodes
    pub fn seeds(&self) -> Vec<String> {
        match self {
            Network::BSV_Mainnet => vec![
                "seed.bitcoinsv.io".to_string(),
                "seed.cascharia.com".to_string(),
                "seed.satoshisvision.network".to_string(),
            ],
            Network::BSV_Testnet => vec![
                "testnet-seed.bitcoinsv.io".to_string(),
                "testnet-seed.cascharia.com".to_string(),
                "testnet-seed.bitcoincloud.net".to_string(),
            ],
            Network::BSV_STN => vec!["stn-seed.bitcoinsv.io".to_string()],
            // A regtest chain is private, so there is nothing to discover
            Network::BSV_Regtest => Vec::new(),

            Network::BTC_Mainnet => vec![
                "seed.bitcoin.sipa.be".to_string(),
                "dnsseed.bluematt.me".to_string(),
                "dnsseed.bitcoin.dashjr.org".to_string(),
                "seed.bitcoinstats.com".to_string(),
                "seed.bitcoin.jonasschnelli.ch".to_string(),
                "seed.btc.petertodd.org".to_string(),
                "seed.bitcoin.sprovoost.nl".to_string(),
                "dnsseed.emzy.de".to_string(),
                "seed.bitcoin.wiz.biz".to_string(),
            ],
            Network::BTC_Testnet => vec![
                "testnet-seed.bitcoin.jonasschnelli.ch".to_string(),
                "seed.tbtc.petertodd.org".to_string(),
                "seed.testnet.bitcoin.sprovoost.nl".to_string(),
                "testnet-seed.bluematt.me".to_string(),
            ],

            Network::BCH_Mainnet => vec![
                "seed.flowee.cash".to_string(),
                "seed-bch.bitcoinforks.org".to_string(),
                "btccash-seeder.bitcoinunlimited.info".to_string(),
                "seed.bchd.cash".to_string(),
                "seed.bch.loping.net".to_string(),
                "dnsseed.electroncash.de".to_string(),
                "bchseed.c3-soft.com".to_string(),
                "bch.bitjson.com".to_string(),
            ],
            Network::BCH_Testnet => vec![
                "testnet-seed.bchd.cash".to_string(),
                "seed.tbch.loping.net".to_string(),
                "testnet-seed.bitcoinunlimited.info".to_string(),
            ],
        }
    }

    /// Creates a new DNS seed iterator for this network
    pub fn seed_iter(&self) -> SeedIter {
        SeedIter::new(&self.seeds(), self.port())
    }

    /// The easiest proof-of-work target a block header may claim
    ///
    /// As the node's `consensus.powLimit` (bitcoin-sv `src/chainparams.cpp`):
    /// `00000000ffff...ff` for every network except regtest, which is
    /// `7fff...ff`.
    pub fn pow_limit(&self) -> Hash256 {
        let mut limit = [0xff; 32];
        match self {
            Network::BSV_Regtest => limit[31] = 0x7f,
            _ => limit[28..].fill(0),
        }
        Hash256(limit)
    }

    /// The height from which a block's coinbase must start with the height,
    /// and its version must be at least 2 (BIP34)
    ///
    /// As the node's `consensus.BIP34Height`: 227,931 on mainnet, 21,111 on
    /// testnet, and never (100,000,000) on STN and regtest.
    pub fn bip34_height(&self) -> i32 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 227_931,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 21_111,
            Network::BSV_STN | Network::BSV_Regtest => 100_000_000,
        }
    }

    /// The height from which a block's version must be at least 3 (BIP66)
    ///
    /// As the node's `consensus.BIP66Height`: 363,725 on mainnet, 330,776 on
    /// testnet, 1,251 on regtest. The node leaves STN's unset; chain-gang
    /// takes it as 0, active from the first block.
    pub fn bip66_height(&self) -> i32 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 363_725,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 330_776,
            Network::BSV_STN => 0,
            Network::BSV_Regtest => 1_251,
        }
    }

    /// The height from which a block's version must be at least 4 (BIP65)
    ///
    /// As the node's `consensus.BIP65Height`: 388,381 on mainnet, 581,885 on
    /// testnet, 1,351 on regtest, and 0 on STN (see
    /// [`Network::bip66_height`]).
    pub fn bip65_height(&self) -> i32 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 388_381,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 581_885,
            Network::BSV_STN => 0,
            Network::BSV_Regtest => 1_351,
        }
    }

    /// The height from which a time-based lock time is compared with the
    /// median time past of the previous block rather than the block's own
    /// timestamp (BIP113, part of the CSV deployment)
    ///
    /// As the node's `consensus.CSVHeight`: 419,328 on mainnet, 770,112 on
    /// testnet, 576 on regtest, and 0 on STN (see [`Network::bip66_height`]).
    pub fn csv_height(&self) -> i32 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 419_328,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 770_112,
            Network::BSV_STN => 0,
            Network::BSV_Regtest => 576,
        }
    }

    /// The node's `consensus.p2shHeight` (BIP16): 173,805 on mainnet, 519 on
    /// testnet, 1 on STN and regtest
    ///
    /// The node tests it against the previous block's height, so the block
    /// after it is the first whose redeem-script sigops are counted before
    /// Genesis.
    pub fn p2sh_height(&self) -> i32 {
        match self {
            Network::BSV_Mainnet | Network::BTC_Mainnet | Network::BCH_Mainnet => 173_805,
            Network::BSV_Testnet | Network::BTC_Testnet | Network::BCH_Testnet => 519,
            Network::BSV_STN | Network::BSV_Regtest => 1,
        }
    }

    /// The node's `consensus.uahfHeight`, the August 2017 fork after which
    /// signatures must use `SIGHASH_FORKID`: 478,558 on mainnet, 1,155,875 on
    /// testnet, 15 on STN and 0 on regtest. `None` on BTC, which never forked.
    ///
    /// The node tests it against the previous block's height, so the block
    /// after it is the first to require FORKID.
    pub fn uahf_height(&self) -> Option<i32> {
        match self {
            Network::BSV_Mainnet | Network::BCH_Mainnet => Some(BITCOIN_CASH_FORK_HEIGHT_MAINNET),
            Network::BSV_Testnet | Network::BCH_Testnet => Some(BITCOIN_CASH_FORK_HEIGHT_TESTNET),
            Network::BSV_STN => Some(15),
            Network::BSV_Regtest => Some(0),
            Network::BTC_Mainnet | Network::BTC_Testnet => None,
        }
    }

    /// The node's default `consensus.genesisHeight`, from which Genesis rules
    /// apply to a block: 620,538 on mainnet, 1,344,302 on testnet, 100 on STN
    /// and 10,000 on regtest. `None` on BTC and BCH, which never ran Genesis.
    ///
    /// The node lets `-genesisactivationheight` change it, on regtest in
    /// particular; a node started that way disagrees with this below it.
    pub fn genesis_height(&self) -> Option<i32> {
        match self {
            Network::BSV_Mainnet => Some(GENESIS_UPGRADE_HEIGHT_MAINNET),
            Network::BSV_Testnet => Some(GENESIS_UPGRADE_HEIGHT_TESTNET),
            Network::BSV_STN => Some(100),
            Network::BSV_Regtest => Some(10_000),
            Network::BTC_Mainnet
            | Network::BTC_Testnet
            | Network::BCH_Mainnet
            | Network::BCH_Testnet => None,
        }
    }

    /// Whether this is a BSV network
    pub fn is_bsv(&self) -> bool {
        match self {
            Network::BSV_Mainnet
            | Network::BSV_Testnet
            | Network::BSV_STN
            | Network::BSV_Regtest => true,
            Network::BTC_Mainnet
            | Network::BTC_Testnet
            | Network::BCH_Mainnet
            | Network::BCH_Testnet => false,
        }
    }

    /// Refuses a network other than BSV's, for validation that follows BSV's
    /// rules (#318). chain-gang does not read segwit transactions or apply
    /// BTC's or BCH's own rules, so a BTC or BCH result would be wrong.
    pub(crate) fn require_bsv_rules(&self, what: &str) -> Result<(), crate::util::ChainGangError> {
        if self.is_bsv() {
            return Ok(());
        }
        Err(crate::util::ChainGangError::BadArgument(format!(
            "{what} follows BSV's rules only, and {self} is not a BSV network"
        )))
    }

    /// Blocks between halvings of the block subsidy
    ///
    /// As the node's `consensus.nSubsidyHalvingInterval`: 150 on regtest,
    /// 210,000 elsewhere.
    pub fn subsidy_halving_interval(&self) -> i32 {
        match self {
            Network::BSV_Regtest => 150,
            _ => 210_000,
        }
    }

    /// The block subsidy, in satoshis, at `height`
    ///
    /// As the node's `GetBlockSubsidy`: 50 coins, halved every
    /// [`Network::subsidy_halving_interval`] blocks, and zero from the 64th
    /// halving. A negative height is treated as 0.
    pub fn block_subsidy(&self, height: i32) -> i64 {
        let halvings = height.max(0) / self.subsidy_halving_interval();
        if halvings >= 64 {
            return 0;
        }
        5_000_000_000_i64 >> halvings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every network the enum knows about, so the tests below cannot silently
    /// skip a variant added later.
    const ALL: [Network; 8] = [
        Network::BSV_Mainnet,
        Network::BSV_Testnet,
        Network::BSV_STN,
        Network::BSV_Regtest,
        Network::BTC_Mainnet,
        Network::BTC_Testnet,
        Network::BCH_Mainnet,
        Network::BCH_Testnet,
    ];

    /// The activation heights, written out from bitcoin-sv v1.2.3's
    /// `src/chainparams.cpp` so a typo in any of them fails here. BTC and BCH
    /// share BSV's history up to these heights. STN's BIP65, BIP66 and CSV
    /// heights are never set in the node; chain-gang takes them as 0.
    #[test]
    fn activation_heights_are_the_nodes() {
        // (network, BIP34, BIP66, BIP65, CSV, P2SH)
        let main = (227_931, 363_725, 388_381, 419_328, 173_805);
        let test = (21_111, 330_776, 581_885, 770_112, 519);
        let expected = [
            (Network::BSV_Mainnet, main),
            (Network::BTC_Mainnet, main),
            (Network::BCH_Mainnet, main),
            (Network::BSV_Testnet, test),
            (Network::BTC_Testnet, test),
            (Network::BCH_Testnet, test),
            (Network::BSV_STN, (100_000_000, 0, 0, 0, 1)),
            (Network::BSV_Regtest, (100_000_000, 1_251, 1_351, 576, 1)),
        ];
        assert_eq!(expected.len(), ALL.len());
        for (net, heights) in expected {
            let actual = (
                net.bip34_height(),
                net.bip66_height(),
                net.bip65_height(),
                net.csv_height(),
                net.p2sh_height(),
            );
            assert_eq!(actual, heights, "{net}");
        }
    }

    /// The fork and default Genesis heights, from v1.2.3's
    /// `src/chainparams.cpp` (`uahfHeight`, `GENESIS_ACTIVATION_*`).
    #[test]
    fn fork_and_genesis_heights_are_the_nodes() {
        // (network, uahfHeight, genesisHeight)
        let expected = [
            (Network::BSV_Mainnet, Some(478_558), Some(620_538)),
            (Network::BSV_Testnet, Some(1_155_875), Some(1_344_302)),
            (Network::BSV_STN, Some(15), Some(100)),
            (Network::BSV_Regtest, Some(0), Some(10_000)),
            (Network::BCH_Mainnet, Some(478_558), None),
            (Network::BCH_Testnet, Some(1_155_875), None),
            (Network::BTC_Mainnet, None, None),
            (Network::BTC_Testnet, None, None),
        ];
        assert_eq!(expected.len(), ALL.len());
        for (net, uahf, genesis) in expected {
            assert_eq!(
                (net.uahf_height(), net.genesis_height()),
                (uahf, genesis),
                "{net}"
            );
        }
    }

    #[test]
    fn genesis_header_hashes_to_the_declared_genesis_hash() {
        // Derives the hash from version, prev_hash, merkle_root, timestamp,
        // bits and nonce, so a wrong constant anywhere fails here rather than
        // silently shipping a chain that disagrees with its node.
        for net in ALL {
            assert_eq!(
                net.genesis_block().header.hash(),
                net.genesis_hash(),
                "{net} genesis header does not hash to its declared genesis hash"
            );
        }
    }

    #[test]
    fn genesis_coinbase_matches_the_declared_merkle_root() {
        // A single-transaction block has its coinbase txid as the merkle root,
        // which checks the coinbase bytes the header hash cannot cover.
        for net in ALL {
            let block = net.genesis_block();
            assert_eq!(
                block.txns[0].hash(),
                block.header.merkle_root,
                "{net} genesis coinbase does not match the declared merkle root"
            );
        }
    }

    #[test]
    fn regtest_has_no_dns_seeds() {
        assert!(Network::BSV_Regtest.seeds().is_empty());
    }

    #[test]
    fn from_str_round_trips_display_for_all_networks() {
        for net in [
            Network::BSV_Mainnet,
            Network::BSV_Testnet,
            Network::BSV_STN,
            Network::BSV_Regtest,
            Network::BTC_Mainnet,
            Network::BTC_Testnet,
            Network::BCH_Mainnet,
            Network::BCH_Testnet,
        ] {
            let parsed: Network = net.to_string().parse().unwrap();
            assert_eq!(parsed, net);
        }
    }

    #[test]
    fn from_str_accepts_non_bsv_networks() {
        // Regression: these used to be rejected on some code paths (e.g. tx parsing).
        assert_eq!(
            "BTC_Mainnet".parse::<Network>().unwrap(),
            Network::BTC_Mainnet
        );
        assert_eq!(
            "BCH_Testnet".parse::<Network>().unwrap(),
            Network::BCH_Testnet
        );
    }

    #[test]
    fn from_str_rejects_unknown_network() {
        assert!("nope".parse::<Network>().is_err());
    }
}
