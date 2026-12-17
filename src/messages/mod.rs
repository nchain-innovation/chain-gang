//! Peer-to-peer network protocol messages
//!
//! # Examples
//!
//! Decode a network message
//!
//! ```rust
//! use chain_gang::messages::Message;
//! use chain_gang::network::Network;
//! use std::io::Cursor;
//!
//! let bytes = [
//!     227, 225, 243, 232, 104, 101, 97, 100, 101, 114, 115,
//!     0, 0, 0, 0, 0, 1, 0, 0, 0, 20, 6, 224, 88, 0,
//! ];
//! let magic = Network::BSV_Mainnet.magic();
//! let message = Message::read(&mut Cursor::new(&bytes), magic).unwrap();
//!
//! match message {
//!     Message::Headers(headers) => { /* Handle headers message */ },
//!     _ => { /* All other messages */ }
//! }
//! ```
//!
//! Construct a transaction:
//!
//! ```rust
//! use chain_gang::messages::{OutPoint, Tx, TxIn, TxOut};
//! use chain_gang::transaction::p2pkh::{create_lock_script, create_unlock_script};
//! use chain_gang::util::{hash160, Hash256};
//!
//! // Use real values here
//! let signature = [0; 72];
//! let public_key = [0; 33];
//! let prev_output = OutPoint {
//!     hash: Hash256([0; 32]),
//!     index: 0,
//! };
//!
//! let inputs = vec![TxIn {
//!     prev_output,
//!     unlock_script: create_unlock_script(&signature, &public_key),
//!     sequence: 0,
//! }];
//!
//! let outputs = vec![TxOut {
//!     satoshis: 1000,
//!     lock_script: create_lock_script(&hash160(&public_key)),
//! }];
//!
//! let tx = Tx {
//!     version: 2,
//!     inputs,
//!     outputs,
//!     lock_time: 0,
//! };
//! ```

mod addr;
mod authch;
mod authresp;
mod block;
mod block_header;
mod block_locator;
mod blocktxn;
mod cmpctblock;
mod createstrm;
mod datareftx;
mod dsdetected;
mod fee_filter;
mod filter_add;
mod filter_load;
mod getblocktxn;
mod hdrsen;
mod headers;
mod inv;
mod inv_vect;
mod merkle_block;
mod merkle_proof;
mod message;
mod message_header;
mod node_addr;
mod node_addr_ex;
mod out_point;
mod ping;
mod protoconf;
mod reject;
mod revokemid;
mod send_cmpct;
mod sigops;
mod standard;
mod streamack;
mod tx;
#[cfg(test)]
mod tx_chronicle_validate;
mod tx_in;
mod tx_out;
mod version;

pub use self::addr::Addr;
pub(crate) use self::block::is_final;
pub use self::block::{
    Block, Coin, COINBASE_MATURITY, MAX_COINBASE_SCRIPTSIG_SIZE,
    MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS, MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS,
    MIN_COINBASE_SCRIPTSIG_SIZE,
};
pub use self::block_header::BlockHeader;
pub use self::block_locator::{BlockLocator, NO_HASH_STOP};
pub use self::fee_filter::FeeFilter;
pub use self::filter_add::{FilterAdd, MAX_FILTER_ADD_DATA_SIZE};
pub use self::filter_load::{
    FilterLoad, BLOOM_UPDATE_ALL, BLOOM_UPDATE_NONE, BLOOM_UPDATE_P2PUBKEY_ONLY,
};
pub use self::headers::{header_hash, Headers};
pub use self::inv::{Inv, MAX_INV_ENTRIES};
pub use self::inv_vect::{
    InvVect, INV_VECT_BLOCK, INV_VECT_COMPACT_BLOCK, INV_VECT_DATAREF_TX, INV_VECT_ERROR,
    INV_VECT_FILTERED_BLOCK, INV_VECT_TX,
};
pub use self::merkle_block::MerkleBlock;
pub use self::message::{
    commands, Message, Payload, SendLimits, MAX_BLOCK_PAYLOAD_SIZE, MAX_GETBLOCKTXN_PAYLOAD_SIZE,
    MAX_PAYLOAD_SIZE, MAX_PROTOCONF_PAYLOAD_SIZE, MAX_TX_PAYLOAD_SIZE, NO_CHECKSUM,
};
pub use self::message_header::{is_extmsg, ExtendedMessageHeader, MessageHeader};
pub use self::node_addr::NodeAddr;
pub use self::node_addr_ex::NodeAddrEx;
pub use self::out_point::{OutPoint, COINBASE_OUTPOINT_HASH, COINBASE_OUTPOINT_INDEX};
pub use self::ping::Ping;
pub use self::reject::{
    Reject, REJECT_CHECKPOINT, REJECT_DUPLICATE, REJECT_DUST, REJECT_INSUFFICIENT_FEE,
    REJECT_INVALID, REJECT_MALFORMED, REJECT_NONSTANDARD, REJECT_OBSOLETE, REJECT_RATE_EXCEEDED,
    REJECT_SOFT_CONSENSUS_FREEZE, REJECT_STREAM_SETUP, REJECT_TOOBUSY,
};
pub use self::send_cmpct::SendCmpct;
pub use self::sigops::{
    MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS, MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS,
};
pub use self::standard::{
    output_type, OutputType, StandardPolicy, DEFAULT_MAX_TX_SIZE_POLICY_AFTER_GENESIS,
    DUST_THRESHOLD, MAX_SCRIPT_SIG_SIZE_POLICY_BEFORE_GENESIS, MAX_STANDARD_MULTISIG_KEYS,
    MAX_TX_SIZE_POLICY_BEFORE_GENESIS,
};
pub(crate) use self::tx::{money_range, total_output_value};
pub use self::tx::{InputEvaluation, Tx, MAX_SATOSHIS};
pub use self::tx_in::TxIn;
pub use self::tx_out::TxOut;
pub use self::version::{
    Version, EXTENDED_PAYLOAD_VERSION, MAX_USER_AGENT_LENGTH, MIN_SUPPORTED_PROTOCOL_VERSION,
    NODE_BITCOIN_CASH, NODE_BLOOM, NODE_GETUTXO, NODE_NETWORK, NODE_NONE, NODE_XTHIN,
    PROTOCOL_VERSION, UNKNOWN_IP,
};

pub use self::authch::Authch;
pub use self::authresp::{
    Authresp, AUTHRESP_MAX_SIGNATURE_LENGTH, AUTHRESP_MIN_SIGNATURE_LENGTH,
    AUTHRESP_PUBLIC_KEY_LENGTH,
};
pub use self::blocktxn::Blocktxn;
pub use self::cmpctblock::{Cmpctblock, PrefilledTransaction};
pub use self::createstrm::{
    Createstrm, ASSOCIATION_ID_TYPE_UUID, MAX_SUPPORTED_STREAM_TYPE, MIN_SUPPORTED_STREAM_TYPE,
    UUID_ASSOCIATION_ID_LENGTH,
};
pub use self::datareftx::Datareftx;
pub use self::dsdetected::{Dsdetected, DsdetectedBlock, DSDETECTED_VERSION};
pub use self::getblocktxn::Getblocktxn;
pub use self::hdrsen::{EnrichedHeader, HdrsEn, TxAndProof};
pub use self::protoconf::{
    Protoconf, DEFAULT_STREAM_POLICY, MAX_STREAM_POLICIES_LENGTH, MIN_MAX_RECV_PAYLOAD_LENGTH,
    PROTOCONF_NUMBER_OF_FIELDS,
};
pub use self::revokemid::{Revokemid, REVOKEMID_KEY_LENGTH, REVOKEMID_VERSION};
pub use self::streamack::Streamack;
