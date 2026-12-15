//! SPV proofs: TSC merkle proofs (BRC-10/11), BUMPs (BRC-74) and BEEF
//! (BRC-62, BRC-95, BRC-96)
//!
//! Every check here takes the block headers, or the merkle roots, from the
//! caller. A proof shows only that a transaction is in the block a header
//! describes; whether that header is on the best chain is for the caller to
//! know, for example from headers it has validated.

mod beef;
mod bump;
mod tsc;

pub use self::beef::{
    Beef, BeefTx, ChainTracker, VerifyOptions, ATOMIC_BEEF_PREFIX, BEEF_V1, BEEF_V2,
};
pub use self::bump::{MerklePath, MerklePathLeaf, MAX_TREE_HEIGHT};
pub use self::tsc::{TscNode, TscProof, TscTarget, TxOrId};
