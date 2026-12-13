//! JSON-RPC blockchain interface, for talking to a local node (Rust implementation).
//!
//! This is the natural backend for regtest, where there is no public explorer
//! API to point [`crate::interface::WocInterface`] at.
//!
//! # The node must be watching the addresses you ask about
//!
//! Balance and UTXO queries go through `listunspent`, which reports only what
//! the node's own wallet tracks. An address the node knows nothing about reads
//! as zero, with no error, because the node answers truthfully about a wallet
//! that has never heard of it. On a fresh node, import each address once:
//!
//! ```text
//! bitcoin-cli -regtest importaddress "<address>" "" false
//! ```
//!
//! The `false` skips the rescan, which is what you want on a chain with no
//! history. This interface does not import for you: that would mean managing
//! the node's wallet and deciding when to rescan, which belongs to whoever runs
//! the node. Worth knowing because the symptom — an empty balance from a
//! reachable node — looks like a bug in the caller.
//!
//! A parallel, independent client lives in
//! `python/src/tx_engine/interface/rpc_interface.py`. The duplication is
//! deliberate: it lets the Python package reach a node without depending on
//! this crate's `interface` feature. When changing RPC method names or the
//! network mapping, update both implementations so they stay in sync. That
//! includes the unconfirmed-UTXO height, which both report as
//! [`crate::interface::blockchain_interface::UNCONFIRMED_HEIGHT`].

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    interface::blockchain_interface::{
        Balance, BlockchainInterface, Utxo, UtxoEntry, UNCONFIRMED_HEIGHT,
    },
    messages::{money_range, BlockHeader, Tx, MAX_SATOSHIS},
    network::Network,
    util::{ChainGangError, Serializable},
};

/// Satoshis in one bitcoin, for converting the node's BTC-denominated amounts
const SATOSHIS_PER_BITCOIN: f64 = 100_000_000.0;

/// Confirmations at which a UTXO counts towards the confirmed balance
const CONFIRMATIONS: u32 = 6;

/// Number of recent headers [`RpcInterface::get_block_headers`] returns
const RECENT_HEADER_COUNT: u32 = 10;

/// Highest `maxconf` accepted by `listunspent`, used to mean "no upper bound"
const MAX_CONFIRMATIONS: u32 = 9_999_999;

/// One entry of a `listunspent` response, with only the fields used here
#[derive(Debug, Deserialize)]
struct Unspent {
    txid: String,
    vout: u32,
    /// Value in bitcoin, as the node reports it
    amount: f64,
    confirmations: i64,
}

/// A JSON-RPC error object as returned by the node
#[derive(Debug, Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

/// The envelope a JSON-RPC response arrives in.
///
/// `result` stays a [`Value`] rather than the caller's type, because a method
/// that succeeds with nothing to say answers `"result": null` — and an
/// `Option<T>` cannot tell that apart from the field being absent. Methods like
/// `importaddress` do exactly that.
#[derive(Debug, Deserialize)]
struct RpcResponse {
    #[serde(default)]
    result: Value,
    error: Option<RpcError>,
}

/// Blockchain interface backed by a node's JSON-RPC endpoint.
///
/// Intended for a local regtest or private node. Every call is a POST carrying
/// HTTP basic auth, so the credentials go to whatever host is configured — point
/// this at a node you control.
#[derive(Debug, Clone)]
pub struct RpcInterface {
    url: String,
    user: String,
    password: String,
    network_type: Network,
}

impl RpcInterface {
    /// Creates an interface for the node reachable at `address`.
    ///
    /// `address` is a host and port such as `127.0.0.1:18443`, optionally with a
    /// scheme; without one, `http://` is assumed, which is the usual case for a
    /// node on the local machine.
    pub fn new(address: &str, user: &str, password: &str, network: Network) -> Self {
        let url = if address.starts_with("http://") || address.starts_with("https://") {
            address.to_string()
        } else {
            format!("http://{address}")
        };
        RpcInterface {
            url,
            user: user.to_string(),
            password: password.to_string(),
            network_type: network,
        }
    }

    /// The network this interface is configured for
    pub fn network(&self) -> Network {
        self.network_type
    }

    /// Calls `method` and deserialises the `result` field of the response.
    ///
    /// A JSON-RPC error from the node, which arrives with HTTP 200 alongside a
    /// populated `error` field, becomes a [`ChainGangError::ResponseError`].
    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T, ChainGangError> {
        log::debug!("rpc call {method}");

        let body = json!({
            "jsonrpc": "1.0",
            "id": "chain-gang",
            "method": method,
            "params": params,
        });

        let response = reqwest::Client::new()
            .post(&self.url)
            .basic_auth(&self.user, Some(&self.password))
            .json(&body)
            .send()
            .await?;

        // A node reports a bad method or bad arguments as HTTP 500 with a
        // JSON-RPC error in the body, so read the body before judging the status
        let status = response.status();
        let text = response.text().await?;

        let parsed: RpcResponse = serde_json::from_str(&text).map_err(|e| {
            ChainGangError::JSONParseError(format!(
                "{method} returned status {status} and a body that is not a JSON-RPC response: {e}"
            ))
        })?;

        if let Some(err) = parsed.error {
            return Err(ChainGangError::ResponseError(format!(
                "{method} failed with code {}: {}",
                err.code, err.message
            )));
        }

        serde_json::from_value(parsed.result).map_err(|e| {
            ChainGangError::JSONParseError(format!("{method} returned an unexpected result: {e}"))
        })
    }

    /// Asks the node to watch `address`, so balance and UTXO queries can see it.
    ///
    /// Wraps `importaddress`. Nothing in this interface calls it: whether to
    /// touch the node's wallet is the caller's decision, not the library's. See
    /// the module documentation for why an unwatched address reads as zero.
    ///
    /// `rescan` asks the node to walk the chain for the address's history, which
    /// blocks the RPC connection for as long as it takes. Pass `false` on a
    /// fresh chain, where there is no history to find.
    pub async fn import_address(&self, address: &str, rescan: bool) -> Result<(), ChainGangError> {
        log::debug!("import_address {address} rescan={rescan}");
        // The empty string is the label, which this crate has no use for
        let _: Value = self
            .call("importaddress", json!([address, "", rescan]))
            .await?;
        Ok(())
    }

    /// Returns the unspent outputs the node holds for `address`
    async fn list_unspent(&self, address: &str) -> Result<Vec<Unspent>, ChainGangError> {
        // The node filters by address, so unlike the Python client there is no
        // need to fetch the whole wallet's UTXO set and discard most of it
        self.call("listunspent", json!([0, MAX_CONFIRMATIONS, [address]]))
            .await
    }

    /// Returns the height of the most recent block
    async fn block_count(&self) -> Result<u32, ChainGangError> {
        self.call("getblockcount", json!([])).await
    }

    /// Converts a BTC-denominated amount from the node into satoshis.
    ///
    /// The amount must be 0 to `MAX_SATOSHIS`. It is checked as an `f64`
    /// before the cast because `as` would clamp a larger amount to `i64::MAX`
    /// (and NaN to 0) rather than fail.
    fn as_satoshis(amount: f64) -> Result<i64, ChainGangError> {
        let satoshis = (amount * SATOSHIS_PER_BITCOIN).round();
        // NaN is outside every range, so it is rejected here too
        if !(0.0..=MAX_SATOSHIS as f64).contains(&satoshis) {
            return Err(ChainGangError::BadData(format!(
                "Amount from the node is out of range: {amount}"
            )));
        }
        Ok(satoshis as i64)
    }

    /// Splits `listunspent` entries into a confirmed and an unconfirmed
    /// balance. Each amount and each running total must be 0 to
    /// `MAX_SATOSHIS`, so a faulty node cannot overflow the sums.
    fn balance_of(unspent: &[Unspent]) -> Result<Balance, ChainGangError> {
        let mut balance = Balance::default();
        for entry in unspent {
            let satoshis = Self::as_satoshis(entry.amount)?;
            let total = if entry.confirmations >= i64::from(CONFIRMATIONS) {
                &mut balance.confirmed
            } else {
                &mut balance.unconfirmed
            };
            // Both are at most MAX_SATOSHIS here, so this cannot overflow;
            // it is checked anyway so a dropped check can't wrap or panic
            *total = match total.checked_add(satoshis) {
                Some(sum) if money_range(sum) => sum,
                _ => {
                    return Err(ChainGangError::BadData(
                        "Balance from the node exceeds max satoshis".to_string(),
                    ))
                }
            };
        }
        Ok(balance)
    }

    /// Height at which a UTXO with `confirmations` was mined, given the current
    /// `block_count`.
    ///
    /// An unconfirmed output gets [`UNCONFIRMED_HEIGHT`], per the
    /// [`UtxoEntry::height`] contract that a negative height means unconfirmed.
    fn utxo_height(block_count: u32, confirmations: i64) -> i32 {
        if confirmations <= 0 {
            return UNCONFIRMED_HEIGHT;
        }
        // A UTXO in the tip block has one confirmation, so it sits at block_count
        (i64::from(block_count) - confirmations + 1) as i32
    }
}

#[async_trait]
impl BlockchainInterface for RpcInterface {
    fn set_network(&mut self, network: &Network) {
        self.network_type = *network;
    }

    /// Returns `Ok(())` if the node answers a `getblockchaininfo` call
    async fn status(&self) -> Result<(), ChainGangError> {
        log::debug!("status");
        let _: Value = self.call("getblockchaininfo", json!([])).await?;
        Ok(())
    }

    /// Get balance associated with address
    ///
    /// Reads zero for an address the node's wallet does not track; see the
    /// module documentation.
    ///
    /// An output counts as confirmed once it has six confirmations. Amounts
    /// are converted to satoshis individually and summed
    /// as integers, so the totals do not accumulate floating point error.
    async fn get_balance(&self, address: &str) -> Result<Balance, ChainGangError> {
        log::debug!("get_balance");

        let unspent = self.list_unspent(address).await?;
        Self::balance_of(&unspent)
    }

    /// Get UXTO associated with address, ordered by height
    ///
    /// Empty for an address the node's wallet does not track; see the module
    /// documentation.
    async fn get_utxo(&self, address: &str) -> Result<Utxo, ChainGangError> {
        log::debug!("get_utxo");

        let unspent = self.list_unspent(address).await?;
        if unspent.is_empty() {
            return Ok(Vec::new());
        }
        let block_count = self.block_count().await?;

        let mut utxo: Utxo = unspent
            .into_iter()
            .map(|entry| {
                Ok(UtxoEntry {
                    height: Self::utxo_height(block_count, entry.confirmations),
                    tx_pos: entry.vout,
                    tx_hash: entry.txid,
                    value: Self::as_satoshis(entry.amount)?,
                })
            })
            .collect::<Result<_, ChainGangError>>()?;
        utxo.sort_by_key(|entry| entry.height);
        Ok(utxo)
    }

    /// Broadcast Tx, return the txid
    async fn broadcast_tx(&self, tx: &Tx) -> Result<String, ChainGangError> {
        log::debug!("broadcast_tx");
        self.call("sendrawtransaction", json!([tx.as_hexstr()]))
            .await
    }

    /// Get the transaction identified by `txid`
    async fn get_tx(&self, txid: &str) -> Result<Tx, ChainGangError> {
        log::debug!("get_tx");

        let hexstr: String = self.call("getrawtransaction", json!([txid, false])).await?;
        let bytes = hex::decode(hexstr)?;
        let mut byte_slice = &bytes[..];
        Ok(Tx::read(&mut byte_slice)?)
    }

    /// Get the most recent block header
    async fn get_latest_block_header(&self) -> Result<BlockHeader, ChainGangError> {
        log::debug!("get_latest_block_header");

        let hash: String = self.call("getbestblockhash", json!([])).await?;
        let hexstr: String = self.call("getblockheader", json!([hash, false])).await?;
        let bytes = hex::decode(hexstr)?;
        let mut byte_slice = &bytes[..];
        Ok(BlockHeader::read(&mut byte_slice)?)
    }

    /// Get the block headers, as a JSON array of the ten most recent headers,
    /// tip last.
    ///
    /// There is no single RPC call for this, so it walks back from the tip. The
    /// WhatsOnChain backend returns whatever that service considers recent; the
    /// count here is this crate's choice.
    async fn get_block_headers(&self) -> Result<String, ChainGangError> {
        log::debug!("get_block_headers");

        let block_count = self.block_count().await?;
        let first = block_count.saturating_sub(RECENT_HEADER_COUNT.saturating_sub(1));

        let mut headers: Vec<Value> = Vec::new();
        for height in first..=block_count {
            let hash: String = self.call("getblockhash", json!([height])).await?;
            let header: Value = self.call("getblockheader", json!([hash, true])).await?;
            headers.push(header);
        }
        Ok(serde_json::to_string(&headers)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_adds_a_scheme_only_when_missing() {
        let plain = RpcInterface::new("127.0.0.1:18443", "u", "p", Network::BSV_Regtest);
        assert_eq!(plain.url, "http://127.0.0.1:18443");

        let with_http = RpcInterface::new("http://node:18443", "u", "p", Network::BSV_Regtest);
        assert_eq!(with_http.url, "http://node:18443");

        let with_https = RpcInterface::new("https://node:18443", "u", "p", Network::BSV_Regtest);
        assert_eq!(with_https.url, "https://node:18443");
    }

    #[test]
    fn set_network_replaces_the_configured_network() {
        let mut rpc = RpcInterface::new("127.0.0.1:18443", "u", "p", Network::BSV_Regtest);
        assert_eq!(rpc.network(), Network::BSV_Regtest);
        rpc.set_network(&Network::BSV_Testnet);
        assert_eq!(rpc.network(), Network::BSV_Testnet);
    }

    #[test]
    fn amounts_convert_to_whole_satoshis() {
        assert_eq!(RpcInterface::as_satoshis(0.0).unwrap(), 0);
        assert_eq!(RpcInterface::as_satoshis(1.0).unwrap(), 100_000_000);
        assert_eq!(RpcInterface::as_satoshis(0.000_000_01).unwrap(), 1);
        // 0.1 has no exact binary representation, so this rounds rather than
        // truncating to 9999999
        assert_eq!(RpcInterface::as_satoshis(0.1).unwrap(), 10_000_000);
        assert_eq!(
            RpcInterface::as_satoshis(21_000_000.0).unwrap(),
            2_100_000_000_000_000
        );
    }

    #[test]
    fn out_of_range_amounts_are_rejected_not_clamped() {
        for amount in [
            -0.000_000_01,
            21_000_000.000_000_01,
            1e300,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            assert!(
                RpcInterface::as_satoshis(amount).is_err(),
                "{amount} should be rejected"
            );
        }
    }

    fn unspent(amount: f64, confirmations: i64) -> Unspent {
        Unspent {
            txid: String::new(),
            vout: 0,
            amount,
            confirmations,
        }
    }

    #[test]
    fn balance_splits_confirmed_and_unconfirmed() {
        let balance =
            RpcInterface::balance_of(&[unspent(1.0, 6), unspent(0.5, 5), unspent(0.25, 100)])
                .unwrap();
        assert_eq!(balance.confirmed, 125_000_000);
        assert_eq!(balance.unconfirmed, 50_000_000);
    }

    #[test]
    fn balance_above_max_is_rejected_not_overflowed() {
        // Each amount is in range; their sum is not. Before, amounts were
        // clamped by `as` and summed with `+=`, so enough of them overflowed.
        let entries: Vec<Unspent> = (0..5).map(|_| unspent(21_000_000.0, 6)).collect();
        assert!(RpcInterface::balance_of(&entries).is_err());
        assert!(RpcInterface::balance_of(&[unspent(21_000_000.0, 0), unspent(1e-8, 0)]).is_err());
        // At the limit is fine
        let at_max = RpcInterface::balance_of(&[unspent(21_000_000.0, 6)]).unwrap();
        assert_eq!(at_max.confirmed, MAX_SATOSHIS);
    }

    #[test]
    fn utxo_height_counts_back_from_the_tip() {
        // One confirmation means the output is in the tip block
        assert_eq!(RpcInterface::utxo_height(100, 1), 100);
        assert_eq!(RpcInterface::utxo_height(100, 2), 99);
        assert_eq!(RpcInterface::utxo_height(100, 100), 1);
        // The coinbase of the genesis block, on a chain of height 100
        assert_eq!(RpcInterface::utxo_height(100, 101), 0);
    }

    #[test]
    fn unconfirmed_utxo_height_is_negative() {
        // UtxoEntry documents a negative height as meaning unconfirmed, and the
        // in-memory interface's balance filters rely on it
        assert_eq!(RpcInterface::utxo_height(100, 0), UNCONFIRMED_HEIGHT);
        assert_eq!(RpcInterface::utxo_height(0, 0), UNCONFIRMED_HEIGHT);
    }

    #[test]
    fn rpc_error_response_is_reported_as_an_error() {
        // The shape a node returns for an unknown method
        let body = r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":"chain-gang"}"#;
        let parsed: RpcResponse = serde_json::from_str(body).unwrap();
        let err = parsed.error.expect("error field should be populated");
        assert_eq!(err.code, -32601);
        assert_eq!(err.message, "Method not found");
    }

    #[test]
    fn a_null_result_is_success_not_a_missing_result() {
        // importaddress answers `"result": null` on success. Holding result as
        // an Option<T> mapped that to None, indistinguishable from the field
        // being absent, so the call failed on a response that had worked.
        let body = r#"{"result":null,"error":null,"id":"chain-gang"}"#;
        let parsed: RpcResponse = serde_json::from_str(body).unwrap();
        assert!(parsed.error.is_none());
        assert!(parsed.result.is_null());
        // and it deserialises into the unit-ish type import_address asks for
        let value: Value = serde_json::from_value(parsed.result).unwrap();
        assert!(value.is_null());
    }

    #[test]
    fn a_typed_result_still_deserialises() {
        let body = r#"{"result":"main","error":null,"id":"chain-gang"}"#;
        let parsed: RpcResponse = serde_json::from_str(body).unwrap();
        let s: String = serde_json::from_value(parsed.result).unwrap();
        assert_eq!(s, "main");
    }

    #[test]
    fn listunspent_entries_deserialise() {
        // Trimmed from a real regtest listunspent response
        let body = r#"[{
            "txid": "9d1a5b0e6c9a1d5e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "vout": 1,
            "address": "mwxr2K5Xn3nkVEbVmVLNTZiVeJ8nSHkZFR",
            "amount": 0.5,
            "confirmations": 3,
            "spendable": true
        }]"#;
        let unspent: Vec<Unspent> = serde_json::from_str(body).unwrap();
        assert_eq!(unspent.len(), 1);
        assert_eq!(unspent[0].vout, 1);
        assert_eq!(unspent[0].confirmations, 3);
        assert_eq!(
            RpcInterface::as_satoshis(unspent[0].amount).unwrap(),
            50_000_000
        );
    }
}
