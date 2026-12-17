# Chain-Gang

This is a Rust library that enables interacting with Bitcoin derived blockchains.

This library currently supports the following blockchains:

| Name | Code | Networks |
| --- | --- | --- |
| Bitcoin SV | `BSV` | BSV_Mainnet, BSV_Testnet, BSV_STN, BSV_Regtest |
| Bitcoin  | `BTC` | BTC_Mainnet, BTC_Testnet (P2P only) |
| Bitcoin Cash | `BCH` | BCH_Mainnet, BCH_Testnet (P2P only) |


Features (all blockchains)
* Network parameters (magic, ports, seeds, genesis block)
* P2P protocol messages (construction and serialization)
* Node connections and basic message handling
* Block header checks (`BlockHeader::validate`: proof of work and median time past)
* BIP-32 extended keys

chain-gang does not read segwit transactions, has no bech32 or cashaddr addresses, and does not apply BTC's or BCH's own rules. Transaction and block validation, `public_key_to_address`, `Wallet` (its addresses and WIF encoding) and HD wallets refuse a BTC or BCH network rather than give a BSV answer for it. The base58 helpers in `address` (`addr_encode`, `addr_decode`) work on any network and give the legacy form. Header checks don't check a chain's difficulty adjustment on any network.

BSV only Features
* `public_key_to_address`, and `Wallet` addresses and WIF encoding (the base58 helpers `addr_encode` and `addr_decode` take any network)
* Transaction and block validation
* Transaction signing 
* Script evaluation 
* HD wallets (`HdWallet`) and mnemonic parsing
* Various Bitcoin primitives
* Genesis upgrade support
* [Chronicle upgrade](https://github.com/nchain-innovation/chain-gang/blob/main/docs/Chronicle.md) (OTDA sighash, opcodes, two-phase eval, `tx.version > 1` rules)

`Chain-gang` is based on `Rust-SV` An open source library to build Bitcoin SV applications and infrastructure in Rust. The documentation for `Rust-SV` can be found here: 
[Rust-SV Documentation](https://docs.rs/sv/)


# Installation

To call the library from a Rust project add the following line to Cargo.toml:
```toml
chain-gang = "0.10"
```

## Feature Flags

The `chain-gang` library uses the following feature flags:

* `interface` - this provides a blockchain interface for accessing the current blockchain status, via servers such as WhatsOnChain.
* `python` - this provides a Python interface to the `chain_gang` library.

To build the library with the `interface` feature
```bash
cargo build --features "interface"
```

To build the library with the `python` feature
```bash
cargo build --features "python"
```
For more details of the `python` feature see [python/README.md](https://github.com/nchain-innovation/chain-gang/blob/main/python/README.md). Full documentation index: [docs/README.md](https://github.com/nchain-innovation/chain-gang/blob/main/docs/README.md). HD wallets: [BIP-32.md](https://github.com/nchain-innovation/chain-gang/blob/main/docs/BIP-32.md).

## HD wallets (BIP-32)

```rust,ignore
use chain_gang::network::Network;
use chain_gang::wallet::{HdWallet, bip44_path, BSV_COIN_TYPE};

let hd = HdWallet::from_seed(Network::BSV_Mainnet, &seed)?;
let addr = hd.address_at_bip44(BSV_COIN_TYPE, 0, true, 0)?;
```

See [BIP-32.md](https://github.com/nchain-innovation/chain-gang/blob/main/docs/BIP-32.md) for mnemonics, watch-only `xpub`, and gap-limit scanning.

# Known limitations

This library should not be used for consensus code because its validation checks are incomplete.

# License

`chain-gang` is licensed under the [MIT license](https://github.com/nchain-innovation/chain-gang/blob/main/LICENSE).

It is based on `Rust-SV`, which is also licensed under the MIT license (see [LICENSE-rust-sv](https://github.com/nchain-innovation/chain-gang/blob/main/LICENSE-rust-sv)).

