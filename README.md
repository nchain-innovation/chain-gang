# chain-gang

Rust library for Bitcoin-derived blockchains, with optional Python bindings (**tx-engine** on [PyPI](https://pypi.org/project/tx-engine/)).

| Package | Registry | README |
|---------|----------|--------|
| **chain-gang** (Rust) | [crates.io](https://crates.io/crates/chain-gang) / [docs.rs](https://docs.rs/chain-gang) | [docs/README-chain-gang.md](docs/README-chain-gang.md) |
| **tx-engine** (Python) | [PyPI](https://pypi.org/project/tx-engine/) | [README-pypi.md](README-pypi.md) |

Full documentation index: [docs/README.md](docs/README.md).

## Supported chains

| Name | Code | Networks |
| --- | --- | --- |
| Bitcoin SV | `BSV` | BSV_Mainnet, BSV_Testnet, BSV_STN, BSV_Regtest |
| Bitcoin | `BTC` | BTC_Mainnet, BTC_Testnet (P2P only) |
| Bitcoin Cash | `BCH` | BCH_Mainnet, BCH_Testnet (P2P only) |

**Python `Context` debugger:** pass optional `tx_version` and `lock_script` for Chronicle two-phase eval, relaxed clean stack, and `OP_VER`. `Context` does not enforce block-height activation; for full transaction checks use `Tx.validate()` (version-only) or `Tx.validate_at_height()` with a BSV network name.

**All chains:** network parameters, P2P messages and node connections, block header checks (`BlockHeader::validate`: proof of work and median time past), and BIP-32 extended keys.

**BSV only:** `public_key_to_address`, `Wallet` addresses and WIFs, transaction signing, script evaluation, transaction and block validation, HD wallets (`HdWallet`), Genesis upgrade, [Chronicle upgrade](docs/Chronicle.md) (OTDA sighash, opcodes, two-phase eval, `tx.version > 1` rules).

chain-gang does not read segwit transactions, has no bech32 or cashaddr addresses, and does not apply BTC's or BCH's own rules. Transaction and block validation, `public_key_to_address`, `Wallet` (its addresses and WIF encoding) and HD wallets refuse a BTC or BCH network rather than give a BSV answer for it. The base58 helpers in `address` (`addr_encode`, `addr_decode`) work on any network and give the legacy form. Header checks don't check a chain's difficulty adjustment on any network.

## Rust usage

Add to `Cargo.toml`:

```toml
chain-gang = "0.9"
```

Build with optional features:

```bash
cargo build --features interface   # WhatsOnChain / HTTP blockchain interface
cargo build --features python     # PyO3 bindings for tx-engine
```

Chronicle helpers: `chain_gang::chronicle` — see [docs/Chronicle.md](docs/Chronicle.md) and [docs.rs/chain_gang/chronicle](https://docs.rs/chain-gang/latest/chain_gang/chronicle/index.html).

## Python bindings (tx-engine)

```bash
pip install tx-engine   # Python 3.11+
```

PyPI shows [README-pypi.md](README-pypi.md). Class reference: [docs/Python-API.md](docs/Python-API.md). Chronicle examples: [docs/Chronicle-Python.md](docs/Chronicle-Python.md). HD wallets: [docs/BIP-32.md](docs/BIP-32.md). Local dev: [python/README.md](python/README.md).

## Development

See [docs/Development.md](docs/Development.md).

## License

MIT — see [LICENSE](LICENSE).
