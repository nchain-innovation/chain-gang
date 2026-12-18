# Documentation

Index for **chain-gang** (Rust library) and **tx-engine** (Python bindings).

## Readmes (by platform)

| File | Shown on |
|------|----------|
| [README.md](../README.md) | **GitHub** repo home (Rust monorepo landing) |
| [README-pypi.md](../README-pypi.md) | **PyPI** (`tx-engine` package page) |
| [README-chain-gang.md](README-chain-gang.md) | **crates.io** / **docs.rs** (`chain-gang` crate) |

## Python (`tx-engine`)

| Document | Description |
|----------|-------------|
| [README-pypi.md](../README-pypi.md) | PyPI package page — install, quick start, Chronicle overview |
| [Python-API.md](Python-API.md) | **Python class reference** — Script, Tx, Context, Wallet, interfaces |
| [python/README.md](../python/README.md) | Python package layout, local dev, and tests |
| [Chronicle-Python.md](Chronicle-Python.md) | **Python Chronicle guide** — examples for Context, Tx, signing, helpers |
| [BIP-32-Python.md](BIP-32-Python.md) | **Python HD wallet guide** — mnemonic, `HdWallet`, watch-only `xpub`, gap scan |
| [Chronicle.md](Chronicle.md) | Chronicle upgrade: sighash, opcodes, validation modes, Rust API |

**Quick links**

- Install: `pip install tx-engine` (Python 3.11+)
- Chronicle validation: [Chronicle-Python.md](Chronicle-Python.md) — `Tx.validate()`, `Tx.validate_at_height()`, `Context`
- HD wallets: [BIP-32-Python.md](BIP-32-Python.md) — `HdWallet`, `HdWatchWallet`, mnemonic
- Class reference: [Python-API.md](Python-API.md)
- Node RPC flag reference: `tx_engine.interface.verify_script`

## Rust (`chain-gang`)

| Document | Description |
|----------|-------------|
| [README-chain-gang.md](README-chain-gang.md) | Crate overview, feature flags, installation |
| [BIP-32.md](BIP-32.md) | HD wallets — BIP-32/39/44, `HdWallet`, watch-only `xpub`, Rust + Python |
| [Chronicle.md](Chronicle.md) | Same Chronicle spec; Rust examples use `chain_gang::chronicle` |
| [Regtest.md](Regtest.md) | **Regtest guide** — running a node, `RpcInterface`, P2P, and the constants |
| [docs.rs](https://docs.rs/chain-gang) | Generated Rust API (`chain_gang::chronicle`, `Tx::validate_at_height`, etc.) |

## Development and releases

| Document | Description |
|----------|-------------|
| [Development.md](Development.md) | Project layout, building, testing, wheels |
| [Releases.md](Releases.md) | Version history |

## Chronicle upgrade

Start with [Chronicle-Python.md](Chronicle-Python.md) (Python) or [Chronicle.md](Chronicle.md) (full spec / Rust). Summary of validation modes:

| Goal | Python | Rust |
|------|--------|------|
| Offline / mempool-style check | `Tx.validate(utxos)` (assumes current-era outputs) | `tx.validate(...)` |
| Consensus at known block height | `Tx.validate_at_height(utxos, height, "BSV_Mainnet")` | `tx.validate_at_height(..., height, Network::BSV_Mainnet)` |
| Script debugger / partial eval | `Context(tx_version=2, lock_script=...)` | `TxVersionChecker` / `ZVersionChecker` |
| Debug a transaction input as `validate` runs it | `Context(tx=..., index=..., prev_tx=...)` | `Tx::eval_input` |
| Compare to live node rules | `verify_script.ScriptFlags` | N/A (use node RPC) |

Activation heights: MainNet **943,816**, TestNet **1,713,168** — see [Chronicle.md](Chronicle.md).

For historical or mixed-era outputs, use `validate_with_chronicle_context` with complete output creation heights and configured activation. See [context validation](chronicle-context-validation.md).
