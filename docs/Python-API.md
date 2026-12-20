# Python API reference

Class and function reference for **tx-engine**. For install and a quick start, see [README-pypi.md](../README-pypi.md) (PyPI) or [README.md](../README.md) (GitHub). Chronicle examples: [Chronicle-Python.md](Chronicle-Python.md).

## Overview

![tx-engine classes](diagrams/python_classes.png)

* [Script](#script)
* [Stack](#stack)
* [Context](#context)
* [Tx](#tx)
* [TxIn](#txin)
* [TxOut](#txout)
* [Wallet](#wallet)
* [HdWallet](#hdwallet)
* [HdWatchWallet](#hdwatchwallet)
* [Interface Factory](#interface-factory)
* [Blockchain Interface](#blockchain-interface)
* [Other Functions](#other-functions)

## Script

The Script class represents bitcoin script.
For more details about bitcoin script see https://wiki.bitcoinsv.io/index.php/Script.

Script has the following property:
* `cmds` - byte arrary of bitcoin operations

Script has the following methods:

* `__init__(self, cmds: bytes=[]) -> Script` - Constructor that takes an array of bytes 
* `append_byte(self, byte: byte)` - Appends a single opcode or data byte
* `append_data(self, data: bytes)` - Appends data (without OP_PUSHDATA)
* `append_pushdata(self, data: bytes)` - Appends the opcodes and provided data that push it onto the stack
* `raw_serialize(self) -> bytes` - Return the serialised script without the length prepended
* `serialize(self) -> bytes` - Return the serialised script with the length prepended
*  `get_commands(self) -> bytes` - Return a copy of the commands in this script
* `__add__(self, other: Script) -> Script` - Enable script addition e.g. `c_script = a_script + b_script`
* `to_string(self) -> String` - return the script as a string, that can be parsed by `parse_string()`. Note also that you can just print the script (`print(script)`)
* `is_p2pkh(self) -> bool` - returns True if script is a Pay to Public Key Hash script
* `append_integer(self, i64)` - adds an integer to the stack (assumes base 10)
* `append_big_integer(self, arbitrary_sized_integer)` - adds an arbitrary sized integer to the stack (assumes base 10)


Script has the following class methods:
* `Script.parse_string(in_string: str) -> Script` - Converts a string of OP_CODES into a Script. See [Script.parse_string](#scriptparse_string) for what it accepts
* `Script.parse(in_bytes: bytes) -> Script` - Converts an array of bytes into a Script

### Script.parse_string

Tokens are separated by whitespace or commas. Each token is one of:

| Token | Meaning | Example | Bytes |
|---|---|---|---|
| An opcode name, as the node names it, including `OP_RESERVED`, `OP_NOP1`, `OP_NOP9`, `OP_NOP10` and `OP_INVALIDOPCODE` | The opcode | `OP_ADD` | `93` |
| `OP_UNKNOWN` and a decimal byte value, for a byte with no name (0xba to 0xfe) | That byte | `OP_UNKNOWN186` | `ba` |
| A decimal number | Pushed as a script number: `-1` and `0` to `16` as their opcodes, anything else as minimally encoded data | `17` | `01 11` |
| `0x` and hex digits | The bytes, pushed | `0x010203` | `03 010203` |
| `'text'` or `b'text'` | The text, one byte per character (U+0000 to U+00FF), pushed. It cannot contain spaces or commas | `'abc'` | `03 616263` |

Anything else, such as a misspelt opcode, raises `ValueError`.

Pushes use the shortest form: a length byte for up to 75 bytes, then `OP_PUSHDATA1`, `OP_PUSHDATA2` and `OP_PUSHDATA4`. To write a push in a particular form, give the opcode followed by two tokens, the length and the data:

```python
Script.parse_string("OP_PUSHDATA1 3 0x010203")         # 4c 03 010203
Script.parse_string("OP_PUSHDATA2 0x0300 0x010203")    # 4d 0300 010203
Script.parse_string("OP_PUSHDATA4 3 'abc'")            # 4e 03000000 616263
```

The length is a decimal number, written in the opcode's 1, 2 or 4 bytes little-endian, or hex of exactly that width. The data is hex, quoted text or a number, and must be as long as the length says. Tokens after the data are read as usual.

Unlike bitcoin-sv's own script test format, where `0x...` is inserted into the script as it stands, here hex is always pushed data. To insert raw script bytes, build the script from them, `Script([bytes.fromhex("4c03010203")])`, or use `append_byte`.

`Script.to_string()` writes scripts in this form, so its output parses back to the same bytes. The one exception is a script that ends part-way through a push: from that push's opcode on, its bytes are written as one token, `TRUNCATED:0x` and their hex (`05 01 02` is written `TRUNCATED:0x050102`), which `Script.parse_string` refuses, so the text never parses back as different bytes. Those bytes used to be written as decimal numbers, which could parse with no error: `5 1 2` is `OP_5 OP_1 OP_2`. Opcode bytes without a name used to be written that way too, so `OP_NOP1` came out as `176`, which parses as a push of the number 176. bitcoin-sv prints those bytes as `OP_UNKNOWN`, with no value, and its parser refuses that.

## Stack

The 'Stack' python class provides the python user direct access to the Stack structures used by the intepreter

Stack has the following methods:

* `__init__(self, items: List[List[bytes]]) -> Stack` - Constructor that takes a List of List of bytes
* `push_bytes_integer(self, List[bytes])` - push a arbitrary number in bytes onto the stack
* `decode_element(self, index: option<Int>)` - returns the item at stack location index. Assumption is its an arbitrary sized number
* `size(self)` - returns the size of the stack
* `__getitem__(self, index: int)` - allows array subscript syntax e.g. stack[i] 
* `__eq__(&self, other: Stack)` - allows an equality test on Stack objects

## Context

The `Context` class is the environment in which bitcoin scripts are executed. For Chronicle usage (two-phase eval, `OP_VER`, relaxed clean stack), see [Chronicle-Python.md](Chronicle-Python.md#context-and-chronicle-opcodes).

Context has the following properties:
* `cmds` - the commands to execute
* `ip_start` - the byte offset of where to start executing the script from (optional). Not supported with two-phase evaluation or a transaction, where `evaluate_core()` raises `ValueError`
* `ip_limit` - the byte offset in the script at which to stop executing (optional). 0 or `None` means no limit, except with a transaction, where 0 stops before the locking script. With two-phase evaluation (`lock_script` and `tx_version > 1`) or a transaction, it is an offset into the locking script, and the unlocking script always runs in full; stopped before the end of the locking script, `evaluate()` returns false, as the script has not been checked. A post-Genesis `OP_RETURN` before the limit ends the script, and the final stack is checked. `set_ip_limit()` takes the same values
* `z` - the hash of the transaction
* `tx_version` - optional transaction version for Chronicle opcodes and rules (optional)
* `lock_script` - optional lock script for Chronicle two-phase eval when `tx_version > 1` (optional)
* `tx`, `index`, `prev_tx` - a transaction, the index of one of its inputs and the transaction whose output it spends, to evaluate that input as `Tx.validate` does (optional; see below)
* `stack` - main data stack
* `alt_stack` - seconary stack

Context has the following methods:

* `__init__(self, script: Script, ip_start: int = None, ip_limit: int = None, z: bytes = None, tx_version: int = None, lock_script: Script = None, tx: Tx = None, index: int = None, prev_tx: Tx = None)` - constructor
* `evaluate_core(self, quiet: bool = False) -> bool` - evaluates the script/cmds using the interpreter and returns the stacks (`stack`, `alt_stack`). If `quiet` is true, do not print exceptions
* `evaluate(self, quiet: bool = False) -> bool` - executes the script and decode stack elements to numbers (`stack`, `alt_stack`). Checks `stack` is true on return. If `quiet` is true, do not print exceptions

When `tx_version > 1` and `lock_script` are set, Chronicle **two-phase** unlock/lock evaluation runs. When `tx_version > 1` alone, Chronicle opcodes and relaxed clean-stack rules apply. Block-height activation is not applied in `Context`; use `Tx.validate_at_height()` for that — see [README.md#chronicle-upgrade](../README.md#chronicle-upgrade) and [Chronicle-Python.md](Chronicle-Python.md).

### Evaluating a transaction input

With `z`, every `OP_CHECKSIG` checks its signature against that one message, so a script whose signatures use different sighash flags cannot pass. `Context(tx=..., index=..., prev_tx=...)` instead evaluates input `index` of `tx`, spending its output in `prev_tx`, exactly as `tx.validate([prev_tx])` does: the unlocking script, then the locking script, with each `OP_CHECKSIG` hashing `tx` for its own signature's sighash type and the amount being spent. `evaluate()` returns true exactly when `Tx.validate` finds the input's scripts valid; it does not check values or locktimes. `ip_limit` stops evaluation at that byte offset of the locking script, after the unlocking script has run, and 0 stops before it; `evaluate_core()` and `get_stack()` then show the stacks there, including inside an `OP_IF` branch, and `evaluate()` returns false, as the input has not been checked. `script`, `z`, `tx_version`, `lock_script` and `ip_start` cannot be given with `tx`, and `set_commands()` and `set_ip_start()` raise `ValueError`. A failing script makes `evaluate_core()` and `evaluate()` return false, but a mistake in the arguments raises `ValueError`: an `index` that is not one of `tx`'s inputs, a `prev_tx` that is not the transaction that input spends, or a negative `ip_limit`.

```python
from tx_engine import Context

context = Context(tx=spend, index=0, prev_tx=fund)
assert context.evaluate()
print(context.get_stack())

# Where the stack is once the unlocking script has run
context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=0)
context.evaluate_core()
```

* `get_stack(self) -> Stack` - Return the `stack` as human readable
* `get_altstack(self) -> Stack`-  Return the `alt_stack` as human readable
* `set_ip_start(self, start: int)` - sets the start location for the interpreter
* `set_ip_limit(self, limit: int)` - sets the end location for the interpreter

Example from unit tests using `evaluate_core` and `Context`:
```python
from tx_engine import Context, Script, Stack
from tx_engine.engine.op_codes import OP_PUSHDATA1, OP_4, OP_NUM2BIN

script = Script([OP_PUSHDATA1, 0x01, b"\x85", OP_4, OP_NUM2BIN])
context = Context(script=script)
context.evaluate_core()
assert context.get_stack() == Stack([[0x85, 0x00, 0x00, 0x00]])

# Chronicle two-phase: unlock computes, lock checks
unlock = Script.parse_string("OP_2 OP_3 OP_ADD")
lock = Script.parse_string("OP_5 OP_EQUAL")
assert Context(script=unlock, lock_script=lock, tx_version=2).evaluate()
```

### Quiet Evalutation
 Both `evaluate` and `evaluate_core` have a parameter `quiet`.
 If the `quiet` parameter is set to `True` the `evaluate` function does not print out exceptions when executing code.  This `quiet` parameter is currently only used in unit tests.


## Tx

Tx represents a bitcoin transaction. Chronicle validation (`validate`, `validate_at_height`) is described in [Chronicle-Python.md](Chronicle-Python.md).

Tx has the following properties:
* `version` - unsigned integer
* `tx_ins` - tuple of `TxIn` objects
* `tx_outs` - tuple of `TxOut` objects
* `locktime` - unsigned integer

`tx_ins` and `tx_outs` hold the `TxIn` and `TxOut` objects themselves, and each `TxIn` and `TxOut` holds its `Script` object itself, so changing one changes the transaction:

```python
tx.tx_ins[0].script_sig = unlock_script
tx.tx_ins[0].script_sig.append_byte(0x51)   # changes tx.serialize() and tx.id()
tx.tx_outs[1].amount -= 1
tx.tx_outs[1].script_pubkey.append_data(b"abc")
```

Objects given are kept, not copied, so they are shared: a `TxIn` or `TxOut` given to two transactions is in both, and a `Script` given to two inputs or outputs (or read from one and given to another) is in both, so changing it in place changes all of them. Give each its own object when they are to differ: `Script(list(script.cmds))` makes a new one, and `tx.copy()` copies the inputs, outputs and scripts.

`tx_ins` and `tx_outs` are tuples, so `tx.tx_ins.append(txin)` raises an error instead of changing a copy: use `add_tx_in` and `add_tx_out`, or assign a new sequence (`tx.tx_ins = [...]`, or `tx.tx_ins = tx.tx_ins + (txin,)`).

**Before / after**

In 0.15.0 and earlier, `tx_ins` and `tx_outs` were new lists of copies on every read, and `script_sig` and `script_pubkey` were new copies on every read. Changing an item, or changing a script in place, had no effect, and nor did changing the list unless it was assigned back. Now:

* Code that read the list, changed it and assigned it back raises `TypeError` or `AttributeError` at the change, as the tuple can't be changed. Make a list first:

  ```python
  # Before: ins = tx.tx_ins; ins[0] = new_txin; tx.tx_ins = ins
  ins = list(tx.tx_ins)
  ins[0] = new_txin      # or del ins[i], ins.insert(i, txin), ins.pop()
  tx.tx_ins = ins
  ```

* Adding a list raises `TypeError: can only concatenate tuple (not "list") to tuple`, both `tx.tx_ins += [txin]` and `tx.tx_ins + [txin]`. Use `tx.add_tx_in(txin)` (or `add_tx_out`), or assign a new list: `tx.tx_ins = list(tx.tx_ins) + [txin]`, or add a tuple: `tx.tx_ins += (txin,)`.

* Comparisons with a list are False, with no error: `tx.tx_ins == [txin]` is `False`, and so is `tx.tx_ins == []` for a transaction with no inputs. Test for no inputs with `not tx.tx_ins` or `len(tx.tx_ins) == 0`, and compare with a tuple or with `list(tx.tx_ins)`.

* Changing a script in place changes the transaction: `txin.script_sig.append_byte(b)` used to change a copy and now changes `txin`, and every input, output or transaction that shares that `Script`. `txin.script_sig is txin.script_sig` is now `True`.

Tx has the following methods:

* `__init__(version: int, tx_ins: [TxIn], tx_outs: [TxOut], locktime: int=0) -> Tx` - Constructor that takes the fields 
* `id(self) -> str` - Return human-readable hexadecimal of the transaction hash
* `hash(self) -> bytes` - Return transaction hash as bytes
* `is_coinbase(self) -> bool` - Returns true if it is a coinbase transaction
* `serialize(self) -> bytes` - Returns Tx as bytes
* `to_hexstr(self) -> str` - Returns Tx as hex string
* `copy(self) -> Tx` - Returns a copy of the Tx, with new `TxIn` and `TxOut` objects
* `to_string(self) -> String` - return the Tx as a string. Note also that you can just print the tx (`print(tx)`).
* `validate(self, [Tx]) -> Result` - provide the input txs, returns None on success and raises `ValueError` on failure. Note can not validate coinbase or pre-genesis transactions. Chronicle rules apply when `version > 1` (block height ignored).
* `validate_at_height(self, [Tx], block_height: int, network: str) -> Result` - like `validate` (raising `ValueError` on failure), but gates Chronicle rules on the documented activation height for `network` (`BSV_Mainnet`, `BSV_Testnet`, `BSV_STN` or `BSV_Regtest`); a BTC or BCH network raises `ValueError`. See [Chronicle-Python.md](Chronicle-Python.md#height-aware-validation).

    
Tx has the following class methods:

* `Tx.parse(in_bytes: bytes) -> Tx`  - Parse bytes to produce Tx
* `Tx.parse_hexstr(in_hexstr: String) -> Tx`  - Parse hex string to produce Tx

So to parse a hex string to Tx:
```Python
from tx_engine import Tx

src_tx = "0100000001c7151ebaf14dbfe922bd90700a7580f6db7d5a1b898ce79cb9ce459e17f12909000000006b4830450221008b001e8d8110804ac66e467cd2452f468cba4a2a1d90d59679fe5075d24e5f5302206eb04e79214c09913fad1e3c0c2498be7f457ed63323ac6f2d9a38d53586a58d41210395deb00349c0ae73412a55bec70a7793fc6860a193d29dd61d73c6271ffcbd4cffffffff0103000000000000001976a91496795fb99fd6c0f214f7a0e96019f642225f52d288ac00000000"

tx = Tx.parse_hexstr(src_tx)
print(tx)

PyTx { version: 1, tx_ins: [PyTxIn { prev_tx: "0929f1179e45ceb99ce78c891b5a7ddbf680750a7090bd22e9bf4df1ba1e15c7", prev_index: 0, sequence: 4294967295, script_sig: [0x48 0x30450221008b001e8d8110804ac66e467cd2452f468cba4a2a1d90d59679fe5075d24e5f5302206eb04e79214c09913fad1e3c0c2498be7f457ed63323ac6f2d9a38d53586a58d41 0x21 0x0395deb00349c0ae73412a55bec70a7793fc6860a193d29dd61d73c6271ffcbd4c] }], tx_outs: [PyTxOut { amount: 3, script_pubkey: [OP_DUP OP_HASH160 0x14 0x96795fb99fd6c0f214f7a0e96019f642225f52d2 OP_EQUALVERIFY OP_CHECKSIG] }], locktime: 0 }
```


## TxIn
TxIn represents is a bitcoin transaction input.

TxIn has the following properties:

* `prev_tx` - Transaction Id as hex string
* `prev_index` - unsigned int
* `script_sig` - Script, the object itself: changing it in place (`append_byte`, `append_data`, ...) changes the input. Assigning keeps the `Script` given, so a `Script` given to two inputs is shared by both
* `sequence` -  int

TxIn has the following constructor method:
* `__init__(prev_tx: String, prev_index: int, script: Script=Script(), sequence: int=0xFFFFFFFF) -> TxIn` - Constructor that takes the fields. It keeps the `Script` given; left out, each `TxIn` gets a new empty one

Note txin can be printed using the standard print, for example: 
```Python
print(txin)
PyTxIn { prev_tx: "5c866b70189008586a4951d144df93dcca4d3a1b701e3786566f819450eca9ba", prev_index: 0, sequence: 4294967295, script_sig: [] }
```


## TxOut
TxOut represents a bitcoin transaction output.

TxOut has the following properties:

* `amount` - int
* `script_pubkey` - Script, the object itself, as `TxIn.script_sig`


TxOut has the following constructor method:

* `__init__(amount: int, script_pubkey: Script) -> TxOut` - Constructor that takes the fields. It keeps the `Script` given

Note txin can be printed using the standard print, for example: 
```Python
print(txout)
PyTxOut { amount: 100, script_pubkey: [OP_DUP OP_HASH160 0x14 0x10375cfe32b917cd24ca1038f824cd00f7391859 OP_EQUALVERIFY OP_CHECKSIG] }
```

## Wallet
This class represents the Wallet functionality, including handling of private and public keys and signing transactions.

Wallet class has the following methods:

* `__init__(wif_key: str) -> Wallet` - Constructor that takes a private key in WIF format
* `sign_tx(self, index: int, input_tx: Tx, tx: Tx) -> Tx` - Sign with default `SIGHASH.ALL_FORKID` (low-S). Returns new signed tx
* `sign_tx_sighash(self, index: int, input_tx: Tx, tx: Tx, sighash_type: int) -> Tx` - Sign with explicit sighash flags. Use `SIGHASH.ALL_FORKID_CHRONICLE` for Chronicle (OTDA) spends — see [Chronicle-Python.md](Chronicle-Python.md#signing-with-otda-chronicle-sighash)
* `sign_tx_sighash_flags_checksig_index(self, index: int, input_tx: Tx, tx: Tx, sighash_type: int, checksig_index: int) -> Tx` - as `sign_tx_sighash` with checksig_index
* `get_locking_script(self) -> Script` - Returns a locking script based on the public key
* `get_public_key_as_hexstr(self) -> String` - Return the public key as a hex string: 33 bytes compressed, or 65 for a wallet made from an uncompressed WIF (the address is derived from this key)
* `get_address(self) -> String` - Return the address based on the public key
* `to_wif(self) -> String` - Return the private key in WIF format, compressed or uncompressed as the wallet's key is (a wallet made from an uncompressed WIF returns that WIF)
* `get_network(self) -> String` - Returns the current network associated with this keypair
* `is_compressed(self) -> bool` - Whether the public key, and so the address, is compressed. False only for a wallet made from an uncompressed WIF
* `to_int(self) -> Integer` - Returns the scaler value of the private key as a python integer
* `to_hex(self) -> String` - Returns the scaler value of the private key as a string in hex format

* `Wallet.generate_keypair(network) -> Wallet` - Given network (BSV_Testnet) return a keypair in Wallet format
* `Wallet.from_hexstr(network, hexstr) -> Wallet` - Given a network identifier and scalar value as a hex string, return a keypair in Wallet format
* `Wallet.from_bytes(network, bytes) -> Wallet` - Given a network identifier and a scalar value as a byte array, return a keypair in Wallet format
* `Wallet.from_int(network, integer) -> Wallet` - Given a network identifier and a scaler value as an integer, return a keypair in Wallet format

The library provides some additional helper functions to handle keys in different formats. 
* `wif_to_bytes(wif: string) -> bytes` - Given a key in WIF format (compressed or uncompressed), it returns a byte array of the scalar value of the private key
* `bytes_to_wif(key_bytes, network) -> String` - Given a byte array and a network identifier, returns the compressed WIF format for the private key
* `wif_from_pw_nonce(password, nonce, optional<network>) -> WIF` - Given a password, nonce (strings) return a WIF format for the private key. The default for the network is BSV_Mainnet. For a testnet format, please use BSv_Testnet
* `create_wallet_from_pem_file -> Wallet` - Given a path to PEM format file, return a keypair in Wallet format (always compressed)
* `create_pem_from_wallet -> String` - Given a Wallet, returns a PEM (pkcs8) formatted string of the private key. Raises `ValueError` for an uncompressed wallet: PEM does not record compression, and the wallet read back would have a different address


![Bitcoin Keys](diagrams/keys.png)


## HdWallet

BIP-32 hierarchical deterministic wallet. Derive child keys along a path, obtain P2PKH addresses (BIP-44 style), and get a leaf [`Wallet`](#wallet) for signing. Stacks on BIP-39 mnemonic support (`mnemonic_to_seed`).

`HdWallet` class methods:

* `HdWallet.from_seed(network: str, seed: bytes) -> HdWallet` - Master key from a 64-byte BIP-39 seed. `network` must be a BSV network; a BTC or BCH network raises `ValueError`
* `HdWallet.from_mnemonic(network: str, mnemonic: str, passphrase: str = "") -> HdWallet` - English BIP-39 mnemonic of 12, 15, 18, 21 or 24 words (validated, NFKD-normalised, whitespace between words ignored) then seed derivation. A BTC or BCH network raises `ValueError`, as for `from_seed`
* `HdWallet.from_xprv(xprv: str) -> HdWallet` - Root from an encoded extended private key (`xprv...`). Raises `ValueError` if the key is invalid under BIP-32

`HdWallet` methods:

* `master_xprv() -> str` - Encoded master extended private key
* `master_xpub() -> str` - Encoded master extended public key
* `address_at(account: int, external: bool, index: int) -> str` - P2PKH address at `m/{account}'/{change}/{index}` (`external=True` → change 0)
* `address_at_bip44(coin_type: int, account: int, external: bool, index: int) -> str` - P2PKH address at a full BIP-44 path
* `wallet_at_path(path: str) -> Wallet` - Leaf signing wallet at the given path (e.g. `m/0'/0/0`)
* `derive_xprv(path: str) -> str` - Extended private key at `path`
* `derive_xpub(path: str) -> str` - Extended public key at `path`

Path helpers (module functions):

* `bip32_path(account: int, change: int, index: int) -> str` - `m/{account}'/{change}/{index}`
* `bip44_path(coin_type: int, account: int, external: bool, index: int) -> str` - `m/44'/{coin_type}'/{account}'/{change}/{index}`
* `bsv_coin_type() -> int` - BSV SLIP-44 coin type (`236`)
* `mnemonic_to_seed(mnemonic: str, passphrase: str) -> bytes` - 64-byte BIP-39 seed. Both arguments are NFKD-normalised as BIP-39 requires; words are not validated and whitespace is kept as given
* `derive_extended_key(xprv: str, path: str) -> str` - Derive an extended key along `path` from an encoded extended key (despite the parameter name, an `xpub` is accepted for `M/...` paths). An `m/...` path needs an `xprv` and returns an `xprv`; an `M/...` path returns an `xpub` (`M` alone on an `xprv` returns its `xpub`). Raises `ValueError` for an invalid extended key

Example:

```Python
from tx_engine import HdWallet, bip44_path, bsv_coin_type, mnemonic_to_seed

mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
hd = HdWallet.from_mnemonic("BSV_Mainnet", mnemonic)
addr = hd.address_at_bip44(bsv_coin_type(), 0, True, 0)
wallet = hd.wallet_at_path(bip44_path(bsv_coin_type(), 0, True, 0))
signed_tx = wallet.sign_tx(0, prev_tx, tx)
```

## HdWatchWallet

Watch-only BIP-32 wallet from an account-level `xpub`. Use relative paths (`M/0/0`) for receive/change indices. Cannot sign transactions.

`HdWatchWallet` class methods:

* `HdWatchWallet.from_xpub(xpub: str) -> HdWatchWallet` - Watch-only wallet from an encoded extended public key (`xpub...`). Raises `ValueError` if the key is invalid under BIP-32

`HdWatchWallet` methods:

* `master_xpub() -> str`
* `address_at(external: bool, index: int) -> str` — relative `M/{change}/{index}`
* `address_at_bip44(external: bool, index: int) -> str`
* `address_at_path(path: str) -> str`
* `derive_xpub(path: str) -> str`
* `scan_addresses(external: bool, gap_limit: int, is_used: callable) -> List[str]` — gap-limit discovery; `is_used(address)` returns whether the address has been seen on-chain

Path helpers for account-level `xpub`:

* `watch_bip32_path(change: int, index: int) -> str`
* `watch_bip44_path(external: bool, index: int) -> str`

`HdWallet.scan_external_addresses(account, gap_limit, is_used)` scans receive addresses for a full HD wallet.


## SPV: TscProof, MerklePath and Beef

These check that transactions are in blocks, against merkle roots or block
headers that the caller must take from headers it trusts, never from whoever
sent the proof. Hashes and txids are hex in the usual reversed byte order.

### TscProof
A TSC merkle proof (BRC-10, with BRC-11's height target), as WhatsOnChain
serves at `/tx/{txid}/proof/tsc`. Only branch proofs are supported.

* `TscProof.from_json(json: str) -> TscProof` - Parse one proof in the JSON form
* `TscProof.from_json_list(json: str) -> List[TscProof]` - Parse a WhatsOnChain response: one proof or a list of them
* `TscProof.from_hex(hex: str) -> TscProof` - Parse the binary form
* `to_json(self) -> str`, `to_hex(self) -> str` - Encode
* `index` - The transaction's position in its block
* `txid` - The proven transaction's txid
* `compute_root(self) -> str` - The merkle root the proof gives
* `verify(self, header: bytes, txid: Optional[str] = None)` - Check the proof against an 80-byte block header: its target must identify the header, and it must give the header's merkle root. Raises `ValueError` if not
* `verify_merkle_root(self, merkle_root: str, txid: Optional[str] = None)` - Check only that the proof gives `merkle_root`

Without `txid`, `verify` and `verify_merkle_root` prove only that the proof's
own transaction is in the block: a proof of any transaction in that block
passes. Give `txid` to prove that transaction.

### MerklePath
A BUMP (BRC-74): the merkle paths of one or more transactions in one block.

* `MerklePath.from_hex(hex: str) -> MerklePath`, `MerklePath.from_json(json: str) -> MerklePath` - Parse, refusing a path whose transactions give different roots
* `to_hex(self) -> str`, `to_json(self) -> str` - Encode
* `block_height` - The height of the block
* `txids(self) -> List[str]` - The transactions flagged as of interest
* `compute_root(self, txid: str) -> str` - The merkle root the path gives for `txid`
* `verify(self, txid: str, merkle_root: str)` - Check that the path gives `merkle_root` for `txid`. Raises `ValueError` if not

### Beef
A BEEF (BRC-62), its version 2 with txid-only entries (BRC-96), or Atomic BEEF (BRC-95).

* `Beef.from_hex(hex: str) -> Beef` - Parse
* `to_hex(self) -> str` - Encode
* `txids(self) -> List[str]` - Its transactions, parents first
* `bumps(self) -> List[MerklePath]` - Its BUMPs
* `atomic_txid` - For Atomic BEEF, the subject's txid, else `None`
* `verify(self, is_valid_root, verify_scripts=True, allow_txid_only=False, network="BSV_Mainnet", tip_height=None, median_time_past=None)` - Verify by SPV. Raises if it does not verify

`is_valid_root(root: str, height: int) -> bool` must answer from headers the
caller trusts. It is asked about every BUMP in the BEEF, whether or not a
transaction uses it; an exception it raises is raised from `verify`. `verify`
checks that:

* the BEEF has at least one transaction;
* each unmined transaction has inputs and spends only outputs of transactions before it, and no two transactions spend the same output;
* each unmined transaction's outputs total no more than what it spends, whatever `verify_scripts` says;
* with `verify_scripts`, its scripts pass in policy mode against its parents' outputs, each parent in the era of its block on `network`;
* it could be mined in the block after `tip_height`: its lock time is final there (a time lock needs `median_time_past`), and any coinbase it spends is 100 blocks deep. This is stricter than the node, which keeps a valid non-final transaction until it is final. With no `tip_height`, the next block is the one after the highest BUMP, and at least the network's Chronicle height;
* a txid-only entry is an error unless `allow_txid_only`;
* for Atomic BEEF, every transaction is an ancestor of the subject.

Nothing in a BEEF shows that an output has not already been spent on the chain.
Reading a BUMP or BEEF can take some 45 times the input's size in memory, so
cap the size of one received from others.

## Interface Factory
The InterfaceFactory is class for creating interfaces to the BSV blockchain (`BlockchainInterface`).

The InterfaceFactory class one method:

* `set_config(self, config: ConfigType) -> BlockchainInterface` - This reads the configuration `interface_type` field and returns the configured `BlockchainInterface`

## Blockchain Interface

The BlockchainInterface class provides an interface to the BSV network.

BlockchainInterface class has the following methods:

* `__init__(self)` - Constructor that takes no parameters
* `set_config(self, config)` - configures the interface based on the provide config
* `get_addr_history(self, address)` - Return the transaction history with this address
* `is_testnet(self) -> bool` - Return true if this interface is connected to BSV Testnet
* `get_utxo(self, address)` - Return the utxo associated with this address
* `get_balance(self, address)` - Return the balance associated with this address
* `get_block_count(self)` - Return the height of the chain
* `get_best_block_hash(self)` - Return the hash of the latest block
* `get_merkle_proof(self, block_hash: str, tx_id: str) -> str` - Given the block hash and tx_id return the merkle proof
* `get_transaction(self, txid: str)` - Return the transaction (as Dictionary) associated with this txid
* `get_raw_transaction(self, txid: str) -> Optional[str]` - Return the transaction (as kexstring) associated with this txid, use cached copy if available.
* `broadcast_tx(self, transaction: str)` - broadcast this tx to the network
* `get_block(self, blockhash: str) -> Dict` - Return the block given the block hash
* `get_block_header(self, blockhash: str) -> Dict` - Returns te block_header for a given block hash

### WoC Interface
The `WoCInterface` is a `BlockchainInterface` that communicates with the WhatsOnChain API. 
Note that if you are using this you will need to install the python library `requests`.

`tx_engine.interface.woc.get_verified_merkle_proof(tx_id: str, merkle_root: str, testnet: bool = True) -> TscProof`
fetches WhatsOnChain's TSC proofs of `tx_id` and returns one that proves `tx_id`
under `merkle_root`, which must come from block headers the caller trusts, not
from WhatsOnChain. It raises `ValueError` if there is no such proof.

### Mock Interface 
The `Mock Interface` is a `BlockchainInterface` that is used for unit testing.

### RPC Interface 
The `RPC Interface` is a `BlockchainInterface` that is used for connecting to the RPC interface of mining nodes.


### SIGHASH Functions

* `sig_hash(tx: Tx, index: int, script_pubkey: Script, satoshi: int, sighash_flags: int)` - Return the transaction digest/hash
* `sig_hash_preimage(tx: Tx, index: int, script_pubkey: Script, satoshi: int, sighash_flags: int)` - Return the transaction data prior to the hash function

For multiple OP_CHECKSIG in script:
* `sig_hash_checksig_index(tx: Tx, index: int, script_pubkey: Script, checksig_index:int, satoshi: int, sighash_flags: int)` - Return the transaction digest/hash
* `sig_hash_preimage_checksig_index(tx: Tx, index: int, script_pubkey: Script, checksig_index: int, satoshi: int, sighash_flags: int)` - Return the transaction data prior to the hash function


Given:
  * `tx` - Spending transaction
  * `index` - Spending input index
  * `script_pubkey` - The lock_script of the output being spent
  * `checksig_index` - The index of the OP_CHECKSIG to be used for the hash (if more than one)
  * `satoshis` - The satoshi amount in the output being spent
  * `sighash_flags` - Sighash flags

Note the sighash flags can be obtained from the `SIGHASH` class which supports the following flags:
``` 
    ALL
    NONE
    SINGLE
    ANYONECANPAY
    FORKID
    ALL_FORKID = ALL | FORKID
    NONE_FORKID = NONE | FORKID
    SINGLE_FORKID = SINGLE | FORKID
    ALL_ANYONECANPAY_FORKID = ALL_FORKID | ANYONECANPAY
    NONE_ANYONECANPAY_FORKID = NONE_FORKID | ANYONECANPAY
    SINGLE_ANYONECANPAY_FORKID = SINGLE_FORKID | ANYONECANPAY
```
For further details see https://wiki.bitcoinsv.io/index.php/SIGHASH_flags

Example usage:
```Python
sig_hash_value = sig_hash(own_tx, 0, script_pubkey, 99904, SIGHASH.ALL_FORKID)
```


## Other Functions
These are public key and address functions that are likely to be used if you don't have the private key and 
are not using the Wallet class.

* `address_to_public_key_hash(address: str) -> bytes` - Given a mainnet or testnet address return the 20-byte hash160 it carries: of the public key for a P2PKH address, or of the script for a P2SH address. Raises `ValueError` for anything else with a valid base58 checksum, such as a WIF private key
* `hash160(data: bytes) -> bytes` - Returns the hash160 of the provided data (usually the public key)
* `p2pkh_script(h160: bytes) -> Script` - Takes the hash160 of the public key and returns the locking script
* `public_key_to_address(public_key: bytes, network: str) -> String` - Given the public key and the network (either `BSV_Mainnet` or `BSV_Testnet`) return the address
