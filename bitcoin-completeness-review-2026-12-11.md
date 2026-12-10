# chain-gang: Bitcoin completeness review

**Date:** 2026-12-11
**Subject:** `nchain-innovation/chain-gang` at `main` (`4fb62dc`, crate version 0.13.2)
**Reference:** bitcoin-sv node 1.2.2, `develop` branch at `a465ee590` (local checkout `teranode-group/bitcoin-sv-staging`, Chronicle included)
**Reference caveat:** chain-gang's Chronicle docs were validated against released node **v1.2.3** (`6504a3a`). The local reference has tags up to v1.2.2 and the `develop` branch; no v1.2.3 ref was available. The Chronicle-era script findings (S1–S3) and the stream-type finding (P4) could reflect reference drift and should be re-checked against v1.2.3 before fixing.
**Method:** Read-only. Mechanical diffs (opcode table, P2P command list, chain parameters, test vector files) were run directly. Four parallel reviews covered script, transaction/block validation, P2P and keys/wallet, each citing `file:line` on both sides. Every finding marked **✔** below was re-read in the source by hand before inclusion; findings marked **R** are reviewer-reported with citations but not independently re-read; **U** marks items not confirmed. Nothing in the repository was built or run; one finding (P1) was reproduced in a standalone program outside the repository.

---

## 1. How to read this report

chain-gang declares its scope in `README.md` and `docs/README-chain-gang.md`:

- **All chains (BSV, BTC, BCH):** P2P messages (construction and serialization), address encoding and decoding, node connections and basic message handling.
- **BSV only:** transaction signing, script evaluation, BIP-32 HD wallets and mnemonics, Genesis, Chronicle.
- **Known limitation, stated by the project:** "This library should not be used for consensus code because its validation checks are incomplete."

Findings are therefore sorted into three groups:

1. **Wrong vs node:** chain-gang behaves differently from the node for the same input.
2. **Missing within declared scope:** something the README claims, or that the existing API could check with the inputs it already takes, is absent.
3. **Out of scope by design:** full-node machinery (UTXO database, mempool, chain selection) that a library like this is not expected to have.

Severity is relative to what a caller would reasonably rely on: **High** means wrong answers or broken functionality on ordinary inputs; **Medium** means wrong answers on valid but uncommon inputs; **Low** means edge cases, historical heights or API hazards.

---

## 2. Executive summary

The script interpreter is the strongest part of the library: opcode semantics per era, flags, sighash (legacy, BIP143-style FORKID, Chronicle OTDA), number limits and bignum arithmetic match the node closely, with a handful of operand-size divergences. The weakest parts are block validation (several context-free consensus checks absent or wrong), the P2P read path (a likely stream-desync on large payloads, plus size caps that disconnect valid peers), and BIP39 handling for non-English wordlists.

Top issues, in priority order:

| # | Area | Issue | Severity | Status |
|---|---|---|---|---|
| 1 | P2P | Large payloads arriving in more than one read are lost on retry, desyncing the stream and disconnecting the peer | High | ✔ reproduced |
| 2 | Tx | Duplicate inputs accepted; the same outpoint's value is counted twice | High | ✔ |
| 3 | Tx | Output sum can overflow `i64` in release builds and wrap negative, passing all value checks | High | ✔ |
| 4 | Wallet | BIP39 lookup uses `binary_search` on unsorted wordlists: roughly 2042/2048 Chinese, 586 Japanese, 418 Spanish, 414 French words cannot be found | High | ✔ measured (approx.) |
| 5 | Wallet | WIF compression flag discarded; uncompressed WIF yields the wrong address | High | ✔ |
| 6 | P2P | 32 MiB payload cap exempts only `block`; valid large `tx`, `cmpctblock`, `blocktxn` disconnect the peer | High | ✔ |
| 7 | Block | Coinbase may appear at any position, not only `vtx[0]` | Medium | ✔ |
| 8 | Block | CVE-2012-2459 merkle mutation (duplicated tail transactions) not detected | Medium | ✔ |
| 9 | Block | nBits sign bit not masked; negative targets read as easy targets | Medium | ✔ |
| 10 | P2P | No `extmsg`; blocks over 4 GB cannot be received, and sends over 4 GB corrupt the header | Medium | ✔ |
| 11 | Script | Post-Genesis `OP_LSHIFT`/`OP_RSHIFT`/`OP_PICK`/`OP_ROLL`/`OP_SPLIT` still cap operands at 4 bytes | Medium | ✔ |
| 12 | Script | Post-Genesis `OP_NUM2BIN` size capped at the script-number limit instead of `INT32_MAX` | Medium | ✔ |

---

## 3. Transaction and block validation

Files: `src/messages/tx.rs`, `block.rs`, `block_header.rs`, `merkle_block.rs`.

### 3.1 Wrong vs node

**T1. Duplicate inputs accepted. High. ✔**
`tx.rs:286-306` sums inputs without de-duplicating outpoints. Node: `validation.cpp:623-635` (`bad-txns-inputs-duplicate`). Two inputs spending the same 10-satoshi outpoint can fund a 20-satoshi output; this passes `Tx::validate` and `Block::validate`. `Block::inputs()` (`block.rs:25-39`) would catch double spends across a block but has no callers. Node vector `tx_invalid.json` "Duplicate inputs" would be accepted.

**T2. Output sum overflow. High in release builds. ✔**
`tx.rs:259-267` adds each output to a plain `i64` and range-checks only the total. `Cargo.toml` sets no `overflow-checks`, so `[i64::MAX, i64::MAX]` wraps to -2 in release and passes both `> MAX_SATOSHIS` and `total_in < total_out`. Debug builds panic instead. Node: per-output `MoneyRange` after every add (`validation.cpp:540-555`). The same pattern applies to `total_in` (`tx.rs:284-296`).

**T3. Coinbase position not enforced. Medium. ✔**
`block.rs:138-168` counts coinbases but accepts one at any index. Node: `vtx[0]` must be coinbase (`CheckCoinbase`, `validation.cpp:5819`; `bad-cb-missing` at 577-579) and no other transaction may be (`bad-tx-coinbase`, 600-602). Block `[tx, coinbase]` is accepted.

**T4. CVE-2012-2459 not detected. Medium. ✔**
`block.rs:174-197` computes the merkle root without the mutation flag. Node: `consensus/merkle.cpp:97`, rejected as `bad-txns-duplicate` (`validation.cpp:5776`). `[cb, a, b, b]` has the same root as `[cb, a, b]` and is accepted.

**T5. nBits sign bit ignored. Medium. ✔**
`block_header.rs:72-83` copies all three mantissa bytes. Node masks with `0x007fffff` and rejects negative targets (`arith_uint256.cpp:187,195`; `pow.cpp:159`). `0x1d80ffff` is accepted as a target ~128× easier than `0x1d00ffff`.

**T6. Timestamp equal to median-time-past accepted. Medium. ✔**
`block_header.rs:56` rejects only `timestamp < median`. Node rejects `<=` (`validation.cpp:5945-5946`). The median computation itself matches.

**T7. Regtest and STN apply Genesis rules from height 0. Low-Medium. R**
`block.rs:126-134`. Node defaults: regtest 10000, STN 100 (`chainparams.cpp:19-21`). A regtest block at height 500 with a P2SH output fails in chain-gang ("P2SH sunsetted", `tx.rs:434`) but is valid on the node. Chronicle regtest height (15000, `chronicle.rs:63`) is set correctly, so the two are inconsistent.

**T8. FORKID required one block early. Low (historical). R**
`block.rs:110-113` tests the block's own height `>= 478558`; the node tests the previous block's height against `uahfHeight` (`validation.cpp:3472`; `verify_script_flags.cpp:55-58`), so FORKID starts at 478559. Same off-by-one on testnet.

**T9. BIP16 enforced at every pre-Genesis height. Low (historical). R**
`tx.rs:401`. Node enforces P2SH only from `p2shHeight` 173805 (`verify_script_flags.cpp:38-39`).

**T10. Merkle tree depth computed with `f32`. Low. R / U**
`merkle_block.rs:36` uses `(n as f32).log(2.).ceil()`. Node uses an integer loop (`merkleblock.cpp:237-240`). For n = 16,777,217, `f32` rounds to 2²⁴ and the depth is 24 instead of 25.

**T11. API hazard: PoW is checked against a caller-supplied hash. Low. ✔**
`BlockHeader::validate(hash, …)` (`block_header.rs:46-66`) never computes `self.hash()`; a caller can pass any hash.

### 3.2 Missing within declared scope

Checkable with inputs `Block::validate` already takes (height, network, UTXO map, header):

- **Header PoW is never called from `Block::validate`.** Node runs `CheckBlockHeader` inside `CheckBlock` (`validation.cpp:5759`).
- **No coinbase checks:** scriptSig length 2..100 (`validation.cpp:587-589`), BIP34 height prefix (`6079-6093`), coinbase value ≤ subsidy + fees (`3656-3661`; fees are computable from the UTXO map).
- **No transaction size limits:** consensus 1 MB pre-Genesis / 1 GB post-Genesis (`consensus.h`), policy 99,999 bytes / 10 MB (`policy.h:68,70`). No hits for `max_tx_size|MAX_TX|oversize` in `src/`.
- **No sigop counting** (pre-Genesis consensus 20,000 per MB, `consensus.h:47`; `validation.cpp:558-566, 5836-5856`). No hits for `sigop` in `src/`.
- **No `IsFinalTx`** (`validation.cpp:227-247`). Height-based locks and pre-CSV time locks are checkable today; `block.rs:56-58` defers this to the caller with no helper provided.
- **Cross-transaction double spends within a block:** `Block::inputs()` exists but is unused.

Needs inputs the API does not take:

- powLimit per network and difficulty adjustment (the BSV DAA, `pow.cpp:95-116, 256`). There is no network-aware PoW check at all, so `0x207fffff` headers pass on mainnet. **This makes forged SPV header chains trivial** for any caller relying on `BlockHeader::validate`.
- Header version rules (`validation.cpp:5957-5964`), block size (node config dependent), BIP68 relative locks (enforced CSVHeight → Genesis only; historical).

**Merkle proofs:** no TSC merkle proof (`merkleproof.h:22`) and no BUMP/BEEF. The Python WhatsOnChain helper fetches `/proof/tsc` but verifies nothing. For a library aimed at SPV-style use this is the largest functional gap in this area.

**Policy:** no `IsStandardTx` (`script/standard.cpp:427`) and no dust check (`policy.h:112`). Script policy flags are applied.

---

## 4. Script interpreter and sighash

Files: `src/script/**`, `src/transaction/sighash.rs`, `src/chronicle.rs`.

### 4.1 Wrong vs node

**S1. Post-Genesis shift/pick/roll/split operands capped at 4 bytes. Medium, consensus. ✔**
`eval.rs:275, 285, 374, 514, 524` use `pop_num_for_eval` (`rules.rs:154`), which errors above 4 bytes (`stack.rs:104-107`). Node reads these with `params.MaxScriptNumLength()` (`interpreter.cpp:1015, 1129, 1163, 1717`). Example, any post-Genesis UTXO: `<ff> <0000000001> OP_LSHIFT <00> OP_EQUAL` — shift count 2³², node zero-fills and passes, chain-gang errors. For PICK/ROLL/SPLIT the difference shows only for non-minimal operands (v2 transactions under Chronicle, or `CONSENSUS_ONLY`).

**S2. Post-Genesis `OP_NUM2BIN` size capped at the script-number limit. Medium. ✔**
`eval.rs:750-767` (the code comment acknowledges it). Node allows up to `INT32_MAX`, bounded only by stack memory (`interpreter.cpp:1748-1753`). Example on a post-Genesis, pre-Chronicle UTXO: `OP_0 <b1710b> OP_NUM2BIN OP_DROP OP_1` (size 750,001) — node accepts, chain-gang rejects.

**S3. 9-byte operands to `OP_SUBSTR`/`OP_LEFT`/`OP_RIGHT`. Medium, post-Chronicle outputs only. R**
Node reads these operands as `int64` (`interpreter.cpp:622, 655, 680`); a 9-byte value drops its top byte (`int_serialization.h:81`). chain-gang clamps to `i32::MAX` (`eval.rs:423-436`). Example: `<6162> <010000000000000001> OP_LEFT <61> OP_EQUAL` — node reads 1 and passes, chain-gang fails. Arguably a node quirk, but it is consensus behaviour. Operands of 10+ bytes hit undefined behaviour in the node (U).

**S4. Era gate skipped with the default checker. Low, API level. R**
`eval.rs:90` gates pre-Chronicle opcode meaning on `utxo_after_chronicle() == Some(false)`; the default checker returns `None` (`checker.rs:120-122`). With `PREGENESIS_RULES` via the public `eval`, `OP_1 OP_2MUL` passes where the node returns `DISABLED_OPCODE`. `Tx::validate` always supplies `Some`, so transaction validation is unaffected.

**S5. NULLFAIL and LOW_S skipped for version-less checkers. Low, API level. R**
`ZChecker`/`TransactionlessChecker` make `tx_enforces_malleability_rules` false (`rules.rs:133-138`). Node treats both flags as mandatory (`standard.h:55-68`).

### 4.2 Missing within declared scope

- **Sigop counting** (see §3.2). Only matters for pre-Genesis rules; post-Genesis policy is `UINT32_MAX`.
- **Post-Genesis stack memory limit:** node 100 MB policy (`policy.h:153`), enforced in `limitedstack.cpp:204`. chain-gang only has the pre-Genesis 1,000-item count (`eval.rs:997`).
- **Post-Genesis 500 kB script-size policy** (`policy.h:93`). Only the pre-Genesis 10,000-byte limit exists (`interpreter/mod.rs:34`).

### 4.3 Deliberate deviations (documented)

- No default 10 kB number-length policy; the consensus limit is used unless the caller passes one (`docs/Chronicle.md:28`).
- A configured number policy is capped at the consensus limit (`rules.rs:26-35`, commit `fa35305`).
- No historical height gating for P2SH/DERSIG/CLTV/CSV.
- `Tx::validate` assumes Chronicle is active and post-Genesis outputs are post-Chronicle (`tx.rs:359-361`).

---

## 5. P2P protocol

Files: `src/messages/**`, `src/peer/**`, `src/network/**`, `src/util/bounded_read.rs`.

### 5.1 Wrong vs node

**P1. Large payloads desync the stream. High. ✔ reproduced.**
Since `f753e68` (2026-09-16, "never size an allocation from a declared length"), `MessageHeader::payload` reads via `read_exact_vec` → `reader.take(len).read_to_end(...)` (`bounded_read.rs:45`). `read_to_end` issues many small `read` calls. The peer loop wraps the socket in `AtomicReader` (`peer.rs:336`), which is designed for a single all-or-nothing read: on a short read it keeps only *that call's* bytes and returns `TimedOut` (`atomic_reader.rs:45-49`). Bytes returned by earlier successful calls sit in `read_exact_vec`'s local `Vec`, which is dropped with the error. On retry (`Message::read_partial`, `peer.rs:340`) the payload starts mid-stream, the checksum fails, and the peer disconnects. Any payload that does not arrive in one TCP read is exposed — in practice, blocks. `tests/regtest_p2p.rs` only exchanges small messages, so the tests would not catch this. **Reproduced:** a standalone program using the repository's `AtomicReader` verbatim and the same `take(len).read_to_end` read, fed a 100,000-byte payload in two installments, lost data for every split point tested (1,000 / 50,000 / 99,999 bytes) and never recovered the payload across five retries; only a split inside the first 32-byte probe read (10 bytes) survived. Repro source: `/tmp/claude-1000/s/085227631063/scratchpad/p1/main.rs` (scratch location, not durable).

**P2. Payload size cap applies to the wrong commands. High. ✔**
`MAX_PAYLOAD_SIZE` is 32 MiB (`message.rs:35`) and only `block` is exempt (`message_header.rs:48`). Node treats `cmpctblock`, `blocktxn` and `hdrsen` as block-like with no practical cap, and allows `tx`/`datareftx` up to 1 GB (`protocol.cpp:55-74, 88-97`). A valid transaction or compact block over 32 MiB returns `BadData` and the peer disconnects (`peer.rs:381`).

**P3. `reject` parsing. Medium. ✔**
`reject.rs:70-73` always reads a 32-byte hash when the message is `tx` or `block`. The node's parse-failure reject omits it (`net_processing.cpp:5048-5052`), so the read hits EOF and the peer disconnects.

**P4. `createstrm`/`streamack`. Medium. ✔ (stream type) / R (policy string)**
`MAX_SUPPORTED_STREAM_TYPE = 4` (`createstrm.rs:13`); node has `DATA4 = 5` (`net/stream.h`), so valid DATA4 streams are rejected. An empty policy string is not written (`createstrm.rs:77-80`) but the node always reads it (`net_processing.cpp:1540-1546`), causing `REJECT_STREAM_SETUP`.

**P5. `Peer::sendcmpct()` always false against BSV. Low-Medium. R**
Requires `enable == 1 && version == 1` (`send_cmpct.rs:21-22`, `peer.rs:475-478`); the node sends `announce = false, version = 1` (`net_processing.cpp:1961-1970`) while supporting v1.

**P6. BIP152 indexes documented as absolute but differential on the wire. Low-Medium. R**
`cmpctblock.rs:16-17`, `getblocktxn.rs:15-16` vs `blockencodings.h:65-73, 124-125`. No encode/decode helper; a caller passing absolute indexes requests the wrong transactions.

**P7. Protoconf forward compatibility. Low. R**
`protoconf.rs:35-38` rejects `numberOfFields` other than 1 or 2 and disconnects; the node accepts ≥ 1 and ignores extras. No impact today. The 650-byte policy-string limit is not applied.

**P8. Stricter than the node. Low. R**
Bad checksum disconnects (node drops the message and continues); `relay` byte in `version` is mandatory (optional in node); `var_int` accepts non-canonical encodings (node rejects).

**P9. `BloomFilter` internal serialization. Low. R**
`bloom_filter.rs:126-142` uses a `u64` hash-function count and no flags vs `u32` + `nFlags` in the node. Only tests use it; the `filterload` wire format is correct.

### 5.2 Missing within declared scope

- **BSV commands absent (✔ by grep):** `extmsg`, `gethdrsen`, `hdrsen`, `sendhdrsen`, `dsdetected`, `revokemid`, `authresp`, `datareftx`. Unknown commands arrive as `Message::Other` and are not fatal.
- **`extmsg` / protocol 70016 (✔):** chain-gang advertises `PROTOCOL_VERSION = 70015` (`version.rs:11`; node `version.h:11` is 70016). The node's only use of 70016 is extended payloads; it silently drops messages over 4 GB to an older peer (`net.cpp:3211-3220`) with no `notfound`, so a `getdata` for such a block hangs. On send, `message.rs:613` truncates the size with `as u32`, corrupting the header.
- **Protoconf never sent or applied:** no hits for `Protoconf` in `src/peer` or `src/network`. The node therefore assumes a 1 MiB limit for chain-gang, and chain-gang never checks sends against the peer's advertised limit.
- **BIP152 short IDs:** no SipHash anywhere; compact blocks parse but cannot be reconstructed.
- **Inv/service constants:** `MSG_DATAREF_TX = 5` and `MSG_TYPE_MASK` absent (`inv_vect.rs:9-17`); only `NODE_NONE`, `NODE_NETWORK`, `NODE_BITCOIN_CASH` defined. Sending `filterload` to a node without `NODE_BLOOM` earns ban score 100.
- **Reject codes** `0x13, 0x44, 0x45, 0x60, 0x70` not named (they still parse as raw `u8`).
- **`authch`/`authresp`:** parsed but never answered.
- **Association ID** not validated; `Peer` cannot open additional streams (`createstrm` must precede `version`, but `Peer` sends `version` first).
- **Defaults:** `relay` defaults to false (`version.rs:50`), so the node sends no tx invs to a default peer. User agent `/Bitcoin SV:1.0.10/` (`network.rs:132`) is obsolete. The BCH user agent (`network.rs:134`) matches the node's ban patterns, and BSV/BCH mainnet share the same magic.

### 5.3 BTC and BCH claims

- **BTC:** no BIP144 segwit serialization (no hits for `witness|segwit|marker` in P2P code). `tx.rs:459` reads the input count directly, so a `0x00` marker parses as zero inputs. Following a modern BTC peer is not possible. Bitcoin Core source was not available locally (U for handshake details).
- **BCH:** magic and protocol version match bitcoin-abc as of 2019; anything later (BCHN, testnet4, CashTokens, DSProof) was not checked (U).

---

## 6. Keys, signing, wallets and addresses

Files: `src/wallet/**`, `src/address/**`, `src/transaction/p2pkh.rs`, `src/transaction/mod.rs`.

### 6.1 Wrong

**K1. BIP39 lookup broken for five wordlists. High. ✔ measured**
`mnemonic.rs:118` uses `binary_search`, but the wordlists are loaded in file order (`load_wordlist_internal`, `mnemonic.rs:88-91`, no sort) and are not in byte order. Replaying a standard binary search (Python `bisect`) over each list gives the counts below; Rust's probe sequence differs slightly, so treat them as approximate:

| Wordlist | Words that cannot be found (of 2048) |
|---|---|
| chinese_simplified | 2042 |
| chinese_traditional | 2044 |
| japanese | 586 |
| spanish | 418 |
| french | 414 |
| english, korean, italian | 0 |

Valid mnemonics in those languages fail with "Bad word".

**K2. No NFKD normalization. High for non-English, non-ASCII passphrases. R**
`mnemonic_to_seed` (`mnemonic.rs:26-36`) hashes raw bytes of mnemonic and passphrase; BIP39 requires NFKD. Spanish words are stored decomposed, so composed input fails lookup; Japanese mnemonics and any non-ASCII passphrase produce the wrong seed. No normalization dependency in `Cargo.toml`.

**K3. WIF compression flag discarded. High. ✔**
`wallet.rs:47-53` parses the flag and throws it away; `public_key_serialize` (`wallet.rs:199-204`) always returns the compressed key, and address, locking and unlocking scripts derive from it. Node honours the flag (`base58.cpp:266-271`, `key.cpp:190`). An uncompressed WIF yields a different address than its owner's, and the library cannot sign for those coins. `tests/base58_vectors.rs:90-104` never reads `isCompressed`.

**K4. WIF payload length not validated. Medium. R**
No check for 33 bytes, or 34 bytes ending in `0x01` (node `base58.cpp:274-279`). Compression is inferred from string length (`wif.len() == 52`).

**K5. Mnemonic word count and entropy size not validated. Medium. R**
For 1–2 words the checksum length is 0, so any input passes; the test at `mnemonic.rs:180` asserts an empty mnemonic is accepted. `mnemonic_to_seed_validated` validates split words but hashes the raw string, so irregular whitespace validates yet yields a different seed.

**K6. P2PKH unlock check rejects valid signatures. Medium. ✔**
`p2pkh.rs:38-40` requires a 71–73-byte signature push; node allows 9–73 (`interpreter.cpp:193-194`). Short valid low-S signatures (~1 in 128) fail `check_unlock_script` and `extract_pubkey`.

**K7. BIP32 private-key range check incorrect. Low (probability ~2⁻¹²⁷). R**
`extended_key.rs:587-592` never returns false when the first differing byte exceeds the curve order's, and wrongly rejects IL = 0. A zero child private key is not rejected (`342-345`); BIP32 says skip to the next index.

**K8. `derive_extended_key(xprv, "M")` returns the xprv unchanged, while `"M/1"` returns an xpub. Low. R**

### 6.2 Missing within declared scope

- **`ExtendedKey::decode` checks only length and checksum** (`extended_key.rs:451-472`): no version-byte, `0x00` prefix, private-key range, or public-key validity checks. BIP32 test vector 5 lists all of these as invalid.
- **Address encoding for all chains** (README claim): no bech32/bech32m for BTC, no cashaddr for BCH. BCH gets legacy base58 only.
- **STN rejected** by `public_key_to_address` (`wallet.rs:66-75`) and the Python `wif_prefix`, although the network module defines its prefixes.
- **No WIF encoder in the Rust API** (only in the Python binding, compressed-only).
- **Secret hygiene:** no `zeroize`; `ExtendedKey` is `Copy` and its `Debug` prints the xprv (`extended_key.rs:488-492`); `HdWallet` derives `Debug` and so prints the master xprv; Base58Check errors echo the input, which on the WIF path is the private key.
- `public_key_to_address` checks only key length, not validity.
- `ExtendedKey::network()` maps every network to BSV mainnet or testnet.

---

## 7. Mechanical checks (all ✔)

| Check | Result |
|---|---|
| Opcode table | 114 of the node's 116 opcode names present with matching values. Missing: `OP_SMALLINTEGER` (0xfa) and `OP_PUBKEYS` (0xfb), which are template-matching pseudo-opcodes used by the node's solver, not script opcodes. No consensus impact |
| P2P commands | 8 BSV commands missing (see §5.2); everything else present |
| Chain parameters | Magic, ports, genesis blocks, address/WIF/xpub prefixes match the node for BSV mainnet, testnet, STN, regtest |
| Protocol version | 70015 vs node 70016 |
| Node test vectors | `script_tests.json`, `sighash.json`, `base58_*.json` used; **`tx_valid.json` and `tx_invalid.json` not used** |
| Ignored tests | Two regtest P2P tests in `tests/regtest_p2p.rs`, which need a live node; the third ignored item in `cargo test` output is a `rust,ignore` doc example |

---

## 8. Verified as matching the node

- **Script flags:** P2SH (pre-Genesis UTXOs only; post-Genesis template outputs treated as plain scripts and creation rejected), STRICTENC, FORKID, DERSIG, LOW_S, NULLFAIL, NULLDUMMY, MINIMALDATA, CLEANSTACK, SIGPUSHONLY, DISCOURAGE_UPGRADABLE_NOPS, GENESIS, UTXO_AFTER_GENESIS, CHRONICLE, UTXO_AFTER_CHRONICLE.
- **Opcodes per era:** disabled and restored opcodes, OP_VER/VERIF/VERNOTIF in executed and skipped branches, OP_RETURN semantics, the single-ELSE rule after Genesis, CLTV/CSV as NOPs after Genesis, NOP1/9/10.
- **Limits:** pre-Genesis 520-byte push, 10,000-byte script, 500 ops, 1,000 stack items, 20 multisig keys; number length 750,000 bytes post-Genesis and 32,000,000 post-Chronicle.
- **Bignum:** truncating division, modulo sign, negative zero, minimal encoding, NUM2BIN/BIN2NUM, LSHIFTNUM/RSHIFTNUM.
- **CHECKMULTISIG:** ordering, early exit, dummy element, NULLFAIL on signatures.
- **Sighash:** legacy including the SIGHASH_SINGLE bug, BIP143-style FORKID, Chronicle OTDA selection, OP_CODESEPARATOR handling, FindAndDelete, caching.
- **Transactions:** empty inputs/outputs, negative outputs, `MAX_MONEY`, null prevouts, coinbase definition, inputs ≥ outputs, P2SH output ban after Genesis, Genesis and Chronicle activation heights.
- **Merkle:** odd-row duplication in the root; BIP37 partial merkle tree traversal.
- **P2P wire formats:** header layout, `version` field order, `protoconf`, `streamack`, `authch`, inv types 1–4, addr cap 1000, `filterload` limits and murmur3 seed, `filteradd` 520-byte limit.
- **Keys:** xpub/xprv/tpub/tprv versions; BIP32 serialization, derivation and test vectors 1–3; Base58Check; BIP39 PBKDF2 parameters and English vectors; low-S, DER and sighash byte on signing; FORKID 0x40 and Chronicle 0x20 constants.

---

## 9. Not reviewed

This review covered the Bitcoin protocol surface. The following were **not** reviewed:

- `src/interface/**` (WhatsOnChain, RPC, UaaS, test interface)
- `src/python/**` and the `python/` package, except where cited above
- `tools/` and `scripts/`
- BTC and BCH chain parameters beyond magic bytes and genesis blocks (BTC activation heights, BCH upgrades after 2019)
- DNS seed lists (not compared with the node's `vSeeds`)
- Edge cases of `remove_sig` beyond push encoding

---

## 10. Out of scope by design

UTXO database and spentness, coinbase maturity, frozen TXOs, mempool and non-final pool, chain selection and checkpoints, adjusted-time future limit, MTP for post-CSV time locks, block size (node-config dependent).

---

## 11. Recommended order of work

1. **P1** (payload desync): add a two-installment payload regression test, then restore a single-read payload path (bounded by a sane cap) or make `AtomicReader` retain bytes across the `read_to_end` calls.
2. **T1, T2** (duplicate inputs, overflow): small, local fixes in `Tx::validate`; add `checked_add` and a `HashSet` of outpoints.
3. **K1, K3** (BIP39 lookup, WIF compression): replace `binary_search` with a `HashMap` or linear search; carry the compression flag through `Wallet`.
4. **P2** (size caps): mirror the node's per-command limits.
5. **T3–T6** (block checks): coinbase position, merkle mutation, nBits sign, MTP `<=`; then call header validation from `Block::validate`.
6. **Wire in `tx_valid.json` / `tx_invalid.json`** — this would have caught T1.
7. **S1, S2** (operand sizes after Genesis).
8. Decide whether the README's "all chains" claims for addresses and P2P should be narrowed, or whether BIP144/bech32/cashaddr support is wanted.
9. Secret hygiene (`Debug` impls, `zeroize`).
