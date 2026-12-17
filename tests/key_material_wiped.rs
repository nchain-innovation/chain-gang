//! Library-internal heap copies of key material are wiped before they are
//! freed.
//!
//! A global allocator looks for a secret byte string in every block as it is
//! freed, while a case runs. A block freed with the secret still in it is a
//! copy that nothing wiped. That covers the secrets the library hands back on
//! the heap too (an `encode()` or `to_wif()` string, mnemonic words, decoded
//! bytes), which are wiped when the caller drops them. Arrays returned by
//! value (`private_key()`, the seed) and copies the compiler makes on the
//! stack are out of reach of this test; see "Not wiped" in docs/BIP-32.md.

use chain_gang::network::Network;
use chain_gang::wallet::base58_checksum::{decode_base58_checksum, encode_base58_checksum};
use chain_gang::wallet::{
    derive_extended_key, load_wordlist, master_extended_key_from_seed, mnemonic_decode,
    mnemonic_encode, mnemonic_parse, mnemonic_to_seed, mnemonic_to_seed_validated, ExtendedKey,
    HdWallet, Wallet, Wordlist,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

const MAX_SECRET: usize = 64;

/// Forwards to `System`, and while `ARMED` counts freed blocks that hold
/// `SECRET[..SECRET_LEN]`.
struct ScanOnFree;

static ARMED: AtomicBool = AtomicBool::new(false);
static SECRET: [AtomicU8; MAX_SECRET] = [const { AtomicU8::new(0) }; MAX_SECRET];
static SECRET_LEN: AtomicUsize = AtomicUsize::new(0);
static HITS: AtomicUsize = AtomicUsize::new(0);

fn holds_secret(block: &[u8]) -> bool {
    let len = SECRET_LEN.load(Ordering::SeqCst);
    len > 0
        && block.windows(len).any(|w| {
            w.iter()
                .zip(&SECRET)
                .all(|(b, s)| *b == s.load(Ordering::SeqCst))
        })
}

// SAFETY: each method forwards to `System` with the `layout` and `ptr` it was
// given, so `System`'s guarantees carry over. `dealloc` reads the block before
// freeing it: `ptr` is live and valid for `layout.size()` bytes of reads, as
// `GlobalAlloc::dealloc`'s contract requires of the caller. The scan does not
// allocate. `realloc` is the trait's default, which allocates, copies and
// calls `dealloc` on the old block, so a moved block is scanned too.
unsafe impl GlobalAlloc for ScanOnFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `GlobalAlloc::alloc`; the caller's `layout` is passed on
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `GlobalAlloc::alloc_zeroed`
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            // SAFETY: `ptr` was allocated with `layout` and is not yet freed,
            // so it is valid for `layout.size()` bytes; the slice is dropped
            // before the block is freed. Freed blocks may hold any bytes,
            // which a `u8` slice accepts.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if holds_secret(block) {
                HITS.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: as `GlobalAlloc::dealloc`; `ptr` and `layout` are the caller's
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: ScanOnFree = ScanOnFree;

/// Runs `case` with the allocator watching for `secret`, and returns how many
/// freed blocks held it.
fn freed_copies(secret: &[u8], case: impl FnOnce()) -> usize {
    assert!(!secret.is_empty() && secret.len() <= MAX_SECRET);
    for (slot, b) in SECRET.iter().zip(secret) {
        slot.store(*b, Ordering::SeqCst);
    }
    SECRET_LEN.store(secret.len(), Ordering::SeqCst);
    HITS.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    case();
    ARMED.store(false, Ordering::SeqCst);
    HITS.load(Ordering::SeqCst)
}

// One test, so that no other test allocates while a case is armed.
#[test]
fn key_material_is_wiped_before_it_is_freed() {
    // Control: a copy that is freed unwiped is seen.
    let secret = [0xa5u8; 32];
    assert_eq!(
        freed_copies(&secret, || drop(std::hint::black_box(secret.to_vec()))),
        1
    );

    // WIF: the decoded payload and the key bytes taken from it.
    let key: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let mut payload = vec![0x80];
    payload.extend_from_slice(&key);
    payload.push(0x01);
    let wif = encode_base58_checksum(&payload);
    let hits = freed_copies(&key, || {
        let wallet = Wallet::from_wif(&wif).unwrap();
        drop(std::hint::black_box(wallet));
    });
    assert_eq!(hits, 0, "Wallet::from_wif");

    // BIP-39: the entropy, each word, and the passphrase.
    let word_list = load_wordlist(Wordlist::English);
    let entropy: [u8; 16] = [
        0x5a, 0xc3, 0x17, 0x9e, 0x42, 0xb8, 0x6d, 0x01, 0xf4, 0x2b, 0x93, 0x7c, 0xe6, 0x08, 0xd5,
        0x31,
    ];
    let mnemonic = mnemonic_encode(&entropy, &word_list).unwrap().join(" ");
    let passphrase = "a passphrase only this test uses";
    let hits = freed_copies(&entropy, || {
        let hd = HdWallet::from_mnemonic(Network::BSV_Mainnet, &mnemonic, passphrase, &word_list)
            .unwrap();
        drop(std::hint::black_box(hd));
    });
    assert_eq!(hits, 0, "HdWallet::from_mnemonic, entropy");
    let hits = freed_copies(passphrase.as_bytes(), || {
        std::hint::black_box(mnemonic_to_seed(&mnemonic, passphrase));
    });
    assert_eq!(hits, 0, "mnemonic_to_seed, passphrase");
    // The wordlist's own copy of each word is alive throughout, so only a
    // freed copy can match.
    for word in mnemonic.split(' ') {
        let hits = freed_copies(word.as_bytes(), || {
            let seed = mnemonic_to_seed_validated(&mnemonic, passphrase, &word_list).unwrap();
            std::hint::black_box(seed);
        });
        assert_eq!(hits, 0, "mnemonic_to_seed_validated, word {word}");
    }

    // BIP-32: encode, decode, hardened derivation and comparison.
    let master = master_extended_key_from_seed(Network::BSV_Mainnet, &[7u8; 32]).unwrap();
    let master_key: [u8; 32] = master.0[46..].try_into().unwrap();
    let encoded = master.encode();
    let hits = freed_copies(&master_key, || {
        let decoded = ExtendedKey::decode(&encoded).unwrap();
        assert!(decoded == master);
        drop(std::hint::black_box(
            derive_extended_key(&master, "m/0'").unwrap(),
        ));
        drop(std::hint::black_box(master.encode()));
    });
    assert_eq!(hits, 0, "ExtendedKey decode, ==, derive, encode");

    // Secrets handed back to the caller are wiped when the caller drops them.
    // An xprv is 111 characters; its first 64 are enough to spot a copy.
    let hits = freed_copies(&encoded.as_bytes()[..64], || {
        drop(std::hint::black_box(master.encode()));
    });
    assert_eq!(hits, 0, "the xprv string encode() returns");
    let wallet = Wallet::from_wif(&wif).unwrap();
    let hits = freed_copies(wif.as_bytes(), || {
        drop(std::hint::black_box(wallet.to_wif().unwrap()));
    });
    assert_eq!(hits, 0, "the WIF string to_wif() returns");
    let hits = freed_copies(&key, || {
        drop(std::hint::black_box(decode_base58_checksum(&wif).unwrap()));
    });
    assert_eq!(
        hits, 0,
        "the bytes decode_base58_checksum returns for a WIF"
    );
    let hits = freed_copies(&entropy, || {
        let words = mnemonic_parse(&mnemonic);
        drop(std::hint::black_box(
            mnemonic_decode(&words, &word_list).unwrap(),
        ));
    });
    assert_eq!(hits, 0, "the entropy mnemonic_decode returns");
    for word in mnemonic.split(' ') {
        let hits = freed_copies(word.as_bytes(), || {
            drop(std::hint::black_box(
                mnemonic_encode(&entropy, &word_list).unwrap(),
            ));
            drop(std::hint::black_box(mnemonic_parse(&mnemonic)));
        });
        assert_eq!(
            hits, 0,
            "the words mnemonic_encode and mnemonic_parse return: {word}"
        );
    }
}
