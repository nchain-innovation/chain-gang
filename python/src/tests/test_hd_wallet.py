""" HdWallet and BIP-32 Python binding tests
"""
import hashlib
import unicodedata
import unittest

from tx_engine import HdWallet, HdWatchWallet, bip32_path, bip44_path, bsv_coin_type, derive_extended_key, mnemonic_to_seed


ABANDON_MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon about"
)


class HdWalletTest(unittest.TestCase):
    """ HdWallet Python API
    """

    def test_mnemonic_to_seed_vector(self):
        seed = mnemonic_to_seed(ABANDON_MNEMONIC, "")
        self.assertEqual(len(seed), 64)

    def test_mnemonic_to_seed_normalises_nfkd(self):
        # BIP-39: the passphrase (and mnemonic) are NFKD-normalised, so a
        # composed and a decomposed e-acute give the same seed (#283)
        composed = mnemonic_to_seed(ABANDON_MNEMONIC, "\u00e9")
        decomposed = mnemonic_to_seed(ABANDON_MNEMONIC, "e\u0301")
        self.assertEqual(bytes(composed), bytes(decomposed))
        # and it matches the reference computation with the standard library
        expected = hashlib.pbkdf2_hmac(
            "sha512",
            ABANDON_MNEMONIC.encode(),
            ("mnemonic" + unicodedata.normalize("NFKD", "\u00e9")).encode(),
            2048,
        )
        self.assertEqual(bytes(composed), expected)

    def test_from_mnemonic_ignores_whitespace(self):
        single = HdWallet.from_mnemonic("BSV_Mainnet", ABANDON_MNEMONIC)
        messy = HdWallet.from_mnemonic("BSV_Mainnet", "  " + ABANDON_MNEMONIC.replace(" ", "  \t") + "\n")
        self.assertEqual(single.master_xprv(), messy.master_xprv())

    def test_from_mnemonic_rejects_non_bip39_lengths(self):
        for phrase in ["", "abandon", "abandon about"]:
            with self.assertRaises(Exception):
                HdWallet.from_mnemonic("BSV_Mainnet", phrase)

    def test_hd_wallet_from_mnemonic_address(self):
        hd = HdWallet.from_mnemonic("BSV_Mainnet", ABANDON_MNEMONIC)
        addr = hd.address_at_bip44(bsv_coin_type(), 0, True, 0)
        self.assertTrue(len(addr) > 20)

    def test_wallet_at_path_signs(self):
        hd = HdWallet.from_mnemonic("BSV_Mainnet", ABANDON_MNEMONIC)
        wallet = hd.wallet_at_path(bip32_path(0, 0, 0))
        self.assertEqual(wallet.get_network(), "BSV_Mainnet")
        self.assertTrue(wallet.get_address())

    def test_derive_extended_key_matches_hd(self):
        hd = HdWallet.from_mnemonic("BSV_Mainnet", ABANDON_MNEMONIC)
        path = bip44_path(bsv_coin_type(), 0, True, 1)
        xprv = hd.derive_xprv(path)
        self.assertEqual(derive_extended_key(hd.master_xprv(), path), xprv)

    def test_watch_wallet_from_account_xpub(self):
        hd = HdWallet.from_mnemonic("BSV_Mainnet", ABANDON_MNEMONIC)
        account_xpub = hd.derive_xpub("m/0'")
        watch = HdWatchWallet.from_xpub(account_xpub)
        self.assertEqual(
            watch.address_at(True, 0),
            hd.address_at(0, True, 0),
        )
        self.assertEqual(watch.derive_xpub("M/0/0"), hd.derive_xpub(bip32_path(0, 0, 0)))


if __name__ == "__main__":
    unittest.main()
