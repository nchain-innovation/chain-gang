""" Context(tx=..., index=..., prev_tx=...): an input's scripts, as Tx.validate runs them (#29)
"""
import unittest

from tx_engine import Context, Script, SIGHASH, Tx, TxIn, TxOut, Wallet, sig_hash

OP_CHECKSIGVERIFY = 0xAD
OP_CHECKSIG = 0xAC
AMOUNT = 1_000


def display_tx_hash(tx: Tx) -> str:
    """Return the display-order txid hex string used by TxIn.prev_tx."""
    return bytes(reversed(bytes(tx.hash()))).hex()


def push(data: bytes) -> bytes:
    assert len(data) <= 75
    return bytes([len(data)]) + data


def first_push(script: Script) -> bytes:
    cmds = bytes(script.get_commands())
    return cmds[1:1 + cmds[0]]


class ContextTxTest(unittest.TestCase):
    """ Two signatures by one key, one ALL|FORKID and one SINGLE|FORKID, in
        `<pk> OP_CHECKSIGVERIFY <pk> OP_CHECKSIG`
    """

    def setUp(self):
        self.wallet = Wallet.from_hexstr("BSV_Testnet", "29" * 32)
        pubkey = bytes.fromhex(self.wallet.get_public_key_as_hexstr())
        self.lock = Script(list(
            push(pubkey) + bytes([OP_CHECKSIGVERIFY]) + push(pubkey) + bytes([OP_CHECKSIG])
        ))

    def spend(self, version: int = 1, extra: bytes = b"") -> tuple[Tx, Tx]:
        """A funding transaction, and one spending it signed for both checks.
        The CHECKSIGVERIFY runs first, so its ALL signature is pushed last."""
        fund = Tx(
            version=1,
            tx_ins=[],
            tx_outs=[TxOut(amount=AMOUNT, script_pubkey=self.lock)],
        )
        spend = Tx(
            version=version,
            tx_ins=[TxIn(display_tx_hash(fund), 0, Script([]))],
            tx_outs=[
                TxOut(amount=600, script_pubkey=Script([0x51])),
                TxOut(amount=300, script_pubkey=Script([0x52])),
            ],
        )
        signatures = {
            flags: first_push(self.wallet.sign_tx_sighash(0, fund, spend, int(flags)).tx_ins[0].script_sig)
            for flags in (SIGHASH.ALL_FORKID, SIGHASH.SINGLE_FORKID)
        }
        # tx_ins returns copies, so the list is changed and set back
        tx_ins = spend.tx_ins
        tx_ins[0].script_sig = Script(list(
            extra + push(signatures[SIGHASH.SINGLE_FORKID]) + push(signatures[SIGHASH.ALL_FORKID])
        ))
        spend.tx_ins = tx_ins
        return fund, spend

    def validates(self, fund: Tx, spend: Tx) -> bool:
        try:
            spend.validate([fund])
            return True
        except ValueError:
            return False

    def agree(self, fund: Tx, spend: Tx) -> bool:
        ours = Context(tx=spend, index=0, prev_tx=fund).evaluate(quiet=True)
        self.assertEqual(ours, self.validates(fund, spend))
        return ours

    def test_mixed_sighash_flags_pass_and_agree_with_validate(self):
        fund, spend = self.spend()
        context = Context(tx=spend, index=0, prev_tx=fund)
        self.assertTrue(context.evaluate())
        self.assertEqual(context.get_stack().size(), 1)
        self.assertTrue(self.agree(fund, spend))

    def test_one_z_cannot_check_both_signatures(self):
        fund, spend = self.spend()
        z = sig_hash(spend, 0, self.lock, AMOUNT, int(SIGHASH.ALL_FORKID))
        joined = Script(list(
            bytes(spend.tx_ins[0].script_sig.get_commands()) + bytes(self.lock.get_commands())
        ))
        self.assertFalse(Context(script=joined, z=z).evaluate(quiet=True))
        # The z for the other signature fails the same way
        z = sig_hash(spend, 0, self.lock, AMOUNT, int(SIGHASH.SINGLE_FORKID))
        self.assertFalse(Context(script=joined, z=z).evaluate(quiet=True))

    def test_an_uncovered_change_fails_as_in_validate(self):
        # ALL covers the second output; SINGLE only the first.
        fund, spend = self.spend()
        self.assertTrue(self.agree(fund, spend))
        tx_outs = spend.tx_outs
        tx_outs[1].amount = 299
        spend.tx_outs = tx_outs
        self.assertFalse(self.agree(fund, spend))

    def test_version_2_relaxes_clean_stack_as_validate_does(self):
        fund, spend = self.spend(version=1, extra=push(b"\x07\x07"))
        self.assertFalse(self.agree(fund, spend))
        fund, spend = self.spend(version=2, extra=push(b"\x07\x07"))
        self.assertTrue(self.agree(fund, spend))

    def test_ip_limit_stops_in_the_locking_script(self):
        fund, spend = self.spend()
        # 0: after the unlocking script, before the locking script
        context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=0)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.get_stack().size(), 2)
        # 35: after <pk> OP_CHECKSIGVERIFY, the SINGLE signature is left
        context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=35)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.get_stack().size(), 1)

    def test_arguments_are_checked(self):
        fund, spend = self.spend()
        with self.assertRaises(ValueError):
            Context(tx=spend, index=0)
        with self.assertRaises(ValueError):
            Context(tx=spend, index=0, prev_tx=fund, z=b"\x00" * 32)
        with self.assertRaises(ValueError):
            Context(tx=spend, index=0, prev_tx=fund, script=self.lock)
        with self.assertRaises(ValueError):
            Context(tx=spend, index=0, prev_tx=fund, ip_start=1).evaluate_core()
        # The wrong previous transaction, or input, is an evaluation failure
        self.assertFalse(Context(tx=spend, index=0, prev_tx=spend).evaluate(quiet=True))
        self.assertFalse(Context(tx=spend, index=1, prev_tx=fund).evaluate(quiet=True))


if __name__ == "__main__":
    unittest.main()
