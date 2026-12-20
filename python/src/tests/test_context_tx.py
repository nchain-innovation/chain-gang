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

    def test_evaluate_is_false_when_stopped_early(self):
        # Stopped before any signature is checked, so not a pass, even
        # though what the unlocking script left looks true
        fund, spend = self.spend()
        for limit in (0, 35):
            context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=limit)
            self.assertFalse(context.evaluate(quiet=True))
        # A limit at or past the end runs it all
        context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=1_000)
        self.assertTrue(context.evaluate())

    def test_an_op_return_with_ip_limit_is_the_end(self):
        # OP_1 OP_RETURN ends the locking script; a limit past the OP_RETURN
        # is the end, and validate agrees (#337 review)
        for lock_hex, valid in (("516a", True), ("006a", False)):
            lock = Script(list(bytes.fromhex(lock_hex)))
            fund = Tx(version=1, tx_ins=[], tx_outs=[TxOut(amount=AMOUNT, script_pubkey=lock)])
            spend = Tx(
                version=1,
                tx_ins=[TxIn(display_tx_hash(fund), 0, Script([]))],
                tx_outs=[TxOut(amount=900, script_pubkey=Script([0x51]))],
            )
            self.assertEqual(self.validates(fund, spend), valid)
            for limit in (None, 2, 100):
                context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=limit)
                self.assertEqual(context.evaluate(quiet=True), valid, (lock_hex, limit))
            # At the OP_RETURN, it stops there
            context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=1)
            self.assertFalse(context.evaluate(quiet=True))

    def test_set_ip_limit_0_stops_before_the_locking_script(self):
        # As in the constructor: with a transaction, 0 is a stop, not no limit
        fund, spend = self.spend()
        context = Context(tx=spend, index=0, prev_tx=fund)
        context.set_ip_limit(0)
        self.assertEqual(context.ip_limit, 0)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.get_stack().size(), 2)
        self.assertFalse(context.evaluate(quiet=True))

    def test_ip_limit_can_stop_inside_an_if(self):
        # OP_1 OP_IF OP_1 OP_ENDIF, stopped before the inner OP_1
        lock = Script([0x51, 0x63, 0x51, 0x68])
        fund = Tx(version=1, tx_ins=[], tx_outs=[TxOut(amount=AMOUNT, script_pubkey=lock)])
        spend = Tx(
            version=1,
            tx_ins=[TxIn(display_tx_hash(fund), 0, Script([]))],
            tx_outs=[TxOut(amount=900, script_pubkey=Script([0x51]))],
        )
        context = Context(tx=spend, index=0, prev_tx=fund, ip_limit=2)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.get_stack().size(), 0)
        self.assertTrue(Context(tx=spend, index=0, prev_tx=fund).evaluate())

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
        # Nor can they be set afterwards
        context = Context(tx=spend, index=0, prev_tx=fund)
        with self.assertRaises(ValueError):
            context.set_commands(self.lock)
        with self.assertRaises(ValueError):
            context.set_ip_start(1)
        self.assertTrue(context.evaluate())

    def test_caller_errors_raise(self):
        # A wrong index, prev_tx or ip_limit is the caller's error, so it
        # raises rather than reporting a failed script (brad1121's review of
        # #337). evaluate_core and evaluate both raise
        fund, spend = self.spend()
        cases = {
            "prev_tx is not the spent tx": dict(index=0, prev_tx=spend),
            "index past the inputs": dict(index=1, prev_tx=fund),
            "negative index": dict(index=-1, prev_tx=fund),
            "index not an int": dict(index="0", prev_tx=fund),
            "index a bool": dict(index=False, prev_tx=fund),
            "negative ip_limit": dict(index=0, prev_tx=fund, ip_limit=-1),
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    Context(tx=spend, **kwargs).evaluate_core(quiet=True)
                with self.assertRaises(ValueError):
                    Context(tx=spend, **kwargs).evaluate(quiet=True)
        # An ip_limit too large for the platform is not a script failure
        with self.assertRaises(OverflowError):
            Context(tx=spend, index=0, prev_tx=fund, ip_limit=10**30).evaluate(quiet=True)
        # The input names an output prev_tx does not have
        short = Tx(fund.version, fund.tx_ins, [], fund.locktime)
        bad = spend.copy()
        bad.tx_ins[0].prev_tx = display_tx_hash(short)
        with self.assertRaises(ValueError):
            Context(tx=bad, index=0, prev_tx=short).evaluate(quiet=True)

    def test_a_failing_script_is_still_false(self):
        # A script that fails is False, not an error: a corrupted signature
        fund, spend = self.spend()
        bad = spend.copy()
        sig = bytearray(bad.tx_ins[0].script_sig.get_commands())
        sig[10] ^= 1
        bad.tx_ins[0].script_sig = Script(list(sig))
        context = Context(tx=bad, index=0, prev_tx=fund)
        self.assertFalse(context.evaluate_core(quiet=True))
        self.assertFalse(context.evaluate(quiet=True))


if __name__ == "__main__":
    unittest.main()
