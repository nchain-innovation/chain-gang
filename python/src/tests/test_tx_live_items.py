""" Tx.tx_ins and Tx.tx_outs hold the TxIn and TxOut objects themselves, so
    editing one edits the transaction
"""
import gc
import unittest

from tx_engine import Script, Tx, TxIn, TxOut

PREV = "d1c789a9c60383bf715f3f6ad9d14b91fe55f3deb369fe5d9280cb1a01793f81"


def make_tx() -> Tx:
    return Tx(
        version=1,
        tx_ins=[TxIn(PREV, 0, Script([0x51])), TxIn(PREV, 1, Script([0x52]))],
        tx_outs=[TxOut(amount=600, script_pubkey=Script([0x51]))],
    )


class LiveItemsTest(unittest.TestCase):

    def test_editing_an_input_edits_the_tx(self):
        tx = make_tx()
        before = tx.id()
        tx.tx_ins[0].script_sig = Script([0x53])
        tx.tx_ins[1].sequence = 7
        self.assertEqual(tx.tx_ins[0].script_sig, Script([0x53]))
        self.assertEqual(tx.tx_ins[1].sequence, 7)
        self.assertNotEqual(tx.id(), before)
        self.assertEqual(Tx.parse(tx.serialize()), tx)

    def test_editing_an_output_edits_the_tx(self):
        tx = make_tx()
        before = tx.id()
        tx.tx_outs[0].amount = 5
        tx.tx_outs[0].script_pubkey = Script([0x52])
        self.assertEqual(tx.tx_outs[0].amount, 5)
        self.assertEqual(tx.tx_outs[0].script_pubkey, Script([0x52]))
        self.assertNotEqual(tx.id(), before)

    def test_items_are_the_objects_given(self):
        txin = TxIn(PREV, 0, Script([]))
        txout = TxOut(amount=1, script_pubkey=Script([]))
        tx = Tx(version=1, tx_ins=[txin], tx_outs=[txout])
        self.assertIs(tx.tx_ins[0], txin)
        self.assertIs(tx.tx_outs[0], txout)
        txin.sequence = 3
        self.assertEqual(tx.tx_ins[0].sequence, 3)
        added = TxIn(PREV, 2, Script([]))
        tx.add_tx_in(added)
        self.assertIs(tx.tx_ins[1], added)
        added_out = TxOut(amount=2, script_pubkey=Script([]))
        tx.add_tx_out(added_out)
        self.assertIs(tx.tx_outs[1], added_out)
        added_out.amount = 3
        self.assertEqual(tx.tx_outs[1].amount, 3)

    def test_assigning_a_list_replaces_the_items(self):
        tx = make_tx()
        txin = TxIn(PREV, 5, Script([]))
        tx.tx_ins = [txin]
        self.assertEqual(len(tx.tx_ins), 1)
        self.assertIs(tx.tx_ins[0], txin)
        txout = TxOut(amount=7, script_pubkey=Script([]))
        tx.tx_outs = [txout]
        self.assertEqual(len(tx.tx_outs), 1)
        self.assertIs(tx.tx_outs[0], txout)

    def test_changing_the_sequence_itself_raises(self):
        # A list would take these and change nothing; a tuple refuses them
        tx = make_tx()
        txin = TxIn(PREV, 5, Script([]))
        self.assertIsInstance(tx.tx_ins, tuple)
        self.assertIsInstance(tx.tx_outs, tuple)
        with self.assertRaises(AttributeError):
            tx.tx_ins.append(txin)
        with self.assertRaises(AttributeError):
            tx.tx_outs.pop()
        with self.assertRaises(TypeError):
            tx.tx_ins[0] = txin
        with self.assertRaises(TypeError):
            del tx.tx_outs[0]
        self.assertEqual(len(tx.tx_ins), 2)
        self.assertEqual(len(tx.tx_outs), 1)
        # Assigning a new sequence works, tuple or list
        tx.tx_ins = tx.tx_ins + (txin,)
        self.assertIs(tx.tx_ins[2], txin)

    def test_read_change_assign_needs_a_list(self):
        # The pattern that worked when the getter returned a list of copies
        # now raises at the change; making a list first is the replacement
        # (#338 review)
        tx = make_tx()
        new = TxIn(PREV, 9, Script([]))
        ins = tx.tx_ins
        with self.assertRaises(TypeError):
            ins[0] = new
        with self.assertRaises(AttributeError):
            ins.insert(0, new)
        self.assertEqual(tx.tx_ins[0].prev_index, 0)
        # As the docs give it
        ins = list(tx.tx_ins)
        ins[0] = new
        del ins[1]
        tx.tx_ins = ins
        self.assertEqual(len(tx.tx_ins), 1)
        self.assertIs(tx.tx_ins[0], new)
        outs = list(tx.tx_outs)
        outs.pop()
        tx.tx_outs = outs
        self.assertEqual(tx.tx_outs, ())
        # A list compares unequal to the tuple
        self.assertNotEqual(tx.tx_ins, [new])
        self.assertEqual(list(tx.tx_ins), [new])

    def test_adding_a_list_raises(self):
        # Two more idioms that worked on the lists of 0.15.0 (#338 review)
        tx = make_tx()
        txin = TxIn(PREV, 5, Script([]))
        with self.assertRaises(TypeError):
            tx.tx_ins += [txin]
        with self.assertRaises(TypeError):
            tx.tx_ins + [txin]
        self.assertEqual(len(tx.tx_ins), 2)
        self.assertNotEqual(Tx(1, [], []).tx_ins, [])
        self.assertFalse(Tx(1, [], []).tx_ins)
        # The replacements the docs give
        tx.tx_ins = list(tx.tx_ins) + [txin]
        self.assertIs(tx.tx_ins[2], txin)
        other = TxIn(PREV, 6, Script([]))
        tx.tx_ins += (other,)
        self.assertIs(tx.tx_ins[3], other)

    def test_copy_is_deep(self):
        tx = make_tx()
        copy = tx.copy()
        self.assertEqual(copy, tx)
        self.assertIsNot(copy.tx_ins[0], tx.tx_ins[0])
        copy.tx_ins[0].sequence = 1
        copy.tx_outs[0].amount = 1
        self.assertEqual(tx.tx_ins[0].sequence, 0xFFFFFFFF)
        self.assertEqual(tx.tx_outs[0].amount, 600)
        self.assertNotEqual(copy, tx)

    def test_equality_is_by_value(self):
        self.assertEqual(make_tx(), make_tx())
        other = make_tx()
        other.tx_ins[1].prev_index = 9
        self.assertNotEqual(make_tx(), other)

    def test_repr_separates_equal_inputs(self):
        txin = TxIn(PREV, 0, Script([]))
        tx = Tx(version=1, tx_ins=[txin, TxIn(PREV, 0, Script([]))], tx_outs=[])
        self.assertIn("}, PyTxIn {", repr(tx))

    def test_the_collector_sees_the_items(self):
        tx = make_tx()
        referents = gc.get_referents(tx)
        self.assertTrue(any(r is tx.tx_ins[0] for r in referents))
        self.assertTrue(any(r is tx.tx_outs[0] for r in referents))

    def test_the_collector_sees_the_scripts(self):
        txin = TxIn(PREV, 0, Script([0x51]))
        txout = TxOut(amount=1, script_pubkey=Script([0x51]))
        self.assertTrue(any(r is txin.script_sig for r in gc.get_referents(txin)))
        self.assertTrue(any(r is txout.script_pubkey for r in gc.get_referents(txout)))

    def test_a_cycle_through_a_tx_is_collected(self):
        # tx -> txin (the Tx's own reference) -> txin.__dict__ -> tx
        def count():
            return sum(1 for o in gc.get_objects() if isinstance(o, (Tx, TxIn, TxOut)))

        gc.collect()
        before = count()
        for _ in range(50):
            tx = make_tx()
            tx.tx_ins[0].owner = tx
            tx.tx_outs[0].owner = tx
        del tx
        self.assertGreater(count(), before)
        gc.collect()
        self.assertEqual(count(), before)


class LiveScriptsTest(unittest.TestCase):
    """ TxIn.script_sig and TxOut.script_pubkey are the Script objects
        themselves, so changing one in place changes the transaction
    """

    EDITS = [
        ("append_byte", lambda s: s.append_byte(0x53)),
        ("append_data", lambda s: s.append_data(b"ab")),
        ("append_pushdata", lambda s: s.append_pushdata(b"ab")),
        ("append_integer", lambda s: s.append_integer(1000)),
        ("append_big_integer", lambda s: s.append_big_integer(2 ** 70)),
        ("shorten", lambda s: s.shorten(1)),
        ("sub_script", lambda s: s.sub_script(1, 2)),
    ]

    def test_editing_a_script_sig_edits_the_tx(self):
        for name, edit in self.EDITS:
            with self.subTest(name):
                tx = make_tx()
                tx.tx_ins[0].script_sig = Script([0x51, 0x52, 0x53])
                before_id, before_bytes = tx.id(), tx.serialize()
                want = Script([0x51, 0x52, 0x53])
                edit(want)
                edit(tx.tx_ins[0].script_sig)
                self.assertEqual(tx.tx_ins[0].script_sig, want)
                self.assertNotEqual(tx.serialize(), before_bytes)
                self.assertNotEqual(tx.id(), before_id)
                self.assertEqual(Tx.parse(tx.serialize()), tx)

    def test_editing_a_script_pubkey_edits_the_tx(self):
        for name, edit in self.EDITS:
            with self.subTest(name):
                tx = make_tx()
                tx.tx_outs[0].script_pubkey = Script([0x51, 0x52, 0x53])
                before_id, before_bytes = tx.id(), tx.serialize()
                want = Script([0x51, 0x52, 0x53])
                edit(want)
                edit(tx.tx_outs[0].script_pubkey)
                self.assertEqual(tx.tx_outs[0].script_pubkey, want)
                self.assertNotEqual(tx.serialize(), before_bytes)
                self.assertNotEqual(tx.id(), before_id)
                self.assertEqual(Tx.parse(tx.serialize()), tx)

    def test_scripts_are_the_objects_given(self):
        sig = Script([0x51])
        pubkey = Script([0x52])
        txin = TxIn(PREV, 0, sig)
        txout = TxOut(amount=1, script_pubkey=pubkey)
        self.assertIs(txin.script_sig, sig)
        self.assertIs(txin.script_sig, txin.script_sig)
        self.assertIs(txout.script_pubkey, pubkey)
        self.assertIs(txout.script_pubkey, txout.script_pubkey)
        self.assertIs(TxIn(PREV, 0, script=sig).script_sig, sig)
        new_sig = Script([0x53])
        new_pubkey = Script([0x54])
        txin.script_sig = new_sig
        txout.script_pubkey = new_pubkey
        self.assertIs(txin.script_sig, new_sig)
        self.assertIs(txout.script_pubkey, new_pubkey)
        # The script given is the one the Tx serializes
        tx = Tx(version=1, tx_ins=[txin], tx_outs=[txout])
        before = tx.id()
        new_sig.append_byte(0x55)
        new_pubkey.append_byte(0x55)
        self.assertEqual(tx.tx_ins[0].script_sig, Script([0x53, 0x55]))
        self.assertEqual(tx.tx_outs[0].script_pubkey, Script([0x54, 0x55]))
        self.assertNotEqual(tx.id(), before)

    def test_the_default_script_is_not_shared(self):
        a = TxIn(PREV, 0)
        b = TxIn(PREV, 1)
        self.assertIsNot(a.script_sig, b.script_sig)
        a.script_sig.append_byte(0x51)
        self.assertEqual(a.script_sig, Script([0x51]))
        self.assertEqual(b.script_sig, Script([]))
        self.assertEqual(TxIn(PREV, 2).script_sig, Script([]))

    def test_a_shared_script_shows_edits_in_both(self):
        shared = Script([0x51])
        a = TxIn(PREV, 0, shared)
        b = TxIn(PREV, 1, shared)
        out_a = TxOut(amount=1, script_pubkey=shared)
        out_b = TxOut(amount=2, script_pubkey=shared)
        a.script_sig.append_byte(0x52)
        for item in (b.script_sig, out_a.script_pubkey, out_b.script_pubkey):
            self.assertEqual(item, Script([0x51, 0x52]))
        # A new Script, as the docs give, is not shared
        b.script_sig = Script(list(shared.cmds))
        b.script_sig.append_byte(0x53)
        self.assertEqual(a.script_sig, Script([0x51, 0x52]))

    def test_constructors_still_need_a_script(self):
        for bad in (None, [0x51], b"\x51"):
            with self.subTest(bad):
                with self.assertRaises(TypeError):
                    TxIn(PREV, 0, bad)
                with self.assertRaises(TypeError):
                    TxOut(1, bad)
                txin = TxIn(PREV, 0, Script([0x51]))
                with self.assertRaises(TypeError):
                    txin.script_sig = bad
                self.assertEqual(txin.script_sig, Script([0x51]))

    def test_items_compare_by_value(self):
        self.assertEqual(TxIn(PREV, 0, Script([0x51])), TxIn(PREV, 0, Script([0x51])))
        self.assertNotEqual(TxIn(PREV, 0, Script([0x51])), TxIn(PREV, 0, Script([0x52])))
        self.assertEqual(TxOut(1, Script([0x51])), TxOut(1, Script([0x51])))
        self.assertNotEqual(TxOut(1, Script([0x51])), TxOut(1, Script([0x52])))
        txin = TxIn(PREV, 0, Script([0x51]))
        self.assertEqual(txin, txin)
        self.assertIn('script_sig: "OP_1"', repr(txin))
        self.assertIn('script_pubkey: "OP_1"', repr(TxOut(1, Script([0x51]))))

    def test_copy_copies_the_scripts(self):
        tx = make_tx()
        copy = tx.copy()
        self.assertIsNot(copy.tx_ins[0].script_sig, tx.tx_ins[0].script_sig)
        self.assertIsNot(copy.tx_outs[0].script_pubkey, tx.tx_outs[0].script_pubkey)
        copy.tx_ins[0].script_sig.append_byte(0x53)
        copy.tx_outs[0].script_pubkey.append_byte(0x53)
        self.assertEqual(tx.tx_ins[0].script_sig, Script([0x51]))
        self.assertEqual(tx.tx_outs[0].script_pubkey, Script([0x51]))
        self.assertNotEqual(copy, tx)

    def test_reading_a_script_while_it_is_changed_raises(self):
        # append_big_integer holds its script while it calls str() on its
        # argument, so an int subclass can read the Tx part-way through. That
        # read must raise ValueError, not panic
        tx = make_tx()
        script = tx.tx_ins[0].script_sig
        errors = []

        class Reentrant(int):
            def __str__(self):
                for read in (tx.id, tx.serialize, lambda: repr(tx), tx.copy,
                             lambda: repr(tx.tx_ins[0])):
                    try:
                        read()
                    except ValueError as e:
                        errors.append(str(e))
                return int.__str__(self)

        script.append_big_integer(Reentrant(1000))
        self.assertEqual(len(errors), 5)
        for e in errors:
            self.assertIn("Script is in use", e)
        # The outer call completed, and the Tx reads normally again
        self.assertNotEqual(tx.tx_ins[0].script_sig, Script([0x51]))
        tx.id()


if __name__ == "__main__":
    unittest.main()
