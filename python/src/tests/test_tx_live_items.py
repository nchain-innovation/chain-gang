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

    def test_assigning_a_list_replaces_the_items(self):
        tx = make_tx()
        txin = TxIn(PREV, 5, Script([]))
        tx.tx_ins = [txin]
        self.assertEqual(len(tx.tx_ins), 1)
        self.assertIs(tx.tx_ins[0], txin)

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


if __name__ == "__main__":
    unittest.main()
