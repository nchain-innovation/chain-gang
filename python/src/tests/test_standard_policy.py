""" The node's standardness and script size policies (#312)
"""
import unittest

from tx_engine import Script, Tx, TxIn, TxOut


def p2pkh() -> Script:
    return Script.parse_string('OP_DUP OP_HASH160 0x' + '07' * 20 + ' OP_EQUALVERIFY OP_CHECKSIG')


def tx(outputs, version=1) -> Tx:
    return Tx(version, [TxIn('11' * 32, 0, Script())], outputs, 0)


class StandardPolicyTest(unittest.TestCase):
    def test_a_standard_transaction_passes(self):
        tx([TxOut(1, p2pkh())]).check_standard()

    def test_reasons_are_the_nodes(self):
        with self.assertRaisesRegex(ValueError, r'\(dust\)'):
            tx([TxOut(0, p2pkh())]).check_standard()
        with self.assertRaisesRegex(ValueError, r'\(version\)'):
            tx([TxOut(1, p2pkh())], version=3).check_standard(chronicle_active=False)
        tx([TxOut(1, p2pkh())], version=3).check_standard(chronicle_active=True)
        data = tx([TxOut(0, Script(bytes([0, 0x6a, 1, 1])))])
        data.check_standard()
        with self.assertRaisesRegex(ValueError, r'\(datacarrier-size-exceeded\)'):
            data.check_standard(data_carrier_size=3)

    def test_a_non_standard_output_alone_is_accepted_after_genesis(self):
        t = tx([TxOut(1, Script.parse_string('OP_1'))])
        t.check_standard()
        with self.assertRaisesRegex(ValueError, r'\(scriptpubkey\)'):
            t.check_standard(use_genesis_rules=False)
        with self.assertRaisesRegex(ValueError, r'\(scriptpubkey\)'):
            t.check_standard(accept_non_standard_outputs=False)

    def test_script_size_policy_limit(self):
        # OP_1 OP_RETURN and padding: after Genesis it ends at the OP_RETURN
        lock = Script(bytes([0x51, 0x6a]) + bytes(998))
        parent = Tx(1, [TxIn('55' * 32, 0, Script())], [TxOut(100, lock)], 0)
        spend = Tx(1, [TxIn(parent.id(), 0, Script())], [TxOut(90, Script.parse_string('OP_1'))], 0)
        args = ([parent], 200, 200, [(parent.id(), 0, 200)])
        spend.validate_with_chronicle_context(*args)
        spend.validate_with_chronicle_context(*args, script_size_policy_limit=1000)
        with self.assertRaisesRegex(ValueError, 'SCRIPT_ERR_SCRIPT_SIZE'):
            spend.validate_with_chronicle_context(*args, script_size_policy_limit=999)
        spend.validate_with_chronicle_context(*args, consensus_only=True, script_size_policy_limit=999)
        spend.validate_with_chronicle_context(*args, script_size_policy_limit=0)


if __name__ == '__main__':
    unittest.main()
