""" TSC proofs, BUMPs and BEEF (#313) from Python
"""
import json
import os
import unittest
from unittest import mock

from tx_engine import TscProof, MerklePath, Beef, hash256d
from tx_engine.interface import woc


def display(internal: bytes) -> str:
    """ Hashes are shown byte-reversed """
    return internal[::-1].hex()


A = bytes([1]) * 32
B = bytes([2]) * 32
ROOT = hash256d(A + B)


def proof_json(index: int = 0, txid: bytes = A, sibling: bytes = B, root: bytes = ROOT) -> dict:
    return {
        "index": index,
        "txOrId": display(txid),
        "targetType": "merkleRoot",
        "target": display(root),
        "nodes": [display(sibling)],
    }


BEEF_HEX = open(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "tests", "vectors", "brc62_beef.hex")
).read().strip()


class TscProofTest(unittest.TestCase):
    def test_proof_gives_the_root(self):
        proof = TscProof.from_json(json.dumps(proof_json()))
        self.assertEqual(proof.txid, display(A))
        self.assertEqual(proof.index, 0)
        self.assertEqual(proof.compute_root(), display(ROOT))
        proof.verify_merkle_root(display(ROOT))
        # The right-hand leaf proves under the same root
        right = TscProof.from_json(json.dumps(proof_json(index=1, txid=B, sibling=A)))
        right.verify_merkle_root(display(ROOT))

    def test_wrong_root_or_index_fails(self):
        proof = TscProof.from_json(json.dumps(proof_json()))
        with self.assertRaises(ValueError):
            proof.verify_merkle_root(display(bytes(32)))
        # Claiming to be the right-hand leaf changes the root
        swapped = TscProof.from_json(json.dumps(proof_json(index=1)))
        with self.assertRaises(ValueError):
            swapped.verify_merkle_root(display(ROOT))

    def test_json_list_and_round_trip(self):
        proofs = TscProof.from_json_list(json.dumps([proof_json(), proof_json(index=1, txid=B, sibling=A)]))
        self.assertEqual([p.txid for p in proofs], [display(A), display(B)])
        single = TscProof.from_json_list(json.dumps(proof_json()))
        self.assertEqual(len(single), 1)
        again = TscProof.from_json(proofs[0].to_json())
        self.assertEqual(again.compute_root(), display(ROOT))
        self.assertEqual(TscProof.from_hex(proofs[0].to_hex()).compute_root(), display(ROOT))

    def test_txid_ties_the_proof_to_a_transaction(self):
        proof = TscProof.from_json(json.dumps(proof_json()))
        proof.verify_merkle_root(display(ROOT), txid=display(A))
        with self.assertRaises(ValueError):
            proof.verify_merkle_root(display(ROOT), txid=display(B))
        # Without txid, a proof of B under the same root passes too
        right = TscProof.from_json(json.dumps(proof_json(index=1, txid=B, sibling=A)))
        right.verify_merkle_root(display(ROOT))
        with self.assertRaises(ValueError):
            right.verify_merkle_root(display(ROOT), txid=display(A))

    def test_bad_json_raises(self):
        with self.assertRaises(ValueError):
            TscProof.from_json("{}")


class BeefTest(unittest.TestCase):
    def test_brc62_example_verifies(self):
        beef = Beef.from_hex(BEEF_HEX)
        self.assertEqual(beef.to_hex(), BEEF_HEX)
        self.assertIsNone(beef.atomic_txid)
        txids = beef.txids()
        self.assertEqual(len(txids), 2)
        bump = beef.bumps()[0]
        self.assertIsInstance(bump, MerklePath)
        root = bump.compute_root(txids[0])
        height = bump.block_height
        seen = []

        def trusted(r, h):
            seen.append((r, h))
            return r == root and h == height
        beef.verify(trusted)
        self.assertEqual(seen, [(root, height)])
        with self.assertRaises(ValueError):
            beef.verify(lambda r, h: False)

    def test_callback_exception_is_raised(self):
        beef = Beef.from_hex(BEEF_HEX)

        class Boom(Exception):
            pass

        def broken(r, h):
            raise Boom("no headers")
        with self.assertRaises(Boom):
            beef.verify(broken, verify_scripts=False)

    def test_txid_only_entries_need_opting_in(self):
        # BEEF v2 with one txid-only entry: nothing in it is proven
        beef = Beef.from_hex("0200beef" + "00" + "01" + "02" + "55" * 32)
        with self.assertRaises(ValueError):
            beef.verify(lambda r, h: True, verify_scripts=False)
        beef.verify(lambda r, h: True, verify_scripts=False, allow_txid_only=True)

    def test_network_gives_the_eras(self):
        beef = Beef.from_hex(BEEF_HEX)
        beef.verify(lambda r, h: True, network="BSV_Testnet")
        with self.assertRaises(ValueError):
            beef.verify(lambda r, h: True, network="not a network")

    def test_tip_height_and_median_time_past(self):
        beef = Beef.from_hex(BEEF_HEX)
        beef.verify(lambda r, h: True, tip_height=1_000_000, median_time_past=1_700_000_000)
        beef.verify(lambda r, h: True, tip_height=None, median_time_past=None)

    def test_bump_round_trip_and_verify(self):
        bump = Beef.from_hex(BEEF_HEX).bumps()[0]
        again = MerklePath.from_hex(bump.to_hex())
        self.assertEqual(MerklePath.from_json(bump.to_json()).to_hex(), bump.to_hex())
        txid = again.txids()[0]
        again.verify(txid, bump.compute_root(txid))
        with self.assertRaises(ValueError):
            again.verify(txid, display(bytes(32)))


class WocVerifiedProofTest(unittest.TestCase):
    def test_returns_a_proof_that_verifies(self):
        with mock.patch.object(woc, "get_merkle_proof", return_value=[proof_json()]):
            proof = woc.get_verified_merkle_proof(display(A), display(ROOT))
        self.assertEqual(proof.txid, display(A))

    def test_txid_case_does_not_matter(self):
        # Hex letters, so upper and lower case differ
        c = bytes([0xAB]) * 32
        root = hash256d(c + B)
        with mock.patch.object(woc, "get_merkle_proof", return_value=[proof_json(txid=c, root=root)]):
            proof = woc.get_verified_merkle_proof(display(c).upper(), display(root))
        self.assertEqual(proof.txid, display(c))

    def test_rejects_a_proof_under_another_root(self):
        with mock.patch.object(woc, "get_merkle_proof", return_value=[proof_json()]):
            with self.assertRaises(ValueError):
                woc.get_verified_merkle_proof(display(A), display(bytes(32)))

    def test_rejects_a_proof_of_another_tx(self):
        with mock.patch.object(woc, "get_merkle_proof", return_value=[proof_json(index=1, txid=B, sibling=A)]):
            with self.assertRaises(ValueError):
                woc.get_verified_merkle_proof(display(A), display(ROOT))

    def test_rejects_no_proof(self):
        with mock.patch.object(woc, "get_merkle_proof", return_value=None):
            with self.assertRaises(ValueError):
                woc.get_verified_merkle_proof(display(A), display(ROOT))


if __name__ == "__main__":
    unittest.main()
