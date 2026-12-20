""" Test of scripts
"""

import itertools
import time
import unittest

from tx_engine import Script, Context, p2pkh_script, hash160
from tx_engine.engine.op_codes import (
    OP_PUSHDATA4, OP_DUP, OP_HASH160, OP_NOP1, OP_NOP9, OP_NOP10, OP_INVALIDOPCODE,
)
from tx_engine.engine.op_code_names import OP_CODE_NAMES
from tx_engine.engine.util import cast_to_bool, decode_num


class ScriptTest(unittest.TestCase):
    """ Test of scripts
    """

    def test_joined_scripts(self):
        s_sig = "0x3044022018f6d074f8179c49de073709c598c579a917d99b5ca9e1cff0a8655f8a815557022036a758595c64b90c1c8042739b1980b44325c3fbba8510d63a3141f11b3cee3301 0x040b4c866585dd868a9d62348a9cd008d6a312937048fff31670e7e920cfc7a7447b5f0bba9e01e6fe4735c8383e6e7a3347a0fd72381b8f797a19f694054e5a69"
        s_pk = "OP_DUP OP_HASH160 0xff197b14e502ab41f3bc8ccb48c4abac9eab35bc OP_EQUALVERIFY"
        s1 = Script.parse_string(s_sig)
        s2 = Script.parse_string(s_pk)
        combined_sig = s1 + s2
        context = Context(script=combined_sig)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.stack.size(), 2)

        assert isinstance(context.stack[0], bytes)
        self.assertEqual(len(context.stack[0]), 0x47)
        assert isinstance(context.stack[1], bytes)
        self.assertEqual(len(context.stack[1]), 0x41)

        serial = combined_sig.serialize()
        # Parse the serialised data
        s3 = Script.parse(serial)

        context = Context(script=s3)
        self.assertTrue(context.evaluate_core())
        self.assertEqual(context.stack.size(), 2)
        assert isinstance(context.stack[0], bytes)
        self.assertEqual(len(context.stack[0]), 0x47)
        assert isinstance(context.stack[1], bytes)
        self.assertEqual(len(context.stack[1]), 0x41)

    def test_new_script(self):
        s1 = Script([])
        self.assertTrue(isinstance(s1, Script))
        s2 = Script()
        self.assertTrue(isinstance(s2, Script))
        self.assertEqual(s1, s2)

    def test_script_to_string(self):
        # With round trip back to script
        public_key = bytes.fromhex("036a1a87d876e0fab2f7dc19116e5d0e967d7eab71950a7de9f2afd44f77a0f7a2")
        script1 = p2pkh_script(hash160(public_key))
        as_str = script1.to_string()
        self.assertEqual(as_str, "OP_DUP OP_HASH160 0x10375cfe32b917cd24ca1038f824cd00f7391859 OP_EQUALVERIFY OP_CHECKSIG")

    def test_script_to_string_op_pushdata1(self):
        as_str1 = "OP_PUSHDATA1 0x02 0x01f0 OP_PUSHDATA1 0x02 0x0010 OP_AND"
        script1 = Script.parse_string(as_str1)
        as_str2 = script1.to_string()
        self.assertEqual(as_str2, as_str1)

    def test_script_to_string_op_pushdata2(self):
        as_str1 = "OP_PUSHDATA2 0x0001 0x01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101"
        script1 = Script.parse_string(as_str1)
        as_str2 = script1.to_string()
        self.assertEqual(as_str2, as_str1)

    def test_script_to_string_op_pushdata4(self):
        script1 = Script([OP_PUSHDATA4, 0x00, 0x00, 0x00, 0x01, b"\x01" * 0x01000000])
        as_str1 = script1.to_string()
        script2 = Script.parse_string(as_str1)
        as_str2 = script2.to_string()
        self.assertEqual(as_str2, as_str1)

    def test_append_byte(self):
        script1 = Script()
        script1.append_byte(OP_DUP)
        as_str1 = script1.to_string()
        self.assertEqual(as_str1, "OP_DUP")

    def test_append_data(self):
        script1 = Script()
        script1.append_data(bytes.fromhex("01f0"))
        as_str1 = script1.to_string()
        self.assertEqual(as_str1, "0xf0")

    def test_append_pushdata(self):
        script1 = Script()
        script1.append_pushdata(bytes.fromhex("01f0"))
        as_str1 = script1.to_string()
        self.assertEqual(as_str1, "0x01f0")

    def test_index_operator(self):
        public_key = bytes.fromhex("036a1a87d876e0fab2f7dc19116e5d0e967d7eab71950a7de9f2afd44f77a0f7a2")
        script1 = p2pkh_script(hash160(public_key))
        # [OP_DUP OP_HASH160 0x14 0x10375cfe32b917cd24ca1038f824cd00f7391859 OP_EQUALVERIFY OP_CHECKSIG]
        self.assertEqual(script1[0], OP_DUP)
        self.assertEqual(script1[1], OP_HASH160)

    def test_is_p2pkh(self):
        public_key = bytes.fromhex("036a1a87d876e0fab2f7dc19116e5d0e967d7eab71950a7de9f2afd44f77a0f7a2")
        script1 = p2pkh_script(hash160(public_key))
        # [OP_DUP OP_HASH160 0x14 0x10375cfe32b917cd24ca1038f824cd00f7391859 OP_EQUALVERIFY OP_CHECKSIG]
        self.assertTrue(script1.is_p2pkh())

        as_str1 = "OP_PUSHDATA1 0x02 0x01f0 OP_PUSHDATA1 0x02 0x0010 OP_AND"
        script2 = Script.parse_string(as_str1)
        self.assertFalse(script2.is_p2pkh())

    def test_checksig_fail(self):
        sig_string_new = "3046022100f90d26a7e1fe457a8dc24bd6ae37caa0cb9af497ce693008a6f98a67cc803915022100e7f2ed97653413ad67a67ab09f695acd06d72b589dffbd33e8c7c5bea5714eb6"
        pub_key_new = "0427cbe3affbd481f66639afbbfcc1c540c4f2db2e04b436f44b04116261a3eadca57def58934127878178d25207651d04f585cdaa938c534db8290d19ccacc3d2"
        message_new = "ab530a13e45914982b79f9b7e3fba994cfd1f3fb22f71cea1afbf02b460c6d1d"

        # create a script
        script_exe: Script = Script()
        sig_for_script: bytes = bytes.fromhex(sig_string_new) + bytes.fromhex("41")

        script_exe.append_pushdata(sig_for_script)
        script_exe.append_pushdata(bytes.fromhex(pub_key_new))
        script_exe = script_exe + Script.parse_string(' OP_CHECKSIG')
        context = Context(script=script_exe)
        context.z = bytes.fromhex(message_new)
        self.assertFalse(context.evaluate())

    def test_checksig_z(self):
        public_key = '0442a644acdbd9a27a0fd86539b178e38cd233bdd180263501835ad6133c604b5a446f742c86caa1c27634216191078026a5526b502f98a7e036f27d09fca3fe3e'
        sig = '304402203818a789eb79da3a82ffd9443f057578d9c298758760db3f983ac2eab25ae79b02202a6692cb0028750b0a88d75108a7635866fe52b2a23402581fe0b1c3d916ce15'
        message_new = "ab530a13e45914982b79f9b7e3fba994cfd1f3fb22f71cea1afbf02b460c6d1d"

        # create a script
        script_exe: Script = Script()
        sig_for_script: bytes = bytes.fromhex(sig) + bytes.fromhex("41")

        script_exe.append_pushdata(sig_for_script)
        script_exe.append_pushdata(bytes.fromhex(public_key))

        script_exe = script_exe + Script.parse_string(' OP_CHECKSIG')
        context = Context(script=script_exe)

        context.z = bytes.fromhex(message_new)
        self.assertTrue(context.evaluate())

    def test_big_integer_success(self):
        large_num: int = 10000000000000
        large_num_res: int = 20000000000000
        script_test: Script = Script()
        script_test.append_big_integer(large_num)
        script_test += Script.parse_string("OP_DUP OP_ADD")
        script_test.append_big_integer(large_num_res)
        script_test += Script.parse_string("OP_EQUAL")
        con = Context(script=script_test)
        self.assertTrue(con.evaluate())

    def test_big_integer_fail(self):
        large_num: int = 10000000000000
        large_num_res: int = 30000000000000
        script_test: Script = Script()
        script_test.append_big_integer(large_num)
        script_test += Script.parse_string("OP_DUP OP_ADD")
        script_test.append_big_integer(large_num_res)
        script_test += Script.parse_string("OP_EQUAL")
        con = Context(script=script_test)
        self.assertFalse(con.evaluate())

    def test_r_and_l_shift(self):
        s = Script.parse_string("OP_RSHIFT OP_LSHIFT")
        self.assertEqual(str(s), "OP_RSHIFT OP_LSHIFT")

    def test_parse_string_bad_tokens_raise(self):
        # Malformed tokens are a ValueError, not a PanicException
        for token in ["0xZZ", "0x123", "x", "'", "b'", "é"]:
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    Script.parse_string(token)

    def test_parse_string_non_ascii_does_not_panic(self):
        # Quoted text is pushed; an unquoted word is an error, not raw bytes
        self.assertEqual(Script.parse_string("'é'").get_commands(), bytes([0x01, 0xE9]))
        for token in ["éa", "'€'"]:
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    Script.parse_string(token)

    def test_parse_string_unknown_words_raise(self):
        # These used to become raw script bytes: OP_DUPP gave b"P_DUP"
        for script in ["OP_DUPP", "DUP", "OP_1 OP_ADDD"]:
            with self.subTest(script=script):
                with self.assertRaises(ValueError):
                    Script.parse_string(script)

    def test_parse_string_quoted_text_is_pushed(self):
        self.assertEqual(Script.parse_string("'abc'").get_commands(), bytes.fromhex("03616263"))
        self.assertEqual(Script.parse_string("b'abc'").get_commands(), bytes.fromhex("03616263"))

    def test_parse_string_tabs_separate(self):
        self.assertEqual(Script.parse_string("OP_1\tOP_2"), Script.parse_string("OP_1 OP_2"))

    def test_parse_string_explicit_pushdata(self):
        # The length after OP_PUSHDATA1/2/4 is written in the opcode's 1, 2 or 4 bytes,
        # decimal or hex, and the tokens after the data are pushed as usual (#8)
        for script, expected in [
            ("OP_PUSHDATA1 3 0x010203", "4c03010203"),
            ("OP_PUSHDATA1 0x03 0x010203", "4c03010203"),
            ("OP_PUSHDATA2 3 0x010203", "4d0300010203"),
            ("OP_PUSHDATA2 0x0300 0x010203 0x0405", "4d0300010203020405"),
            ("OP_PUSHDATA4 3 0x010203 0x0405 OP_ADD", "4e0300000001020302040593"),
        ]:
            with self.subTest(script=script):
                self.assertEqual(Script.parse_string(script).get_commands().hex(), expected)
        for script in ["OP_PUSHDATA1 256 0x01", "OP_PUSHDATA2 0x03 0x010203", "OP_PUSHDATA1 3 0x0102", "OP_PUSHDATA1"]:
            with self.subTest(script=script):
                with self.assertRaises(ValueError):
                    Script.parse_string(script)

    def test_parse_string_reads_to_string(self):
        script = Script.parse_string("0xaabbcc OP_PUSHDATA1 3 0x010203 OP_PUSHDATA4 2 0x0405 OP_ADD")
        self.assertEqual(Script.parse_string(script.to_string()), script)

    def test_parse_string_large_numbers(self):
        # Numbers outside the 32-bit range used to panic, and past 64 bits were read as strings
        self.assertEqual(Script.parse_string("2147483648").get_commands(), bytes.fromhex("050000008000"))
        for n in [2**31, -(2**31), 2**63, 2**64 + 1, -(2**80), 2**700, 2**2100]:
            with self.subTest(n=n):
                expected = Script()
                expected.append_big_integer(n)
                self.assertEqual(Script.parse_string(str(n)), expected)

    def test_append_integer_outside_32_bits(self):
        s = Script()
        s.append_integer(2**31)
        self.assertEqual(s, Script.parse_string("2147483648"))

    def test_append_big_integer_long_numbers_use_pushdata(self):
        # 2^700 encodes to 88 bytes and 2^2100 to 263, too long for a single length byte
        s = Script()
        s.append_big_integer(2**700)
        self.assertEqual(s.get_commands()[:2], bytes([0x4C, 88]))
        s = Script()
        s.append_big_integer(2**2100)
        self.assertEqual(s.get_commands()[:3], bytes([0x4D, 7, 1]))

    def test_every_opcode_byte_round_trips_through_text(self):
        # Unnamed opcodes used to print as decimal numbers, which parse back
        # as number pushes
        for byte in range(256):
            if 1 <= byte <= OP_PUSHDATA4:
                continue
            text = str(Script(bytes([byte])))
            self.assertEqual(Script.parse_string(text).get_commands(), bytes([byte]), text)

    def test_reserved_and_spare_nops_by_name(self):
        self.assertEqual((OP_NOP1, OP_NOP9, OP_NOP10, OP_INVALIDOPCODE), (0xB0, 0xB8, 0xB9, 0xFF))
        # Every name a script prints has a Python constant, so OP_CODE_NAMES
        # names every byte the Rust printer names
        for byte in range(256):
            if 1 <= byte <= OP_PUSHDATA4:
                continue
            text = str(Script(bytes([byte])))
            if not text.startswith("OP_UNKNOWN"):
                self.assertEqual(OP_CODE_NAMES.get(byte), text, hex(byte))
        script = Script.parse_string("OP_NOP1 OP_NOP9 OP_NOP10 OP_RESERVED OP_UNKNOWN200 OP_1")
        self.assertEqual(script.get_commands(), bytes([0xB0, 0xB8, 0xB9, 0x50, 0xC8, 0x51]))
        self.assertEqual(str(script), "OP_NOP1 OP_NOP9 OP_NOP10 OP_RESERVED OP_UNKNOWN200 OP_1")
        with self.assertRaises(ValueError):
            Script.parse_string("OP_UNKNOWN81")

    def test_truncated_push_text_does_not_parse(self):
        # A script that ends part-way through a push used to print its tail as
        # decimal numbers: 05 01 02 printed as "5 1 2", which parsed as OP_5 OP_1 OP_2
        for raw, text in [
            ("050102", "TRUNCATED:0x050102"),
            ("02", "TRUNCATED:0x02"),
            ("4c0501", "TRUNCATED:0x4c0501"),
            ("4d0200aa", "TRUNCATED:0x4d0200aa"),
            ("4e010000", "TRUNCATED:0x4e010000"),
            ("93024c", "OP_ADD TRUNCATED:0x024c"),
        ]:
            self.assertEqual(str(Script([bytes.fromhex(raw)])), text)
            with self.assertRaises(ValueError):
                Script.parse_string(text)


class EvaluateFinalStackTest(unittest.TestCase):
    """ Context(script).evaluate() with no limit reads the top of the stack as
        the interpreter casts it to bool: empty, all zeros, or zeros with a
        final 0x80 (negative zero) are false. It used to compare the bottom
        item with lists, which never matched, so any non-empty stack passed.
    """

    @staticmethod
    def push(data: bytes) -> list[int]:
        return [len(data)] + list(data)

    def evaluate(self, cmds: list[int], tx_version: int | None = None) -> bool:
        return Context(script=Script(cmds), tx_version=tx_version).evaluate(quiet=True)

    def test_top_item_decides(self):
        OP_0, OP_1 = 0x00, 0x51
        self.assertFalse(self.evaluate([OP_1, OP_0]))
        self.assertTrue(self.evaluate([OP_0, OP_1]))
        self.assertTrue(self.evaluate([OP_1]))
        self.assertFalse(self.evaluate([OP_0]))
        self.assertFalse(self.evaluate([]))

    def test_false_encodings(self):
        for data in [b"\x00", b"\x00\x00", b"\x80", b"\x00\x80", b"\x00\x00\x80"]:
            with self.subTest(data=data.hex()):
                self.assertFalse(self.evaluate(self.push(data)))
        for data in [b"\x01", b"\x80\x00", b"\x00\x81", b"\x00\x01\x00"]:
            with self.subTest(data=data.hex()):
                self.assertTrue(self.evaluate(self.push(data)))

    @staticmethod
    def push_any(data: bytes) -> list[int]:
        """ A push of any size, as OP_PUSHDATA4 """
        return [OP_PUSHDATA4] + list(len(data).to_bytes(4, "little")) + list(data)

    def test_long_items_are_false_only_if_zero_or_negative_zero(self):
        zeros = b"\x00" * 100
        for data in [zeros, zeros + b"\x80"]:
            with self.subTest(data=data.hex()):
                self.assertFalse(self.evaluate(self.push_any(data)))
        # A set bit anywhere but the sign bit of the last byte makes it true
        for data in [zeros + b"\x81", zeros + b"\x01", zeros + b"\x7f", b"\x01" + zeros, b"\x80" + zeros, zeros + b"\x01" + zeros]:
            with self.subTest(data=data.hex()):
                self.assertTrue(self.evaluate(self.push_any(data)))

    def test_cast_to_bool_is_decode_num_not_zero(self):
        # Every item of 0 to 2 bytes, and every item of 3 to 6 bytes made of
        # the bytes that matter: zero, one, the top bit of a number, and all ones
        items = [b""]
        items += [bytes(t) for n in (1, 2) for t in itertools.product(range(256), repeat=n)]
        items += [bytes(t) for n in range(3, 7) for t in itertools.product((0x00, 0x01, 0x7F, 0x80, 0x81, 0xFF), repeat=n)]
        for item in items:
            if cast_to_bool(item) != (decode_num(item) != 0):
                self.fail(f"cast_to_bool and decode_num disagree on {item.hex()}")
        # Other element types are read as decode_num reads them
        self.assertFalse(cast_to_bool(0))
        self.assertTrue(cast_to_bool(5))
        with self.assertRaises(ValueError):
            cast_to_bool("not an item")

    def test_a_large_item_is_not_decoded_byte_by_byte(self):
        # decode_num takes seconds for 100,000 bytes and about 30 s for 400,000
        # (it is quadratic); reading the item as the node does takes milliseconds
        size = 400_000
        for data, expected in [(b"\x01" * size, True), (b"\x00" * (size - 1) + b"\x80", False), (b"\x00" * size, False)]:
            with self.subTest(expected=expected):
                start = time.perf_counter()
                result = self.evaluate(self.push_any(data))
                elapsed = time.perf_counter() - start
                self.assertEqual(result, expected)
                self.assertLess(elapsed, 5.0, f"evaluate() took {elapsed:.1f} s for a {size}-byte item")

    def test_version_1_keeps_the_clean_stack_rule(self):
        OP_0, OP_1 = 0x00, 0x51
        self.assertTrue(self.evaluate([OP_1], tx_version=1))
        self.assertFalse(self.evaluate([OP_1, OP_1], tx_version=1))
        self.assertFalse(self.evaluate([OP_0], tx_version=1))


if __name__ == "__main__":
    unittest.main()
