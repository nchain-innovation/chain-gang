""" Engine utility scripts and constants
"""
from typing import List, Final

from .engine_types import StackElement

# Script-number-length limits are defined once in the Rust core and re-exported
# here, so the Rust and Python implementations cannot drift out of sync.
from tx_engine.tx_engine import (  # type: ignore[attr-defined]
    MAX_SCRIPT_NUM_LENGTH_BEFORE_GENESIS,
    MAX_SCRIPT_NUM_LENGTH_AFTER_GENESIS,
    MAX_SCRIPT_NUM_LENGTH_CHRONICLE,
    Script,
)

# Maximum size that we are using for legacy callers
MAXIMUM_ELEMENT_SIZE: Final = MAX_SCRIPT_NUM_LENGTH_AFTER_GENESIS

# Curve constants
PRIME_INT: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
GROUP_ORDER_INT: Final = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_GROUP_ORDER_INT: Final = GROUP_ORDER_INT // 2
Gx: Final = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gx_bytes: Final = bytes.fromhex('79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798')
Gy: Final = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
GUncompressed: Final = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"


def max_script_num_length(tx_version: int | None = None, pregenesis: bool = False) -> int:
    """Return the maximum encoded script-number length for the given context."""
    if pregenesis:
        return MAX_SCRIPT_NUM_LENGTH_BEFORE_GENESIS
    if tx_version is not None and tx_version > 1:
        return MAX_SCRIPT_NUM_LENGTH_CHRONICLE
    return MAX_SCRIPT_NUM_LENGTH_AFTER_GENESIS


def encode_num(num: int) -> bytes:
    """ Encode a number, return a bytearray in little endian
    """
    if num == 0:
        return b""
    abs_num = abs(num)
    negative = num < 0
    result = bytearray()
    while abs_num:
        result.append(abs_num & 0xFF)
        abs_num >>= 8
    if result[-1] & 0x80:
        if negative:
            result.append(0x80)
        else:
            result.append(0)
    elif negative:
        result[-1] |= 0x80
    return bytes(result)


def is_minimally_encoded(element, max_element_size=MAXIMUM_ELEMENT_SIZE) -> bool:
    """ Determines if an element is minimally encoded, returns True if it is.
        Code copied from SV codebase for details see:
            file: int_serialization.h, function: IsMinimallyEncoded, line: 98
    """
    if isinstance(element, int):
        return True
    size = len(element)
    if size > max_element_size:
        return False
    if size > 0:
        elem = element[::-1]
        if elem[0] & 0x7f == 0:
            if size <= 1 or (elem[1] & 0x80 == 0):
                return False
    return True


def decode_num(element: StackElement, check_encoding=False, tx_version: int | None = None) -> int:
    """ Take a byte(array), return a number
    """
    if element == b"":
        return 0

    if check_encoding and not is_minimally_encoded(
        element, max_script_num_length(tx_version)
    ):
        if isinstance(element, bytes):
            raise ValueError(f"Value is not minimally encoded: {element.hex()}")
        raise ValueError(f"Value is not minimally encoded: {element}")

    if isinstance(element, int):
        return element

    if isinstance(element, bytes):
        try:
            b = element
            big_endian = b[::-1]
        except TypeError:
            # TypeError: 'int' object is not subscriptable
            return int(element)
        if big_endian[0] & 0x80:
            negative = True
            result = big_endian[0] & 0x7F
        else:
            negative = False
            result = big_endian[0]
        for c in big_endian[1:]:
            result <<= 8
            result += c
        if negative:
            return -result
        return result
    else:
        raise ValueError(f"Value is of unknown type: {element} {type(element)}")


def cast_to_bool(element: StackElement) -> bool:
    """ Whether a stack item is true, as the node's CastToBool reads it: false
        if it is empty, all zero bytes, or zero bytes ending in 0x80 (negative
        zero), true otherwise. The same answer as `decode_num(element) != 0`,
        in time linear in the size of the item: `decode_num` builds an integer
        one byte at a time, which is quadratic.
    """
    if isinstance(element, bytes):
        # What is left after the leading zero bytes is the item from its first
        # non-zero byte: false only if that is nothing or a lone 0x80
        return element.lstrip(b"\x00") not in (b"", b"\x80")
    return decode_num(element) != 0


def insert_num(val: int) -> List[int]:
    """ Returns the script bytes that push `val` as a number, any size.

        The shortest push of its minimal encoding, as Script.append_big_integer
        writes it: OP_1NEGATE, OP_0 and OP_1 to OP_16 for -1 to 16, and
        OP_PUSHDATA1 or 2 past 75 bytes. It used to write -1 to 16 as a
        one-byte push, which the node's policy rejects as non-minimal, and to
        fail an assert past 75 bytes.
    """
    script = Script()
    script.append_big_integer(val)
    return list(script.get_commands())
