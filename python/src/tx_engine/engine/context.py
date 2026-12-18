""" This is the execution context for the script
"""

from typing import Optional, List

from tx_engine.tx_engine import (
    py_eval_input,
    py_script_eval_pystack,
    py_script_eval_two_phase_pystack,
    Script,
    Stack,
    Tx,
)
from tx_engine.engine.util import decode_num


class Context:
    """ This class captures an execution context for the script

    It runs in one of two modes:

    - ``Context(script=..., z=...)``: ``script`` runs, and every
      ``OP_CHECKSIG`` checks its signature against the one message ``z``.
    - ``Context(tx=..., index=..., prev_tx=...)``: input ``index`` of ``tx``
      runs, spending its output in ``prev_tx``, as ``tx.validate([prev_tx])``
      runs it: the unlocking script, then the locking script, and each
      ``OP_CHECKSIG`` hashes ``tx`` for its own signature's sighash type, so
      signatures with different sighash flags can be checked in one script.
      ``evaluate()`` passes exactly when ``tx.validate`` would find the
      input's scripts valid. ``ip_limit`` stops evaluation at that byte offset
      of the locking script, after the unlocking script has run, and 0 stops
      before it; ``evaluate_core()`` and ``get_stack()`` then show the stacks
      there, and ``evaluate()`` is False, as the input has not been checked.
      ``ip_start`` and ``set_commands()`` are not supported. A script that
      fails makes ``evaluate_core()`` and ``evaluate()`` False, but a mistake
      in the arguments raises ``ValueError``: an ``index`` that is not one of
      ``tx``'s inputs, a ``prev_tx`` that is not the transaction that input
      spends, or a negative ``ip_limit``.

    ``ip_limit`` is a byte offset into the script. In the first mode, 0 (or
    None) means no limit; with a transaction, 0 stops before the locking
    script and None means no limit. With two-phase evaluation
    (``lock_script`` and ``tx_version > 1``) it is an offset into the
    locking script, after the unlocking script has run in full, and
    ``ip_start`` is not supported; stopped before the end of the locking
    script, ``evaluate()`` is False, as in a transaction context. A
    post-Genesis ``OP_RETURN`` before the limit ends the script, which is
    then checked. ``set_ip_limit()`` takes the same values.
    """
    def __init__(
        self,
        script: None | Script = None,
        ip_start: None | int = None,
        ip_limit: None | int = None,
        z: None | bytes = None,
        tx_version: None | int = None,
        lock_script: None | Script = None,
        tx: None | Tx = None,
        index: None | int = None,
        prev_tx: None | Tx = None,
    ):
        """ Intial setup
        """
        self.tx: Optional[Tx] = None
        self.index: Optional[int] = None
        self.prev_tx: Optional[Tx] = None
        self._ran_to_end: bool = False
        self._final_error: Optional[str] = None
        if tx is not None or index is not None or prev_tx is not None:
            if tx is None or index is None or prev_tx is None:
                raise ValueError("a transaction context needs tx, index and prev_tx")
            mixed = [
                name for name, value in (
                    ("script", script),
                    ("ip_start", ip_start),
                    ("z", z),
                    ("tx_version", tx_version),
                    ("lock_script", lock_script),
                ) if value is not None
            ]
            if mixed:
                raise ValueError(
                    f"a transaction context takes its scripts, messages and version from tx and prev_tx, so {', '.join(mixed)} cannot be given"
                )
            self.tx = tx
            self.index = index
            self.prev_tx = prev_tx
        self.ip_start: Optional[int]
        self.ip_limit: Optional[int]
        self.z: Optional[bytes]
        self.tx_version: Optional[int]
        self.lock_cmds: Optional[List[int]]
        self.stack: Stack = Stack()
        self.alt_stack: Stack = Stack()

        if script:
            self.cmds = script.get_commands()
        else:
            self.cmds = []

        self.ip_start = ip_start if ip_start else None
        self.ip_limit = ip_limit if ip_limit else None
        if self._uses_tx():
            # 0 stops before the locking script, after the unlocking script
            self.ip_limit = ip_limit
        self.z = z if z else None
        self.tx_version = tx_version if tx_version is not None else None
        self.lock_cmds = lock_script.get_commands() if lock_script else None

    def set_commands(self, script: Script) -> None:
        """ Set the commands
        """
        if self._uses_tx():
            raise ValueError("a transaction context runs the scripts of tx and prev_tx, so commands cannot be set")
        self.cmds = script.get_commands()

    def reset_stacks(self) -> None:
        """ Reset the stacks
        """
        self.stack = Stack()
        self.alt_stack = Stack()

    def _uses_tx(self) -> bool:
        return self.tx is not None

    def _uses_two_phase(self) -> bool:
        return self.lock_cmds is not None and self.tx_version is not None and self.tx_version > 1

    def _stack_top_is_true(self) -> bool:
        if self.stack.size() == 0:
            return False
        top = self.stack[self.stack.size() - 1]
        if top == b"" or top == []:
            return False
        return decode_num(top) != 0

    def _check_tx_args(self) -> None:
        """Raise ValueError for a transaction context the caller got wrong, so
        that it is not reported as a failed script: an index that is not one
        of tx's inputs, a prev_tx that is not the transaction that input
        spends, or a negative ip_limit."""
        assert self.tx is not None and self.prev_tx is not None
        n = len(self.tx.tx_ins)
        if isinstance(self.index, bool) or not isinstance(self.index, int) or not 0 <= self.index < n:
            raise ValueError(f"index {self.index!r} is not an input of tx, which has {n} inputs")
        tx_in = self.tx.tx_ins[self.index]
        if tx_in.prev_tx != self.prev_tx.id():
            raise ValueError(f"input {self.index} spends {tx_in.prev_tx}, not prev_tx {self.prev_tx.id()}")
        outputs = len(self.prev_tx.tx_outs)
        if tx_in.prev_index >= outputs:
            raise ValueError(f"input {self.index} spends output {tx_in.prev_index} of prev_tx, which has {outputs} outputs")
        if self.ip_limit is not None and self.ip_limit < 0:
            raise ValueError(f"ip_limit {self.ip_limit} is negative")

    def evaluate_core(self, quiet: bool = False) -> bool:
        """Evaluate script opcodes and update stack/alt_stack.

        When ``tx_version > 1`` and ``lock_script`` is set, uses Chronicle two-phase
        unlock/lock evaluation. Pass ``tx_version`` for Chronicle opcodes such as OP_VER.
        """

        if self._uses_tx() and self.ip_start is not None:
            raise ValueError("ip_start is not supported with a transaction context")
        if self._uses_tx():
            self._check_tx_args()
        if not self._uses_tx() and self._uses_two_phase() and self.ip_start is not None:
            raise ValueError("ip_start is not supported with two-phase evaluation")

        if self._uses_tx():
            # A script error is a failed input (ValueError); anything else,
            # such as an ip_limit too large for the platform, is the caller's
            # and is raised
            try:
                (self.stack, self.alt_stack, finish_loc, self._ran_to_end, self._final_error) = py_eval_input(
                    self.tx,
                    self.index,
                    self.prev_tx,
                    self.ip_limit,
                )
            except ValueError as e:
                if not quiet:
                    print(f"script_eval exception '{e}'")
                return False
            return True

        try:
            if self._uses_two_phase():
                (self.stack, self.alt_stack, finish_loc, self._ran_to_end) = py_script_eval_two_phase_pystack(
                    self.cmds,
                    self.lock_cmds,
                    self.tx_version,
                    self.z,
                    None,
                    None,
                    self.ip_limit,
                )
            else:
                (self.stack, self.alt_stack, finish_loc) = py_script_eval_pystack(
                    self.cmds,
                    self.ip_start,
                    self.ip_limit,
                    self.z,
                    self.stack,
                    self.alt_stack,
                    self.tx_version,
                )
        except Exception as e:
            if not quiet:
                print(f"script_eval exception '{e}'")
            return False
        return True

    def evaluate(self, quiet: bool = False) -> bool:
        """ evaluate calls Evaluate_core and checks the stack has the correct value on return
            if quiet is true, dont print exceptions
        """
        if not self.evaluate_core(quiet):
            return False

        if self._uses_tx():
            # Stopped at ip_limit: the input has not been checked
            if not self._ran_to_end:
                if not quiet:
                    print("script_eval stopped at ip_limit; use evaluate_core() and get_stack() to inspect it")
                return False
            # Ran to the end: Tx.validate's own final-stack checks
            if self._final_error is not None:
                if not quiet:
                    print(f"script_eval final stack '{self._final_error}'")
                return False
            return True

        if self._uses_two_phase():
            # Stopped at ip_limit: the script has not been checked, as with a
            # transaction. Ran to the end (a limit at or past it, or an
            # OP_RETURN): the final-stack checks have been made.
            if not self._ran_to_end:
                if not quiet:
                    print("script_eval stopped at ip_limit; use evaluate_core() and get_stack() to inspect it")
                return False
            return self._stack_top_is_true()

        # Partial execution for debugging: skip final-stack policy, but the
        # top of the stack must be true.
        if self.ip_limit is not None:
            return self._stack_top_is_true()

        if self.tx_version is not None and self.tx_version > 1:
            return self._stack_top_is_true()

        if self.tx_version == 1 and self.stack.size() != 1:
            return False

        # The top of the stack must be true, as the interpreter reads it. This
        # used to compare the bottom item, which is bytes, with the lists [0]
        # and [], which never matched, so any non-empty stack passed.
        return self._stack_top_is_true()

    def get_stack(self) -> Stack:
        """ Return the data stack as human readable
        """
        return self.stack

    def get_altstack(self) -> Stack:
        """ Return the get_altstack as human readable
        """
        return self.alt_stack

    def get_stack_hex(self) -> List[str]:
        return self.stack.get_stack_hex()

    def set_ip_start(self, start: int) -> None:
        if self._uses_tx():
            raise ValueError("ip_start is not supported with a transaction context")
        self.ip_start = start

    def set_ip_limit(self, limit: int) -> None:
        # As __init__: 0 means no limit, except with a transaction, where it
        # stops before the locking script
        self.ip_limit = limit if limit or self._uses_tx() else None
