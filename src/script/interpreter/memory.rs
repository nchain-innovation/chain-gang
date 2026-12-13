//! The node's limit on the memory a script's stacks use (`LimitedStack`).
//!
//! The node counts each item on the main and alt stacks as its length plus
//! [`STACK_ELEMENT_OVERHEAD`] bytes, against one total for both stacks, and
//! fails a script with `SCRIPT_ERR_STACK_SIZE` once a push or a growing item
//! would take that total over the limit.
//!
//! It checks inside each opcode, as it pushes. Every opcode there grows the
//! total only after it has popped what it consumes. The VERIFY opcodes then
//! push a one-byte result and pop it again, but only after popping at least
//! two items. So within one opcode the total never exceeds the larger of its
//! values before and after the opcode.
//! Checking once after each opcode therefore fails exactly the scripts the
//! node fails. The exception is the allocation itself: `OP_NUM2BIN` can ask
//! for far more than the stacks hold, so it checks its result's size before
//! allocating, through [`StackMemory::check_total`].

use crate::script::stack::Stack;
use crate::util::ChainGangError;

/// The node's per-item overhead in its stack memory count, in bytes
/// (`LimitedVector::ELEMENT_OVERHEAD`). A consensus constant in the node.
pub const STACK_ELEMENT_OVERHEAD: u64 = 32;

/// The node's default limit on stack memory in policy mode after Genesis, in
/// bytes (`DEFAULT_STACK_MEMORY_USAGE_POLICY_AFTER_GENESIS`, 100 MB).
pub const DEFAULT_STACK_MEMORY_USAGE_POLICY: u64 = 100_000_000;

/// The node's default consensus limit after Genesis: none
/// (`DEFAULT_STACK_MEMORY_USAGE_CONSENSUS_AFTER_GENESIS` is `INT64_MAX`).
pub const DEFAULT_STACK_MEMORY_USAGE_CONSENSUS: u64 = u64::MAX;

/// How far below the top an opcode other than `OP_ROLL` can change the main
/// stack without popping down to there first (`OP_2ROT` reaches the sixth item).
const MAX_REACH: usize = 6;

/// Memory used by the items of a stack.
pub(crate) fn stack_usage(stack: &Stack) -> u64 {
    stack.iter().map(|item| item_usage(item)).sum()
}

fn item_usage(item: &[u8]) -> u64 {
    item.len() as u64 + STACK_ELEMENT_OVERHEAD
}

fn too_much(total: u64, limit: u64) -> ChainGangError {
    ChainGangError::ScriptError(format!(
        "Stack memory usage {total} exceeds the limit of {limit} bytes"
    ))
}

/// Running count of the memory the main and alt stacks use.
///
/// It keeps, for each stack, the usage of the items below each position, so
/// that after an opcode only the positions the opcode can have changed need
/// counting again. That costs as much as the opcode's own work.
pub(crate) struct StackMemory {
    limit: u64,
    /// Usage carried from an earlier script that is on neither stack now
    baseline: u64,
    /// `main[i]` is the usage of the main stack's items below position `i`
    main: Vec<u64>,
    alt: Vec<u64>,
}

/// Where an opcode can have changed the stacks, taken before it runs.
pub(crate) struct Mark {
    main_floor: usize,
    alt_len: usize,
}

impl StackMemory {
    /// Counts the stacks an evaluation starts with, failing if they are
    /// already over the limit.
    pub(crate) fn new(
        limit: u64,
        baseline: u64,
        stack: &Stack,
        alt_stack: &Stack,
    ) -> Result<Self, ChainGangError> {
        let mut memory = StackMemory {
            limit,
            baseline,
            main: vec![0],
            alt: vec![0],
        };
        memory.sync_from(stack, alt_stack, 0, 0)?;
        Ok(memory)
    }

    /// Total usage of both stacks, with the baseline.
    pub(crate) fn total(&self) -> u64 {
        self.baseline + self.main[self.main.len() - 1] + self.alt[self.alt.len() - 1]
    }

    /// Fails if `total` would be over the limit; for an opcode to call before
    /// it allocates.
    pub(crate) fn check_total(&self, total: u64) -> Result<(), ChainGangError> {
        if total > self.limit {
            return Err(too_much(total, self.limit));
        }
        Ok(())
    }

    /// Records where `opcode` can change the stacks, before it runs. `roll_depth`
    /// is `OP_ROLL`'s operand, if `opcode` is `OP_ROLL` and it can be read.
    pub(crate) fn mark(&self, stack: &Stack, alt_stack: &Stack, roll_depth: Option<usize>) -> Mark {
        let len = stack.len();
        let main_floor = match roll_depth {
            // OP_ROLL pops n, then moves the item n below the new top
            Some(n) => len.saturating_sub(2).saturating_sub(n),
            None => len.saturating_sub(MAX_REACH),
        };
        Mark {
            main_floor,
            alt_len: alt_stack.len(),
        }
    }

    /// Counts the stacks again after an opcode, failing if they are over the
    /// limit.
    pub(crate) fn update(
        &mut self,
        mark: Mark,
        stack: &Stack,
        alt_stack: &Stack,
    ) -> Result<(), ChainGangError> {
        // Below `main_floor` an opcode can only have popped. If it popped
        // further down, it pushed at most two items after (no opcode pops more
        // than six and then pushes more than two), so the stack below
        // `len - 2` is as it was.
        let main_from = mark.main_floor.min(stack.len().saturating_sub(2));
        // The alt stack changes only at its top, by one push or pop.
        let alt_from = mark.alt_len.min(alt_stack.len());
        self.sync_from(stack, alt_stack, main_from, alt_from)
    }

    fn sync_from(
        &mut self,
        stack: &Stack,
        alt_stack: &Stack,
        main_from: usize,
        alt_from: usize,
    ) -> Result<(), ChainGangError> {
        resync(&mut self.main, stack, main_from);
        resync(&mut self.alt, alt_stack, alt_from);
        self.check_total(self.total())
    }
}

/// Recounts `prefix` for `stack` from position `from` up.
fn resync(prefix: &mut Vec<u64>, stack: &Stack, from: usize) {
    let from = from.min(prefix.len() - 1).min(stack.len());
    prefix.truncate(from + 1);
    let mut sum = prefix[from];
    for item in &stack[from..] {
        sum += item_usage(item);
        prefix.push(sum);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_items_and_overhead() {
        let stack = vec![vec![], vec![1; 10]];
        let alt = vec![vec![2; 5]];
        let memory = StackMemory::new(u64::MAX, 7, &stack, &alt).unwrap();
        assert_eq!(memory.total(), 7 + 32 + 42 + 37);
        assert_eq!(stack_usage(&stack), 32 + 42);
    }

    #[test]
    fn update_recounts_what_an_opcode_can_change() {
        let full = |stack: &Stack, alt: &Stack| stack_usage(stack) + stack_usage(alt);
        let start: Stack = (0..12).map(|i| vec![i as u8; i * 3]).collect();
        let alt: Stack = vec![vec![9; 4]];
        // Each change: what an opcode could do to the stacks, and OP_ROLL's depth
        type Change = fn(&mut Stack, &mut Stack);
        let changes: [(Change, Option<usize>); 6] = [
            // OP_CHECKMULTISIG pops deep, then pushes one item
            (
                |s, _| {
                    s.truncate(3);
                    s.push(vec![1; 50]);
                },
                None,
            ),
            // ... or none, for OP_CHECKMULTISIGVERIFY
            (|s, _| s.truncate(2), None),
            // OP_2ROT moves the sixth item to the top
            (
                |s, _| {
                    let x = s.remove(s.len() - 6);
                    s.push(x);
                },
                None,
            ),
            // OP_ROLL pops its operand, 7, and moves the item 7 below the top
            (
                |s, _| {
                    s.pop();
                    let x = s.remove(s.len() - 8);
                    s.push(x);
                },
                Some(7),
            ),
            // OP_TOALTSTACK and OP_FROMALTSTACK
            (|s, a| a.push(s.pop().unwrap()), None),
            (|s, a| s.push(a.pop().unwrap()), None),
        ];
        for (change, roll_depth) in changes {
            let mut memory = StackMemory::new(u64::MAX, 0, &start, &alt).unwrap();
            let (mut stack, mut alt) = (start.clone(), alt.clone());
            let mark = memory.mark(&stack, &alt, roll_depth);
            change(&mut stack, &mut alt);
            memory.update(mark, &stack, &alt).unwrap();
            assert_eq!(memory.total(), full(&stack, &alt));
        }
    }

    #[test]
    fn fails_over_the_limit_only() {
        let stack = vec![vec![1; 68]];
        assert!(StackMemory::new(100, 0, &stack, &vec![]).is_ok());
        assert!(StackMemory::new(99, 0, &stack, &vec![]).is_err());
        let memory = StackMemory::new(100, 0, &vec![], &vec![]).unwrap();
        assert!(memory.check_total(100).is_ok());
        assert!(memory.check_total(101).is_err());
    }
}
