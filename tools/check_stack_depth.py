#!/usr/bin/env python3
"""Worst-case stack depth gate for the ARM firmware image.

check_sram_budget.py sees single frames. A chain of frames is what overflows:
the firmware runs on the gap between _ebss and _stack, and nothing stops a
deep call chain from writing into .bss (the stack protector only checks a
canary inside each frame).

This tool reads the linked image, so it measures the code that ships:

  * Frames come from the disassembly (arm-none-eabi-objdump -d). Every
    instruction that moves SP is simulated per function. An SP write the
    tool does not understand is an error, never a guess.
  * Calls come from bl/blx and tail branches. Indirect calls are wired in
    tools/stack-depth.json. Every function with an indirect call needs an
    entry there, and every function whose address is stored in the image must
    be a wired target or be excluded with a reason, so a new function pointer
    fails the gate until someone decides where it is called from.
  * Flags carry runtime facts along a chain: the shared decode buffer is held
    by at most one message handler or U2F session, and polls below the main
    loop are in tiny mode, which never dispatches. That keeps the real nesting
    (handler -> confirm -> usbPoll -> U2F busy reply) without unbounded
    recursion. Bounded recursion is declared with its source limit; any other
    cycle is an error.
  * Chains start at the thread entry. Every fsm_msg* handler and U2F/CTAP
    entry is reported with the stack already in use when it is called.
    User-mode interrupts (timer, button) run on the same stack below whatever
    they interrupted, so their own worst chain plus the exception frames is
    added to the thread worst case.
  * With --su-tar, every simulated frame is checked against GCC's
    -fstack-usage record for the same function and must not be smaller.

Usage:
  check_stack_depth.py --elf bin/firmware.keepkey.elf \
      --disasm bin/firmware.keepkey.dis --config tools/stack-depth.json \
      [--su-tar bin/stack-usage.tgz --lto-map bin/firmware.keepkey.map]
"""

import argparse
import bisect
from fnmatch import fnmatchcase
import json
import re
import struct
import sys

COND = {"eq", "ne", "cs", "cc", "hs", "lo", "mi", "pl", "vs", "vc", "hi",
        "ls", "ge", "lt", "gt", "le", "al"}
# Longest first so "blt" parses as b+lt and "bleq" as bl+eq.
BASES = sorted((
    "push", "pop", "stmdb", "stmfd", "ldmia", "ldmfd", "ldm", "add", "addw",
    "sub", "subw", "mov", "ldr", "str", "strd", "ldrd", "bx", "blx", "bl",
    "b", "cbz", "cbnz", "tbb", "tbh"), key=len, reverse=True)
HEADER = re.compile(r"^([0-9a-f]+) <(.+)>:$")
INSN = re.compile(r"^\s*([0-9a-f]+):\t(\S+)(?:\t(.*))?$")
TARGET = re.compile(r"(?:^|, )([0-9a-f]+)(?: <[^>]*>)?$")
COMMENT = re.compile(r"\t[;@] .*$")
ALIASES = {"r10": "sl", "r11": "fp", "r12": "ip"}
REG = re.compile(r"^(r\d+|sl|fp|ip|lr)$")
# Instructions whose first operand is read, not written.
READS_FIRST = {"str", "strd", "strb", "strh", "cmp", "cmn", "tst", "teq",
               "push", "bx", "blx", "cbz", "cbnz", "stmia", "stm", "stmea",
               "stmdb", "stmfd", "svc", "msr"}


# Boot selects the thread stack. Handler context switches are outside
# thread frames (exception overhead is charged separately in analyse).
STACK_CONTEXT = {
    "control": {"reset_handler", "main", "svhandler_start_firmware"},
    "psp": {"reset_handler", "svhandler_start_firmware"},
    "msp": {"svhandler_start_firmware"},
}
for stack in ("msp", "psp"):
    STACK_CONTEXT[stack].update({"exti9_5_isr", "tim4_isr", "mem_manage_handler",
                                 "svhandler_button_usr_return", "svhandler_timer_usr_return"})


class Failure(Exception):
    pass


def split_mnemonic(mnemonic):
    """'ldmia.w' -> ('ldmia', ''), 'popeq' -> ('pop', 'eq'), 'bls' -> ('b', 'ls')."""
    word = mnemonic.split(".", 1)[0]
    for base in BASES:
        if word == base:
            return base, ""
        if word.startswith(base) and word[len(base):] in COND:
            return base, word[len(base):]
    if word.endswith("s") and word[:-1] in ("add", "sub", "mov"):
        return word[:-1], ""  # flag-setting form, same SP effect
    return word, ""


def reg_list(operands):
    inner = operands[operands.index("{") + 1:operands.index("}")]
    regs = []
    for part in (p.strip() for p in inner.split(",")):
        if "-" in part:
            names = [ALIASES.get(f"r{i}", f"r{i}") for i in range(13)] + ["sp", "lr", "pc"]
            lo, hi = (names.index(x) for x in part.split("-"))
            regs += names[lo:hi + 1]
        elif part:
            regs.append(part)
    return regs


def base_name(name):
    """'make_credential.constprop.0' -> 'make_credential'."""
    return name.split("@", 1)[0].split(".", 1)[0]


def matches(name, patterns):
    return any(fnmatchcase(base_name(name), p) or fnmatchcase(name, p)
               for p in patterns)


def matches_any(names, patterns):
    return any(matches(n, patterns) for n in names)


class Function:
    def __init__(self, name, addr, aliases=()):
        self.name = name
        self.addr = addr
        self.aliases = list(aliases) or [name]
        self.peak = 0
        self.calls = []      # (depth at call, target address)
        self.branches = []   # (depth at branch, target address)
        self.indirect = []   # (depth at call, instruction address)
        self.unresolved = set()
        self.missing_table = False
        self.error = None    # first instruction the scan could not model


class FunctionScan:
    """Simulates SP through one function in address order.

    Depth counts the bytes the function holds below its entry SP. Branch
    targets inherit the depth of the branch. After an unconditional exit the
    next instruction starts at the depth in force before the SP releases that
    led to it. This fallback can inflate dead code. It cannot certify an
    incoming edge. Direct joins require a bound on every path, back edges
    must preserve it, and switches use a whole-frame bound independent of
    address order. A restore needs a proven copy or a declared bound.
    """

    def __init__(self, func, dynamic=None):
        self.f = func
        self.dynamic = dynamic   # declared bound for a variable-size frame
        self.depth = 0
        self.dead = False        # the previous instruction never falls through
        self.unwind_from = None  # depth before the releases since the last push
        self.entries = {}       # instruction -> (depth, saved SP copies)
        self.flow = {}          # address -> (release, branch, fallthrough)
        self.recheck = self.restore = self.changed_copies = False
        self.tables = {}
        self.data = {}
        self.recent = []
        self.falls = True
        self.pending = {}        # forward target -> incoming states
        self.saved = {}          # register -> depth of the SP copy it holds

    def error(self, addr, text, ops):
        raise Failure(f"{self.f.name}+0x{addr - self.f.addr:x} "
                      f"(0x{addr:08x}): {text}: {ops}")

    def step(self, addr, mnemonic, ops):
        if addr in self.pending:
            self.falls = True
            incoming = self.pending.pop(addr)
            if not self.dead:
                incoming.append((self.depth, self.saved))
            self.depth, self.saved = incoming.pop()
            # A restore is bounded only if every path tracks its source.
            for depth, saved in incoming:
                self.depth = max(self.depth, depth)
                self.saved = {r: max(d, saved[r]) for r, d in self.saved.items()
                              if r in saved}
            self.unwind_from = None
        self.dead = False
        self.entries[addr] = self.depth, self.saved.copy()
        base, cond = split_mnemonic(mnemonic)
        ops = re.sub(r"\br1[012]\b", lambda m: ALIASES[m[0]], ops)
        first = ops.split(",", 1)[0].strip()
        # Trust only explicit copy producers below. An arbitrary instruction
        # can write multiple operands, a register list or an addressing base.
        if re.search(r"\br1[345]\b|{[^}]*\bsp\b", ops.split(" <", 1)[0]) or base.startswith(
                ("vpush", "vpop", "rfe", "srs")) or (
                base.startswith("msr") and first.lower() in ("msp", "psp", "control")
                and self.f.name not in STACK_CONTEXT[first.lower()]):
            self.error(addr, "unsupported stack register", ops)
        wb = re.search(r"\[(\w+)[^\]]*\](?:!|,)", ops)
        if wb and wb[1] == "sp" and not (base in ("str", "strd", "ldr", "ldrd")
                and re.search(r"\[sp(, #-?\d+\]!|\], #-?\d+)$", ops)):
            self.error(addr, "unhandled SP writeback", ops)
        if first == "sp" and base.startswith("ldr"):
            self.error(addr, "untracked SP load", ops)
        if first == "sp!" and base not in ("stmdb", "stmfd", "ldmia", "ldmfd", "ldm"):
            self.error(addr, "unhandled SP writeback", ops)
        release = None           # bytes SP moves up (negative: allocation)
        exits = False
        target = None

        if base in ("push", "pop"):
            regs = reg_list(ops)
            release = 4 * len(regs) * (-1 if base == "push" else 1)
            if base == "pop":
                exits = "pc" in regs
                for r in regs:
                    self.saved.pop(r, None)
        elif base in ("stmdb", "stmfd", "ldmia", "ldmfd", "ldm") and \
                first.startswith("sp"):
            if first != "sp!":
                self.error(addr, "SP block transfer without writeback", ops)
            regs = reg_list(ops)
            release = 4 * len(regs) * (-1 if base.startswith("stm") else 1)
            if base.startswith("ldm"):
                exits = "pc" in regs
                for r in regs:
                    self.saved.pop(r, None)
        elif base in ("add", "addw", "sub", "subw") and first == "sp":
            m = re.fullmatch(r"sp, (?:sp, )?#(\d+)", ops)
            if not m:
                self.error(addr, "SP adjusted by a non-constant", ops)
            release = int(m.group(1)) * (1 if base.startswith("add") else -1)
        elif base == "mov" and first == "sp":
            src = ops.split(",", 1)[1].strip()
            self.restore = True
            if src in self.saved:
                release = self.depth - self.saved[src]
            elif self.dynamic is not None:
                release = -self.dynamic  # variable-size allocation, bounded
            else:
                self.error(addr, "SP set from an untracked register", ops)
        elif base in ("str", "strd", "ldr", "ldrd") and \
                re.search(r"\[sp(, #-?\d+\]!|\], #-?\d+)$", ops):
            release = int(re.search(r"#(-?\d+)\]?!?$", ops).group(1))
            if first == "pc" and (base != "ldr" or not ops.endswith("[sp], #4")):
                self.error(addr, "unproven return", ops)
            if base.startswith("ldr"):
                exits = first == "pc"
                self.saved.pop(first, None)
        elif base == "mov" and REG.match(first) and ops.endswith(", sp"):
            self.saved[first] = self.depth
        elif base in ("add", "addw") and REG.match(first) and \
                re.fullmatch(r"\S+, sp, #\d+", ops):
            self.saved[first] = self.depth - int(ops.rsplit("#", 1)[1])
        elif base in ("add", "addw", "sub", "subw") and REG.match(first) and \
                re.fullmatch(r"(\S+), (?:(\S+), )?#\d+", ops) and \
                (re.fullmatch(r"(\S+), (?:(\S+), )?#\d+", ops).group(2)
                 or first) in self.saved:
            # A frame pointer moved by a constant still tracks SP.
            src = re.fullmatch(r"(\S+), (?:(\S+), )?#\d+", ops).group(2) or first
            n = int(ops.rsplit("#", 1)[1])
            self.saved[first] = self.saved[src] + (n if base.startswith("sub")
                                                   else -n)
        elif base == "mov" and REG.match(first) and \
                ops.split(",", 1)[1].strip() in self.saved:
            self.saved[first] = self.saved[ops.split(",", 1)[1].strip()]
        elif first in ("sp", "sp!") and base not in READS_FIRST:
            self.error(addr, "unhandled SP write", f"{mnemonic} {ops}")
        elif base not in READS_FIRST:
            for reg in re.findall(r"\b\w+\b", ops.partition("[")[0]):
                self.saved.pop(reg, None)
            if base.startswith("ldm") and "{" in ops:
                for r in reg_list(ops):
                    self.saved.pop(r, None)

        # Keep pointer arithmetic in the signed half-range. E.g. adding
        # 0xffffff00 actually moves a stack address DOWN by 256.
        if first in self.saved and abs(self.saved[first]) >= 2**31:
            del self.saved[first]
        if wb:
            self.saved.pop(wb[1], None)
        if first.endswith("!"):
            self.saved.pop(first[:-1], None)
        if base == "ldrd":
            self.saved.pop(ops.split(", ")[1], None)
        if base in ("bl", "blx"):
            for reg in ("r0", "r1", "r2", "r3", "ip", "r12", "lr"):
                self.saved.pop(reg, None)
        if base.startswith(("ldrd", "vmov")) and re.match(r"[^,]+, (sp|pc)\b", ops):
            self.error(addr, "unsupported second destination", ops)
        if base.startswith("ldm") and "pc" in ops and not exits:
            self.error(addr, "unhandled block load to PC", ops)
        if cond:
            # Skipped, the instruction leaves each copy as it was; taken, a
            # return leaves the function. Keep the deeper copy, or none.
            old = self.entries[addr][1]
            self.saved = old.copy() if exits else {
                r: max(d, old[r]) for r, d in self.saved.items() if r in old}
        if release is not None:
            if cond:
                # A conditional return leaves the fall-through depth alone.
                # Any other conditional SP move is not modelled.
                if not exits:
                    self.error(addr, "conditional SP adjustment", ops)
                release = 0
            if release > 0 and self.unwind_from is None:
                self.unwind_from = self.depth
            elif release < 0:
                self.unwind_from = None
            if abs(release) >= 2**31:
                self.error(addr, "wrapped SP adjustment", ops)
            self.depth -= release
            if self.depth < 0:
                self.error(addr, "SP above function entry", ops)
            self.f.peak = max(self.f.peak, self.depth)

        if exits:
            if not cond:
                self.leave()
        elif base == "bl" or (base == "blx" and TARGET.search(ops)):
            self.f.calls.append((self.depth, int(TARGET.search(ops).group(1), 16)))
        elif base == "blx" or (base == "bx" and ops != "lr"):
            self.f.indirect.append((self.depth, addr))
            if base == "bx" and not cond:
                self.leave()
        elif base == "bx":
            if not cond:
                self.leave()
        elif base in ("b", "cbz", "cbnz"):
            target = int(TARGET.search(ops).group(1), 16)
            self.f.branches.append((self.depth, target))
            if target > addr:
                self.pending.setdefault(target, []).append(
                    (self.depth, self.saved.copy()))
            elif target >= self.f.addr:
                # The scan will not revisit this call path. Require its entry
                # state to be stable, including SP copies if SP is restored.
                entry = self.entries.get(target)
                if entry is None:
                    self.error(addr, "unknown backward branch target", ops)
                if self.depth > entry[0]:
                    self.recheck = True
                if self.saved != entry[1]:
                    self.changed_copies = True
            if base == "b" and not cond:
                self.leave()
        elif base in ("tbb", "tbh") or (base == "ldr" and first == "pc"):
            size = {"tbb": 1, "tbh": 2, "ldr": 4}[base]
            if not re.fullmatch({1: r"\[pc, \w+\]", 2: r"\[pc, \w+, lsl #1\]",
                                 4: r"pc, \[\w+, \w+, lsl #2\]"}[size], ops):
                self.error(addr, "unhandled table branch", ops)
            self.tables[addr] = size, ops, self.recent
            # finish() bounds the whole function independently of arm order.
            self.unwind_from = None
            self.dead = True
        elif first == "pc":
            self.error(addr, "unhandled write to PC", f"{mnemonic} {ops}")

        self.recent = self.recent[-2:] + [(addr, base + cond, ops)]
        if base != "nop":
            self.falls = not self.dead
        self.flow[addr] = release or 0, target, not self.dead

    def finish(self):
        if not self.flow and not self.f.error:
            raise Failure(f"{self.f.name}: empty disassembly")
        if self.f.error:
            return
        # Every direct edge must enter an instruction at its recorded
        # bound. Graph checks external targets against function starts.
        end = max(self.flow, default=0)
        if any(t <= end or t in self.data for t in self.pending):
            self.f.error = f"{self.f.name}: branch into data or missing instruction"
            return
        if self.tables:
            # A table can enter any arm, including an earlier one for an
            # absolute .word table. Prove each allocation executes at most
            # once, then ignore ALL releases, even for tail calls.
            alloc = {a: -r for a, (r, _, _) in self.flow.items() if r < 0}
            last = max(alloc, default=-1)
            if not self.local_tables(last):
                self.f.error = f"{self.f.name}: unproven switch target"
                return
            if (self.restore or min(self.tables) <= last or
                    any(self.f.addr <= t <= last and t <= a
                        for a, (_, t, _) in self.flow.items() if t is not None)):
                self.f.error = f"{self.f.name}: unproven switch frame"
                return
            self.f.peak = sum(alloc.values())
            for edges in (self.f.calls, self.f.indirect, self.f.branches):
                edges[:] = [(self.f.peak, t) for _, t in edges]
            return
        if self.restore and self.changed_copies:
            self.f.error = f"{self.f.name}: ambiguous backward branch SP copies"
        if not self.recheck or self.f.error:
            return
        # A block after a return may have inherited an inflated frame (e.g.
        # newlib strchr). Prove the linear bounds from entry using constant
        # SP deltas and direct edges only. Never guess switch or restore state.
        if not self.restore:
            last = max(self.flow)
            following = dict(zip(self.flow, list(self.flow)[1:]))
            pending = [(self.f.addr, 0)]
            seen = {}
            while pending:
                addr, depth = pending.pop()
                if addr not in self.flow or not 0 <= depth <= self.entries[addr][0]:
                    break
                if addr in seen:
                    if seen[addr] != depth:
                        break
                    continue
                seen[addr] = depth
                release, target, falls = self.flow[addr]
                if target is not None and self.f.addr <= target <= last:
                    pending.append((target, depth - release))
                if falls and addr in following:
                    pending.append((following[addr], depth - release))
            else:
                return
        self.f.error = f"{self.f.name}: unproven backward branch depth"

    def local_tables(self, last):
        # GCC cmp/bhi/[adr]/dispatch. Only the guarded entries are targets:
        # unrelated literal pools can immediately follow the last case.
        targets = {t for _, t in self.f.branches}
        guarded = set()
        for addr, (size, ops, history) in self.tables.items():
            start = (addr + 7) & ~3 if size == 4 else addr + 4
            if start not in self.data:
                self.f.missing_table = True  # a fragment cannot certify the graph
                continue
            base, index = ops.split("[")[1].rstrip("]").split(", ")[:2]
            guarded.add(addr)
            if size == 4:
                if not history or history[-1][1] not in ("add", "addw") or (
                        history[-1][2] != f"{base}, pc, #4" or base == index or
                        (history[-1][0] & ~3) + 8 != start):
                    return False
                guarded.add(history[-1][0])
                history = history[:-1]
            if len(history) < 2 or history[-1][1] != "bhi" or history[-2][1] != "cmp":
                return False
            guarded.add(history[-1][0])
            limit = re.fullmatch(index + r", #(\d+)", history[-2][2])
            if not limit:
                return False
            for i in range(int(limit[1]) + 1):
                try:
                    value = int.from_bytes(bytes(self.data[start + size * i + j]
                                                 for j in range(size)), "little")
                except KeyError:
                    return False
                target = value - 1 if size == 4 else start + 2 * value
                if target not in self.flow or target <= last:
                    return False
                targets.add(target)
        return not targets & guarded

    def leave(self):
        if self.unwind_from is not None:
            self.depth = self.unwind_from
        self.unwind_from = None
        self.dead = True


def instruction_test(marks, extents):
    """Return a test for 'the word at this address is a Thumb instruction'.

    marks are the mapping symbols as (address, name) and extents the function
    (start, end) pairs. An instruction lies inside a function after a $t
    mark. Literal pools sit under $d and tables outside every function, so
    no stored pointer is skipped, while an instruction whose encoding equals
    a function address is no longer taken for one."""
    marks, extents = sorted(marks), sorted(extents)
    mark_at = [addr for addr, _ in marks]
    start_at = [start for start, _ in extents]

    def test(addr):
        m = bisect.bisect_right(mark_at, addr) - 1
        f = bisect.bisect_right(start_at, addr) - 1
        return (m >= 0 and marks[m][1].split(".")[0] == "$t" and
                f >= 0 and addr < extents[f][1])
    return test


def stored_pointers(data, base, is_code, aligned_objects=()):
    """Scan packed data too, but never combine a literal with Thumb bytes."""
    for off in range(len(data) - 3):
        value = struct.unpack_from("<I", data, off)[0]
        if not value & 1:
            continue
        addr = base + off
        # Only ignore windows wholly inside a known, naturally aligned
        # object. Keep aligned pointers and packed pointers everywhere else.
        if addr % 4 and any(lo <= addr and addr + 4 <= hi for lo, hi in aligned_objects):
            continue
        if not any(is_code(addr + i) for i in range(4)):
            yield value & ~1


def read_elf(path, byte_tables=None, data_objects=(), aligned_arrays=None):
    """Function symbols, RAM symbols, and every word that could be a code
    address (odd, so a Thumb function pointer) stored in a loaded section,
    outside the named byte tables and the data objects matching a pattern.
    For arrays of known, word-aligned records also verify the record size."""
    byte_tables = byte_tables or {}
    from elftools.elf.elffile import ELFFile  # pip install pyelftools

    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        if elf["e_type"] != "ET_EXEC":
            raise Failure("expected linked firmware")
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            raise Failure(f"{path} has no .symtab")
        funcs = {}       # address -> [names]
        objects = set()  # addresses that start data, not code
        ram = {}
        marks, extents = [], []
        tables = set()
        aligned_objects = []
        for sym in symtab.iter_symbols():
            kind = sym["st_info"]["type"]
            if kind == "STT_FUNC" and sym["st_value"]:
                start = sym["st_value"] & ~1
                funcs.setdefault(start, []).append(sym.name)
                extents.append((start, start + sym["st_size"]))
            elif kind == "STT_OBJECT":
                objects.add(sym["st_value"])
            elif sym.name[:2] in ("$t", "$d", "$a"):
                marks.append((sym["st_value"], sym.name))
            if sym.name in byte_tables:  # assembly symbols carry no size
                tables.update(range(sym["st_value"],
                                    sym["st_value"] + byte_tables[sym.name]))
            elif kind == "STT_OBJECT" and any(
                    fnmatchcase(sym.name, p) for p in data_objects):
                tables.update(range(sym["st_value"],
                                    sym["st_value"] + sym["st_size"]))
            if kind == "STT_OBJECT" and aligned_arrays and sym.name in aligned_arrays:
                stride = aligned_arrays[sym.name]
                start, size = sym["st_value"], sym["st_size"]
                if (type(stride) is not int or stride <= 0 or stride % 4 or
                        start % 4 or not size or size % stride):
                    raise Failure(f"{sym.name}: invalid word-aligned array layout")
                aligned_objects.append((start, start + size))
            if sym.name in ("_ebss", "_stack"):
                ram[sym.name] = sym["st_value"]
        missing = {"_ebss", "_stack"} - set(ram)
        if missing:
            raise Failure(f"{path} missing symbols: {sorted(missing)}")
        # A configured table that is not in the image would silently stop
        # excluding its bytes: its absence is an error, not a skip.
        absent = set(byte_tables) - {sym.name for sym in symtab.iter_symbols()}
        if absent:
            raise Failure(f"{path} missing byte tables: {sorted(absent)}")
        stored = set()
        required = set()
        is_code = instruction_test(marks, extents)
        for section in elf.iter_sections():
            if not section["sh_flags"] & 2 or section["sh_type"] == "SHT_NOBITS":
                continue
            data = section.data()
            off = 0
            while off + 2 <= len(data):
                addr = section["sh_addr"] + off
                if is_code(addr):
                    required.add(addr)
                    # Thumb-2 wide encodings start with 11101, 11110 or 11111.
                    if data[off + 1] >= 0xe8:
                        off += 2
                off += 2
            stored.update(stored_pointers(
                data, section["sh_addr"],
                lambda addr: is_code(addr) or addr in tables, aligned_objects))
    return funcs, objects, ram, stored, required


def parse_disassembly(lines, funcs, objects=(), dynamic=None, required=None):
    """Scan objdump -d output into Function records keyed by address."""
    lines = [COMMENT.sub("", raw.rstrip("\n")) for raw in lines]
    # Assembly routines often lack a function type; a label that bl/blx
    # reaches starts a function too.
    called = {int(m.group(1), 16) for m in (
        re.search(r"\tblx?\t([0-9a-f]+) <", line) for line in lines) if m}
    by_addr = {}
    current = scan = None
    for line in lines:
        header = HEADER.match(line)
        if header:
            addr = int(header.group(1), 16)
            if scan and (addr in funcs or addr in called or addr in objects):
                scan.finish()
                if not current.error and any(t < addr for t in scan.pending):
                    current.error = f"{current.name}: missing branch target"
                if not current.error and scan.falls and scan.flow and addr - max(scan.flow) <= 4:
                    current.error = f"{current.name}: fall-through across symbol boundary"
            if addr in funcs or addr in called:
                names = sorted(funcs.get(addr, [header.group(2)]))
                name = header.group(2) if header.group(2) in names else names[0]
                current = by_addr.setdefault(addr, Function(name, addr, names))
                scan = FunctionScan(current, (dynamic or {}).get(base_name(name)))
            elif addr in objects:
                current = scan = None
            continue
        insn = INSN.match(line)
        # objdump prints "..." for the zero padding it skips between functions.
        if scan and not insn and line.strip() not in ("", "...") and not line.startswith("Disassembly of section "):
            raise Failure(f"{current.name}: unparsed line {line!r}")
        if insn and scan and required is not None and not insn[2].startswith("."):
            required.discard(int(insn[1], 16))
        if not insn or scan is None or current.error:
            continue
        mnemonic = insn.group(2)
        if mnemonic.startswith("."):
            size = {".word": 4, ".short": 2, ".byte": 1}.get(mnemonic)
            if size and insn[3]:
                data = int(insn[3].split()[0], 0).to_bytes(size, "little")
                scan.data.update(enumerate(data, int(insn[1], 16)))
            continue
        try:
            scan.step(int(insn.group(1), 16), mnemonic,
                      (insn.group(3) or "").strip())
        except (AttributeError, ValueError) as exc:
            raise Failure(f"{current.name}: malformed instruction {line!r}") from exc
        except Failure as exc:
            # Only fatal if a chain reaches it (handler-mode code does not).
            current.error = str(exc)
    if scan:
        scan.finish()
        if scan.pending and not current.error:
            # Targets past the last symbol can still be external in a
            # disassembly fragment. Graph must reject them in a full image.
            current.unresolved = set(scan.pending)
    if required:
        raise Failure(f"missing instruction at {min(required):x}")
    if not by_addr:
        raise Failure("no functions found in the disassembly")
    # Static functions can share a name; keep every key unique.
    counts = {}
    for f in by_addr.values():
        counts[f.name] = counts.get(f.name, 0) + 1
    for f in by_addr.values():
        if counts[f.name] > 1:
            f.name = f"{f.name}@{f.addr:x}"
    return by_addr


def cross_check_frames(by_addr, frames):
    """Compare simulated frames with GCC's -fstack-usage records.

    frames: (bytes, "file.c:line:col:function", qualifier) as returned by
    check_sram_budget.largest_frames(). A record is compared when its name
    picks out exactly one function. The simulation must never be smaller.
    """
    exact, base = {}, {}
    for f in by_addr.values():
        for name in f.aliases:
            exact.setdefault(name, set()).add(f)
            base.setdefault(base_name(name), set()).add(f)
    compared, short = set(), []
    for size, location, _ in frames:
        name = location.rsplit(":", 1)[-1]
        found = exact.get(name) or base.get(base_name(name)) or set()
        if len(found) != 1:
            continue
        f = next(iter(found))
        if f.error:
            continue
        compared.add(f.addr)
        if f.peak < size:
            short.append(f"{f.name} {f.peak} B < {size} B ({location})")
    return len(compared), short


class Graph:
    """Call graph over (function, flags raised, recursion counts) states."""

    def __init__(self, by_addr, config, stored):
        self.by_addr = by_addr
        self.starts = sorted(by_addr)
        self.funcs = {f.name: f for f in by_addr.values()}
        self.config = config
        self.edges = {name: [] for name in self.funcs}  # (depth, callee)
        self.every = [n for f in by_addr.values() for n in f.aliases]
        self.stale = []
        for f in by_addr.values():
            if f.missing_table:
                raise Failure(f"{f.name}: missing switch table")
            for depth, target in f.calls:
                self.edges[f.name].append((depth, self.resolve(f, target)))
            for depth, target in f.branches:
                if target in f.unresolved:
                    raise Failure(f"{f.name}: missing branch target 0x{target:x}")
                if self.containing(target) is not f:  # tail call
                    self.edges[f.name].append((depth, self.resolve(f, target)))
        self.wire_indirect(stored)
        # A flag is raised by taking any of its set_by edges and then blocks
        # its blocks edges deeper in the same chain (blocks default to set_by:
        # a resource that can be held once per chain).
        self.flags = [(flag, spec["set_by"], spec.get("blocks", spec["set_by"]))
                      for flag, spec in config.get("flags", {}).items()]
        self.bounds = [(spec["function"], spec["max_depth"])
                       for spec in config.get("recursion", [])]
        for pattern, _ in self.bounds:
            self.check_pattern(pattern)
        for _, set_by, blocks in self.flags:
            for caller, callee in set_by + blocks:
                self.check_pattern(caller)
                self.check_pattern(callee)
        self.memo = {}

    def containing(self, addr):
        i = bisect.bisect_right(self.starts, addr) - 1
        return self.by_addr[self.starts[i]] if i >= 0 else None

    def resolve(self, caller, target):
        callee = self.containing(target)
        if callee is None:
            raise Failure(f"{caller.name} calls 0x{target:08x}, "
                          "outside every function")
        if target != callee.addr:
            raise Failure(f"{caller.name}: unproven interior entry to {callee.name}")
        return callee.name

    def check_pattern(self, pattern):
        """A pattern that matches nothing is reported (other variants)."""
        if not matches_any(self.every, [pattern]):
            self.stale.append(pattern)

    def wire_indirect(self, stored):
        """Charge all configured matches, even for register-built addresses."""
        spec = self.config["indirect"]
        wired = set()
        taken = sorted((self.by_addr[a] for a in stored if a in self.by_addr),
                       key=lambda f: f.addr)
        for f in self.by_addr.values():
            if not f.indirect:
                continue
            keys = [k for k in spec if matches(f.name, [k])]
            if not keys:
                raise Failure(
                    f"{f.name} makes an indirect call at "
                    + ", ".join(f"0x{a:08x}" for _, a in f.indirect)
                    + ": wire its targets in the stack-depth config")
            depth = max(d for d, _ in f.indirect)
            for key in keys:
                wired.update(spec[key]["targets"])
                for callee in self.by_addr.values():
                    if matches_any(callee.aliases, spec[key]["targets"]):
                        self.edges[f.name].append((depth, callee.name))
        excluded = [p for entry in self.config.get("not_called", {}).values()
                    for p in entry["functions"]]
        for pattern in list(spec) + sorted(wired) + excluded:
            self.check_pattern(pattern)
        loose = [f.name for f in taken
                 if not matches_any(f.aliases, wired.union(excluded))]
        if loose:
            raise Failure(
                "functions whose address is stored in the image are neither "
                "wired as an indirect call target nor excluded in the "
                "stack-depth config: " + ", ".join(loose))

    def successors(self, state):
        name, flags, counts = state
        halts = self.config.get("halts", {}).get("functions", [])

        def hit(edges, callee):
            return any(matches(name, [a]) and matches(callee, [b])
                       for a, b in edges)

        for depth, callee in self.edges[name]:
            if matches(callee, halts):
                continue
            if any(flag in flags and hit(blocks, callee)
                   for flag, _, blocks in self.flags):
                continue
            raised = flags | {flag for flag, set_by, _ in self.flags
                              if hit(set_by, callee)}
            new = tuple(c + matches(callee, [pattern])
                        for c, (pattern, _) in zip(counts, self.bounds))
            if all(c <= limit for c, (_, limit) in zip(new, self.bounds)):
                yield depth, (callee, frozenset(raised), new)

    def start(self, name):
        counts = tuple(1 if matches(name, [p]) else 0 for p, _ in self.bounds)
        return (name, frozenset(), counts)

    def below(self, state):
        """Worst stack used from entry to state (memoised, cycles fail)."""
        sys.setrecursionlimit(max(20000, sys.getrecursionlimit()))
        path, on_path = [], set()

        def visit(state):
            if state in self.memo:
                return self.memo[state][0]
            if state in on_path:
                cycle = path[path.index(state):] + [state]
                raise Failure("unbounded call cycle: "
                              + " -> ".join(s[0] for s in cycle))
            func = self.funcs[state[0]]
            if func.error:
                raise Failure(f"cannot measure {func.name}, reached by "
                              + " -> ".join(s[0] for s in path + [state])
                              + f": {func.error}")
            on_path.add(state)
            path.append(state)
            best, best_next = func.peak, None
            for depth, nxt in self.successors(state):
                total = depth + visit(nxt)
                if total > best:
                    best, best_next = total, (depth, nxt)
            path.pop()
            on_path.discard(state)
            self.memo[state] = (best, best_next)
            return best

        return visit(state)

    def chain_below(self, state):
        """[(stack in use at entry, function)] down the worst chain."""
        chain, offset = [], 0
        while True:
            chain.append((offset, state[0]))
            nxt = self.memo[state][1]
            if nxt is None:
                return chain
            offset += nxt[0]
            state = nxt[1]

    def arrivals(self, entry):
        """Most stack already in use when each reachable state is entered."""
        self.below(entry)
        order, seen = [], {entry}
        stack = [(entry, iter(list(self.successors(entry))))]
        while stack:
            state, it = stack[-1]
            for _, nxt in it:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, iter(list(self.successors(nxt)))))
                    break
            else:
                order.append(state)
                stack.pop()
        arrive = {entry: (0, None)}
        for state in reversed(order):  # topological: callers first
            here = arrive[state][0]
            for depth, nxt in self.successors(state):
                if nxt not in arrive or here + depth > arrive[nxt][0]:
                    arrive[nxt] = (here + depth, state)
        return arrive

    def chain_through(self, arrive, state):
        prefix = []
        walk = arrive[state][1]
        while walk is not None:
            prefix.append((arrive[walk][0], walk[0]))
            walk = arrive[walk][1]
        prefix.reverse()
        here = arrive[state][0]
        return prefix + [(here + off, name) for off, name in self.chain_below(state)]


def analyse(by_addr, stored, config, available):
    graph = Graph(by_addr, config, stored)
    entry_name = config["entry"]
    if entry_name not in graph.funcs:
        raise Failure(f"entry function {entry_name} not found")
    entry = graph.start(entry_name)
    thread = graph.below(entry)
    arrive = graph.arrivals(entry)

    roots = {}
    for state, (offset, _) in arrive.items():
        if matches(state[0], config["report_roots"]):
            total = offset + graph.below(state)
            if state[0] not in roots or total > roots[state[0]][0]:
                roots[state[0]] = (total, offset, state)
    roots = sorted(((t, name, off, s) for name, (t, off, s) in roots.items()),
                   key=lambda r: (-r[0], r[1]))

    interrupts = config["interrupts"]
    isr = []
    for name in interrupts["roots"]:
        if name not in graph.funcs:
            raise Failure(f"interrupt root {name} not found")
        state = graph.start(name)
        isr.append((graph.below(state), name, graph.chain_below(state)))
    isr.sort(key=lambda r: -r[0])
    isr_charge = interrupts["exception_frames"] + (isr[0][0] if isr else 0)
    return {
        "graph": graph, "entry": entry, "arrive": arrive, "thread": thread,
        "roots": roots, "isr": isr, "isr_charge": isr_charge,
        "available": available, "worst": thread + isr_charge,
    }


def format_chain(chain):
    return " > ".join(f"{name}@{offset}" for offset, name in chain)


def report(result, margin, top, out=None):
    graph = result["graph"]
    charge = result["isr_charge"]
    headroom = result["available"] - result["worst"]

    def say(text=""):
        print(text, file=out or sys.stdout)

    say("Stack depth report (static analysis of the linked image)")
    say(f"  available stack (_stack - _ebss)  = {result['available']:,} B")
    say(f"  worst thread chain                = {result['thread']:,} B")
    say(f"    {format_chain(graph.chain_below(result['entry']))}")
    for depth, name, chain in result["isr"]:
        say(f"  user-mode interrupt {name:<13} = {depth:,} B")
        say(f"    {format_chain(chain)}")
    say(f"  interrupt charge                  = {charge:,} B "
        f"({graph.config['interrupts']['exception_frames']} B of exception "
        "frames + worst user-mode interrupt)")
    say(f"  worst case (thread + interrupt)   = {result['worst']:,} B")
    say(f"  headroom                          = {headroom:,} B "
        f"(gate: at least {margin:,} B)")
    say()
    say(f"  top {top} roots, bytes = stack in use when called + own chain "
        "+ interrupt charge")
    say("  (a chain lists function@bytes in use when it is entered):")
    for total, name, offset, state in result["roots"][:top]:
        say(f"  {total + charge:7,} B  {name} (entered at {offset:,} B)")
        say(f"           {format_chain(graph.chain_through(result['arrive'], state))}")
    say()
    say("  every root, with its own worst chain:")
    for total, name, offset, state in result["roots"]:
        say(f"  {total + charge:7,} B  {name} (entered at {offset:,} B)")
        say(f"           {format_chain(graph.chain_below(state))}")
    for pattern in sorted(set(graph.stale)):
        say(f"  note: config pattern {pattern} matches no function in this image")
    return headroom >= margin


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--elf", required=True)
    ap.add_argument("--disasm", required=True,
                    help="arm-none-eabi-objdump -d --no-show-raw-insn output")
    ap.add_argument("--config", required=True)
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--su-tar", help="GCC -fstack-usage records to cross-check "
                    "the simulated frames against (see check_sram_budget.py)")
    ap.add_argument("--lto-map", help="linker map naming the linked LTO partitions")
    args = ap.parse_args(argv)

    with open(args.config) as stream:
        config = json.load(stream)
    try:
        tables = config.get("byte_tables", {})
        funcs, objects, ram, stored, required = read_elf(
            args.elf, tables.get("sizes", {}), tables.get("data_objects", ()),
            tables.get("aligned_arrays", {}))
        with open(args.disasm) as stream:
            if any(re.match(r"^\s*[0-9a-f]+:\t[0-9a-f]{4}(?: [0-9a-f]{4})? *\t", line) for line in stream):
                raise Failure("raw instruction bytes: use objdump -d --no-show-raw-insn")
            stream.seek(0)
            by_addr = parse_disassembly(stream, funcs, objects, {
                d["function"]: d["max_bytes"] for d in config.get("dynamic", [])}, required)
        if funcs.keys() - by_addr.keys():
            raise Failure("missing linked function disassembly")
        if args.su_tar:
            from check_sram_budget import largest_frames
            compared, short = cross_check_frames(by_addr, largest_frames(
                args.su_tar, top_n=None, lto_map=args.lto_map))
            print(f"Frame cross-check: {compared} functions compared with "
                  f"-fstack-usage, {len(short)} simulated smaller")
            if short or 2 * compared < len(by_addr):
                raise Failure("simulated frames disagree with -fstack-usage "
                              f"({compared} compared): " + "; ".join(short[:20]))
        result = analyse(by_addr, stored, config, ram["_stack"] - ram["_ebss"])
    except Failure as exc:
        print(f"::error::stack depth gate: {exc}")
        return 1
    if not report(result, config["margin"], args.top):
        print(f"::error::stack depth gate: worst case {result['worst']:,} B "
              f"leaves less than {config['margin']:,} B of the "
              f"{result['available']:,} B stack")
        return 1
    print("Stack depth gate: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
