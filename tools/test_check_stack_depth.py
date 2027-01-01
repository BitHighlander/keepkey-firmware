"""Regression checks for the worst-case stack depth gate."""

import io
import json
from pathlib import Path
import re
import unittest
from contextlib import redirect_stdout

from check_stack_depth import (Failure, analyse, instruction_test,
                               parse_disassembly, report, stored_pointers)

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "tools" / "stack-depth.json").read_text())


def disasm(text):
    """Turn '<name> @addr' headers and 'addr: insn ops' lines into objdump text."""
    out = []
    for line in text.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        header = re.fullmatch(r"([0-9a-f]+) <(.+)>:", line)
        if header:
            out += ["", line]
        else:
            addr, rest = line.split(":", 1)
            mnemonic, _, ops = rest.strip().partition(" ")
            out.append(f" {addr}:\t{mnemonic}\t{ops.strip()}".rstrip("\t"))
    return out


def functions(text):
    return {int(m.group(1), 16): [m.group(2)]
            for m in re.finditer(r"^\s*([0-9a-f]+) <(.+)>:$", text, re.M)}


def config(**overrides):
    base = {
        "entry": "main", "margin": 0, "report_roots": ["fsm_msg*"],
        "interrupts": {"roots": [], "exception_frames": 0},
        "indirect": {}, "not_called": {},
    }
    base.update(overrides)
    return base


def run(text, cfg, stored=(), available=100000, dynamic=None):
    by_addr = parse_disassembly(disasm(text), functions(text), dynamic=dynamic)
    return analyse(by_addr, set(stored), cfg, available)


class FrameScan(unittest.TestCase):
    def test_incomplete_disassembly(self):
        for line in (" 1000:    bl 2000 <g>", "", " 1000:\tbl"):
            with self.subTest(line=line), self.assertRaises(Failure):
                parse_disassembly(["1000 <f>:", line], {4096: ["f"]})

        with self.assertRaises(Failure):
            parse_disassembly(["1000 <f>:", " 1000:\tnop"], {4096: ["f"]}, required={4096, 4098})
        parse_disassembly(["1000 <f>:", " 1000:\tnop", "\t..."], {4096: ["f"]})

    def test_duplicate_frames(self):
        from check_stack_depth import cross_check_frames
        f = self.sequence("bx lr")
        self.assertEqual(1, cross_check_frames({f.addr: f}, [(0, "f", "")] * 3)[0])

    def test_failed_simulation_does_not_count(self):
        from check_stack_depth import cross_check_frames
        text = "1000 <f>:\n1000: mov sp, r7"
        funcs = parse_disassembly(disasm(text), functions(text))
        self.assertEqual((0, []), cross_check_frames(funcs, [(128, "f", "static")]))

    def peak(self, body, dynamic=None):
        text = "1000 <f>:\n" + body
        by_addr = parse_disassembly(disasm(text), functions(text),
                                    dynamic=dynamic)
        f = by_addr[0x1000]
        if f.error:
            raise Failure(f.error)
        return f

    def sequence(self, *instructions):
        return self.peak("\n".join(f"{0x1000 + 4*i:x}: {op}"
                                   for i, op in enumerate(instructions)))

    def test_switch_restore_never_uses_previous_arm(self):
        for table in (("tbb [pc, r0]", ".word 0x0402"),
                      ("tbh [pc, r0, lsl #1]", ".word 0x00040002"),
                      ("addw ip, pc, #4", "ldr.w pc, [ip, r0, lsl #2]",
                       ".word 0x1021", ".word 0x1029")):
            with self.subTest(table=table), self.assertRaisesRegex(Failure, "f: .*switch frame"):
                self.sequence("sub sp, #80", "mov r7, sp", "cmp r0, #1", "bhi 1034",
                              *table, "add r7, sp, #64", "b 1034",
                              "mov sp, r7", "bl 2000", "bx lr")

    def test_table_arm_bypasses_release(self):
        for op, data in (("tbb [pc, r0]", ".word 0x0402"),
                         ("tbh [pc, r0, lsl #1]", ".word 0x00040002")):
            for edge, attr in (("bl 2000", "calls"), ("blx r4", "indirect"),
                               ("b 2000", "branches")):
                with self.subTest(op=op, edge=edge):
                    f = self.sequence("sub sp, #80", "cmp r0, #1", "bhi 1024",
                                      op, data, "add sp, #64", "b 101c", edge, "bx lr")
                    self.assertEqual(getattr(f, attr)[-1][0], 80)

    def test_absolute_table_followed_by_pool(self):
        prefix = ("sub sp, #80", "cmp r0, #1", "bhi 1030", "addw ip, pc, #4",
                  "ldr.w pc, [ip, r0, lsl #2]")
        for target in ("0x1021", "0x1001", "0x100d", "0x2001"):
            with self.subTest(target=target):
                body = (*prefix, ".word " + target, ".word 0x1029", ".word 0xdeadbeef",
                        "add sp, #64", "b 1028", "bl 2000", "bx lr", "bx lr")
                if target == "0x1021":
                    self.assertEqual(self.sequence(*body).calls, [(80, 0x2000)])
                else:
                    with self.assertRaises(Failure):
                        self.sequence(*body)

    def test_table_allocation_can_repeat_or_deepen_peak(self):
        for op in ("b 1000", "sub sp, #32"):
            with self.subTest(op=op), self.assertRaises(Failure):
                self.sequence("sub sp, #80", "cmp r0, #1", "bhi 1020", "tbb [pc, r0]",
                              ".word 0x0402", "add sp, #64", "b 101c", op, "bx lr")

    def test_copy_clobbers(self):
        for op in ("ldrd r0, r7, [r1]", "ldrd r0, r7, [sp], #8",
                   "umull r0, r7, r2, r3", "ldmdb r7!, {r0, r1}",
                   "stmdb r7!, {r0, r1}", "str r0, [r7, #-8]!",
                   "ldr r0, [r7], #-8", "strb r0, [r7, #-1]!",
                   "ldrdne r0, r7, [r1]", "add r7, #4294967295"):
            with self.subTest(op=op), self.assertRaises(Failure):
                self.sequence("sub sp, #80", "add r7, sp, #64", op, "mov sp, r7", "bl 2000")
        for reg, op in (("r2", "bl 3000"), ("lr", "blx r4"), ("ip", "bleq 3000"),
                        ("sl", "ldr r10, [r0]")):
            with self.subTest(reg=reg), self.assertRaises(Failure):
                self.sequence("mov " + reg + ", sp", op, "mov sp, " + reg, "bl 2000")

    def test_unsupported_stack_and_control_writes(self):
        for op in ("strb r0, [sp, #-4]!", "ldrh r0, [sp], #-4", "vpush {d0-d3}",
                   "stmia sp!, {r4}", "msr PSP, r0", "ldmia r0!, {r4, pc}",
                   "ldr pc, [sp, #-4]!", "ldr sp, [sp], #4", "sub r13, #8", "b 1004"):
            with self.subTest(op=op), self.assertRaises(Failure):
                self.sequence(op, ".word 0x12345679", "bl 2000")

    def test_missing_destination(self):
        with self.assertRaisesRegex(Failure, "missing branch target"):
            run("1000 <main>:\n1000: b 1008", config())

    def test_second_entry(self):
        for op in ("b 1104", "bl 1104", "sub sp, #32"):
            with self.subTest(op=op), self.assertRaises(Failure):
                run(f"""1000 <main>:
                    1000: b 10fc
                    10fc: {op}
                    1100 <other>:
                    1100: bx lr
                    1104: sub sp, #80
                    1108: bx lr""", config())

    def test_missing_table_and_bypassed_guard(self):
        with self.assertRaisesRegex(Failure, "missing switch"):
            run("1000 <main>:\n1000: tbb [pc, r0]\n1004: bx lr", config())
        with self.assertRaisesRegex(Failure, "switch target"):
            self.sequence("bne 100c", "cmp r0, #1", "bhi 1018", "tbb [pc, r0]",
                          ".word 0x0202", "bx lr", "bx lr")
        self.assertEqual(self.sequence("push {r4-ip, lr}").peak, 40)

    def test_other_merges_and_kills(self):
        for branch in ("cbz r0,", "cbnz r0,", "bne", "b"):
            f = self.sequence("sub sp, #80", "mov r7, sp", branch + " 1010",
                              "add r7, sp, #64", "mov sp, r7", "bl 2000")
            self.assertEqual(f.calls, [(80, 0x2000)])
        for op in ("pop {r7}", "ldmia r0!, {r7}", "ldr r7, [r0]", "eorne r7, r1"):
            with self.subTest(op=op), self.assertRaises(Failure):
                self.sequence("push {r4, lr}", "mov r7, sp", op, "mov sp, r7")
        with self.assertRaisesRegex(Failure, "backward branch"):
            self.sequence("mov r7, sp", "mov sp, r7", "sub r7, #8", "b 1004")
        with self.assertRaises(Failure):
            self.sequence("mov r7, sp", "itte eq", "moveq r0, r1", "umulleq r0, r7, r2, r3",
                          "eorne r2, r1", "mov sp, r7", "bl 2000")
        f = self.sequence("sub sp, #80", "mov r7, sp", "itte eq", "addeq r7, #64",
                          "eoreq r2, r1", "movne r7, sp", "mov r6, r7", "subs r6, #8",
                          "mov sp, r6", "it eq", "popeq {r4, pc}", "bl 2000")
        self.assertEqual(f.calls, [(88, 0x2000)])

    def test_forward_branch_preserves_deeper_sp_copy(self):
        f = self.peak("""
            1000: sub sp, #76
            1002: mov r7, sp
            1004: bne 1008 <f+8>
            1006: add r7, sp, #64
            1008: mov sp, r7
            100a: bl 2000 <g>
        """)
        self.assertEqual(f.calls, [(76, 0x2000)])

    def test_conditional_instruction_preserves_deeper_sp_copy(self):
        f = self.peak("""
            1000: sub sp, #80
            1002: mov r7, sp
            1004: it eq
            1006: addeq r7, sp, #64
            1008: mov sp, r7
            100a: bl 2000 <g>
        """)
        self.assertEqual(f.calls, [(80, 0x2000)])

    def test_forward_branch_skips_sp_copy(self):
        with self.assertRaisesRegex(Failure, "untracked register"):
            self.peak("""
                1000: bne 1004 <f+4>
                1002: mov r7, sp
                1004: mov sp, r7
            """)

    def test_backward_branch_deepens_call(self):
        with self.assertRaisesRegex(Failure, "backward branch"):
            self.peak("""
                1000: bl 2000 <g>
                1004: sub sp, #8
                1006: bne 1000 <f>
            """)

    def test_backward_branch_at_stable_depth(self):
        f = self.peak("1000: push {r4, lr}\n1002: bl 2000 <g>\n1006: bne 1002 <f+2>")
        self.assertEqual(f.calls, [(8, 0x2000)])

    def test_push_and_sub_sum(self):
        f = self.peak("""
            1000: push {r4, r5, r6, lr}
            1002: sub.w sp, sp, #1024
            1006: bl 2000 <g>
            100a: add.w sp, sp, #1024
            100e: pop {r4, r5, r6, pc}
        """)
        self.assertEqual(f.peak, 1040)
        self.assertEqual(f.calls, [(1040, 0x2000)])

    def test_code_after_a_mid_function_return_keeps_the_frame(self):
        f = self.peak("""
            1000: push {r4, lr}
            1002: sub sp, #8
            1004: cbz r0, 100c <f+0xc>
            1006: add sp, #8
            1008: pop {r4, pc}
            100c: bl 2000 <g>
            1010: add sp, #8
            1012: pop {r4, pc}
        """)
        self.assertEqual(f.calls, [(16, 0x2000)])

    def test_tail_call_after_the_epilogue_runs_at_entry_depth(self):
        f = self.peak("""
            1000: push {r4, lr}
            1002: sub sp, #64
            1004: add sp, #64
            1006: ldmia.w sp!, {r4, lr}
            100a: b.w 2000 <g>
            100e: bl 3000 <h>
        """)
        self.assertEqual(f.branches, [(0, 0x2000)])
        self.assertEqual(f.calls, [(72, 0x3000)])

    def test_frame_pointer_restore(self):
        f = self.peak("""
            1000: push {r4, r7, lr}
            1002: add r7, sp, #4
            1004: mov sl, sp
            1006: sub sp, #104
            1008: bl 2000 <g>
            100c: mov sp, sl
            100e: bl 3000 <h>
            1012: subs r7, #4
            1014: mov sp, r7
            1016: pop {r4, r7, pc}
        """)
        self.assertEqual(f.peak, 116)
        self.assertEqual(f.calls, [(116, 0x2000), (12, 0x3000)])

    def test_unknown_sp_writes_are_errors_not_guesses(self):
        for body in ("1000: sub.w sp, sp, r3",
                     "1000: mov sp, r5",
                     "1000: it eq\n1002: addeq sp, #8",
                     "1000: ldr.w pc, [r3, #4]"):
            with self.subTest(body=body):
                with self.assertRaises(Failure):
                    self.peak(body)

    def test_switch_table_based_on_ip_is_a_switch(self):
        # GCC can address the table through ip (r12):
        # addw ip, pc, #4 / ldr.w pc, [ip, r2, lsl #2].
        f = self.peak("""
            1000: push {r4, lr}
            1002: addw ip, pc, #4
            1006: ldr.w pc, [ip, r2, lsl #2]
            100a: bl 2000 <g>
            100e: pop {r4, pc}
        """)
        self.assertIsNone(f.error)

    def test_declared_dynamic_frame_is_charged_its_bound(self):
        f = self.peak("""
            1000: push {r4, r5, r6, r7, lr}
            1002: add r7, sp, #12
            1004: sub.w r5, sp, r0
            1008: mov sp, r5
            100a: bl 2000 <g>
            100e: sub.w r4, r7, #12
            1012: mov sp, r4
            1014: pop {r4, r5, r6, r7, pc}
        """, dynamic={"f": 256})
        self.assertEqual(f.calls, [(276, 0x2000)])


CHAIN = """
1000 <main>:
1000: push {r4, lr}
1002: bl 1100 <exec>
1006: pop {r4, pc}
1100 <exec>:
1100: push {r3, lr}
1102: bl 1200 <usbPoll>
1106: pop {r3, pc}
1200 <usbPoll>:
1200: push {r4, lr}
1202: bl 1300 <handle_usb_rx>
1206: pop {r4, pc}
1300 <handle_usb_rx>:
1300: push {r4, lr}
1302: sub sp, #96
1304: blx r3
1306: add sp, #96
1308: pop {r4, pc}
1400 <fsm_msgSignTx>:
1400: push {r4, lr}
1402: sub.w sp, sp, #4000
1406: bl 1500 <confirm>
140a: add.w sp, sp, #4000
140e: pop {r4, pc}
1500 <confirm>:
1500: push {r4, lr}
1502: sub sp, #200
1504: bl 1200 <usbPoll>
1508: add sp, #200
150a: pop {r4, pc}
1600 <fsm_msgPing>:
1600: push {r4, lr}
1602: pop {r4, pc}
"""
HANDLERS = {0x1400, 0x1600}
DISPATCH = {"handle_usb_rx": {"targets": ["fsm_msg*"]}}
GUARD = {"decode_buffer": {"set_by": [["handle_usb_rx", "fsm_msg*"]]}}


class CallGraph(unittest.TestCase):
    def test_nested_poll_is_charged_once_through_the_guard(self):
        result = run(CHAIN, config(indirect=DISPATCH, flags=GUARD), HANDLERS)
        # main 8 + exec 8 + usbPoll 8 + handle_usb_rx 104, then the handler
        # 4008 + confirm 208 + a nested usbPoll 8 + handle_usb_rx 104.
        self.assertEqual(result["thread"], 8 + 8 + 8 + 104 + 4008 + 208 + 8 + 104)
        total, name, offset, _ = result["roots"][0]
        self.assertEqual((name, offset, total),
                         ("fsm_msgSignTx", 128, result["thread"]))

    def test_recursion_without_a_guard_fails(self):
        with self.assertRaisesRegex(Failure, "unbounded call cycle"):
            run(CHAIN, config(indirect=DISPATCH), HANDLERS)

    def test_unwired_indirect_call_fails(self):
        with self.assertRaisesRegex(Failure, "handle_usb_rx makes an indirect call"):
            run(CHAIN, config(flags=GUARD), HANDLERS)

    def test_configured_target_without_a_stored_pointer(self):
        cfg = config(indirect=DISPATCH, flags=GUARD)
        self.assertEqual(run(CHAIN, cfg)["thread"],
                         run(CHAIN, cfg, HANDLERS)["thread"])

    def test_packed_callbacks(self):
        from unittest.mock import MagicMock, patch
        from check_stack_depth import read_elf
        with patch("elftools.elf.elffile.ELFFile") as load:
            elf, section = load.return_value, MagicMock()
            elf.__getitem__.return_value = "ET_EXEC"
            symbols = [MagicMock() for _ in range(2)]
            for sym, name in zip(symbols, ("_stack", "_ebss")):
                sym.name = name
            elf.get_section_by_name().iter_symbols.return_value = symbols
            elf.iter_sections.return_value = [section]
            section.data.return_value = bytes.fromhex("ff 01 16 00 00")
            for kind in ("SHT_PROGBITS", "SHT_INIT_ARRAY"):
                section.__getitem__.side_effect = dict(sh_type=kind, sh_addr=4, sh_flags=2).__getitem__
                with self.assertRaisesRegex(Failure, "neither wired.*fsm_msgPing"):
                    run(CHAIN, config(indirect={"handle_usb_rx": {"targets": []},
                                                "absent": {"targets": ["fsm_msgPing"]}}),
                        read_elf(__file__)[3])
            # Skip the same bytes inside a named table, not next to it.
            section.__getitem__.side_effect = dict(
                sh_type="SHT_PROGBITS", sh_addr=4, sh_flags=2).__getitem__
            table = MagicMock()
            table.name = "sbox"
            table.__getitem__.side_effect = {
                "st_value": 5, "st_info": {"type": "STT_NOTYPE"}}.__getitem__
            symbols.append(table)
            self.assertNotIn(0x1600, read_elf(__file__, {"sbox": 4})[3])
            table.__getitem__.side_effect = {
                "st_value": 9, "st_info": {"type": "STT_NOTYPE"}}.__getitem__
            self.assertIn(0x1600, read_elf(__file__, {"sbox": 4})[3])
            # A data object matching a pattern is skipped by its own size.
            table.name = "body_font_0x41.lto_priv.0"
            table.__getitem__.side_effect = {
                "st_value": 5, "st_size": 4,
                "st_info": {"type": "STT_OBJECT"}}.__getitem__
            self.assertNotIn(0x1600, read_elf(__file__, {}, ["*_font_0x*"])[3])
            self.assertIn(0x1600, read_elf(__file__, {}, ["*_tables"])[3])
            table.name = "tokens"
            for start, size in [(5, 16), (4, 15), (4, 0)]:
                table.__getitem__.side_effect = {
                    "st_value": start, "st_size": size,
                    "st_info": {"type": "STT_OBJECT"}}.__getitem__
                with self.assertRaisesRegex(Failure, "array layout"):
                    read_elf(__file__, aligned_arrays={"tokens": 16})
            table.__getitem__.side_effect = {
                "st_value": 4, "st_size": 16,
                "st_info": {"type": "STT_OBJECT"}}.__getitem__
            self.assertNotIn(0x1600, read_elf(__file__, aligned_arrays={"tokens": 16})[3])
            self.assertIn(0x1600, read_elf(__file__, aligned_arrays={"other": 16})[3])
            # A configured table the image lacks is an error, not a skip.
            table.name = "sbox"
            read_elf(__file__, {"sbox": 4})  # present: no error
            symbols.remove(table)
            with self.assertRaisesRegex(Failure, "missing byte tables.*sbox"):
                read_elf(__file__, {"sbox": 4})

    def test_aligned_token_records_preserve_callback_evidence(self):
        # At +1 the RC24 Monero-off build spells zcash_final_gate | 1.
        blob = bytes.fromhex("f3 01 0d 08 08 02 0d 08")

        def scan(*ranges):
            return list(stored_pointers(blob, 0x1000, lambda _: False, ranges))

        self.assertIn(0x08080d00, scan())
        self.assertNotIn(0x08080d00, scan((0x1000, 0x1008)))
        self.assertIn(0x080d01f2, scan((0x1000, 0x1008)))
        # Crossing a boundary or in an unrelated packed table is still evidence.
        self.assertIn(0x08080d00, scan((0x1000, 0x1004)))
        self.assertIn(0x08080d00, scan((0x1004, 0x1008)))
        self.assertIn(0x08080d00, scan((0x2000, 0x2010)))

    def test_stored_function_pointer_must_be_wired(self):
        with self.assertRaisesRegex(Failure, "neither wired.*fsm_msgPing"):
            run(CHAIN, config(indirect={"handle_usb_rx": {
                "targets": ["fsm_msgSignTx"]}}, flags=GUARD), HANDLERS)

    def test_pointer_must_be_entirely_data(self):
        # A literal followed by ldr r1, [sp, #32]. The window at +1
        # resembles a pointer, but its high byte belongs to the instruction.
        blob = bytes.fromhex("37 85 0d 08 08 99")
        code = instruction_test([(0x1000, "$d"), (0x1004, "$t")],
                                [(0x1000, 0x1006)])
        self.assertEqual([0x080d8536], list(stored_pointers(blob, 0x1000, code)))
        # Preserve the same unaligned word in a packed data object.
        self.assertIn(0x08080d84, stored_pointers(blob, 0x2000, code))
        # A two-byte instruction can also lie between data bytes.
        middle = instruction_test([(0x1000, "$t"), (0x1002, "$d")],
                                  [(0x1000, 0x1004)])
        self.assertEqual([], list(stored_pointers(blob[:4], 0x0fff, middle)))

    def test_an_instruction_is_not_a_stored_pointer(self):
        is_code = instruction_test(
            [(0x1000, "$t"), (0x1010, "$d"), (0x1020, "$t.3")],
            [(0x1000, 0x1018)])
        self.assertTrue(is_code(0x1004))
        self.assertFalse(is_code(0x1010))  # literal pool
        self.assertFalse(is_code(0x1024))  # outside every function
        self.assertFalse(is_code(0x0ffc))  # before the first mark

    def test_bounded_recursion(self):
        text = """
            1000 <main>:
            1000: push {r4, lr}
            1002: bl 1100 <walk>
            1006: pop {r4, pc}
            1100 <walk>:
            1100: push {r4, r5, r6, lr}
            1102: bl 1100 <walk>
            1106: pop {r4, r5, r6, pc}
        """
        result = run(text, config(recursion=[
            {"function": "walk", "max_depth": 3}]))
        self.assertEqual(result["thread"], 8 + 3 * 16)

    def test_halting_function_is_not_charged(self):
        text = """
            1000 <main>:
            1000: push {r4, lr}
            1002: bl 1100 <__stack_chk_fail>
            1006: pop {r4, pc}
            1100 <__stack_chk_fail>:
            1100: sub.w sp, sp, #2048
            1104: b.n 1104 <__stack_chk_fail+0x4>
        """
        result = run(text, config(halts={"functions": ["__stack_chk_fail"]}))
        self.assertEqual(result["thread"], 8)

    def test_gate_fails_when_headroom_is_below_the_margin(self):
        cfg = config(indirect=DISPATCH, flags=GUARD, margin=1024,
                     interrupts={"roots": [], "exception_frames": 104})
        worst = run(CHAIN, cfg, HANDLERS)["worst"]
        for available, passes in ((worst + 1024, True), (worst + 1023, False)):
            with self.subTest(available=available):
                result = run(CHAIN, cfg, HANDLERS, available=available)
                with redirect_stdout(io.StringIO()):
                    self.assertIs(report(result, 1024, 10), passes)


class ShippedConfig(unittest.TestCase):
    """Recursion bounds in tools/stack-depth.json follow the source limits."""

    def bound(self, function):
        return next(r["max_depth"] for r in CONFIG["recursion"]
                    if r["function"] == function)

    def define(self, path, name):
        text = (ROOT / path).read_text()
        return int(re.search(rf"#define {name} (\d+)", text).group(1))

    def test_limits_match_source(self):
        self.assertEqual(self.bound("skip_value"),
                         self.define("lib/firmware/ctap2_cbor.c",
                                     "CBOR_MAX_NESTING") + 1)
        self.assertEqual(self.bound("erc7730_abi_node_dynamic"),
                         self.define("include/keepkey/firmware/erc7730_abi.h",
                                     "ERC7730_ABI_MAX_DEPTH") + 1)
        self.assertEqual(self.bound("complete_frame"),
                         self.define("include/keepkey/firmware/eip712_stream.h",
                                     "EIP712_MAX_DEPTH") + 1)

    def test_qualified_message_fields(self):
        from unittest.mock import Mock
        proto = Mock()
        proto.read_text.return_value = "message A { optional B/* child */b = 1; } message B {}"
        self.assertEqual(1, proto_nesting([proto]))
        for prefix in ("sample.", ".sample."):
            proto.read_text.return_value = (
                f"package sample; message A {{ optional {prefix}B b = 1; }} message B {{}}")
            self.assertEqual(1, proto_nesting([proto]))
            proto.read_text.return_value = f"package sample; message A {{ optional {prefix}A a = 1; }}"
            with self.assertRaisesRegex(AssertionError, "recursive message"):
                proto_nesting([proto])

        proto.read_text.return_value = ("package demo; message Node { optional O . Child next = 1; }"
                                        "message O { message Child { optional .demo.Node n = 1; } }")
        with self.assertRaisesRegex(AssertionError, "recursive message"):
            proto_nesting([proto])
        proto.read_text.return_value = "message Node { map<string, Node> children = 1; }"
        with self.assertRaisesRegex(AssertionError, "map"):
            proto_nesting([proto])

    def test_nanopb_bounds_cover_the_deepest_message(self):
        protos = sorted((ROOT / "deps" / "device-protocol").glob("*.proto"))
        if not protos:
            self.skipTest("deps/device-protocol is not checked out")
        depth = proto_nesting(protos)
        for function in ("pb_dec_submessage", "pb_enc_submessage"):
            self.assertGreaterEqual(self.bound(function), depth, function)
        for function in ("pb_field_set_to_default",
                         "pb_check_proto3_default_value"):
            self.assertGreaterEqual(self.bound(function), depth + 1, function)


def proto_nesting(paths):
    """Longest chain of message-typed fields; recursive messages fail."""
    # Pinned subset: nested messages and oneofs, simple or qualified field
    # types with decimal tags. No groups, aggregate options or quoted comment markers.
    fields = {}
    for path in paths:
        text = re.sub(r"/\*.*?\*/", " ", path.read_text(), flags=re.S)
        text = re.sub(r"//.*", " ", text)
        if re.search(r"\bmap\s*<", text):
            raise AssertionError("unsupported protobuf map field")
        qualified = r"(?:\.\s*)?\w+(?:\s*\.\s*\w+)*"
        package = re.search(r"\bpackage\s+(" + qualified + r")\s*;", text)
        scope = [("message", re.sub(r"\s", "", package.group(1)))] if package else []
        for tok in re.finditer(
                r"(message|enum|oneof|extend|service)\s+([\w.]+)\s*\{|\}|"
                r"(?:(?:optional|required|repeated)\s+)?(" + qualified + r")\s+\w+\s*=\s*\d+", text):
            if tok.group(1):
                scope.append((tok.group(1), tok.group(2)))
                if tok.group(1) == "message":
                    fields[".".join(n for k, n in scope if k == "message")] = []
            elif tok.group(0) == "}":
                scope.pop()
            elif scope and scope[-1][0] in ("message", "oneof"):
                fields[".".join(n for k, n in scope if k == "message")].append(
                    re.sub(r"\s", "", tok.group(3)))

    def resolve(owner, name):
        if name.startswith("."):
            return name[1:] if name[1:] in fields else None
        parts = owner.split(".")
        while True:
            candidate = ".".join(parts + [name])
            if candidate in fields or not parts:
                return candidate if candidate in fields else None
            parts.pop()

    memo = {}

    def depth(message, seen=()):
        if message in seen:
            raise AssertionError("recursive message " + message)
        if message not in memo:
            memo[message] = max([1 + depth(t, seen + (message,)) for t in (
                resolve(message, f) for f in fields[message]) if t] or [0])
        return memo[message]

    return max(depth(m) for m in fields)


if __name__ == "__main__":
    unittest.main()
