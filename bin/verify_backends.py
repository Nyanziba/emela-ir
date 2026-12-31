#!/usr/bin/env python3
"""Wave 4B nine-patch audited routine locks. These are not general liveness proofs.

W4B-R5 Minor 2: Helpers called by locked functions are outside the audited lock scope.
"""
import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

INDEX = {"concat": 13, "join": 14, "array_zero": 30, "array_slice": 31, "concat_parts": 32}


def fingerprint(root):
    result = hashlib.sha256()
    for path in [root / "Pome.toml", *sorted((root / "src").glob("*.emel"))]:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        result.update(f"{digest}  {path.relative_to(root)}\n".encode())
    return result.hexdigest()


def compact(source):
    return " ".join(source.split())


def arm_lines(source):
    return [" ".join(w for w in line.split(" ") if w) for line in source.split("\n") if line.strip(" ")]


def block(source, name, x64=False, *, arm=False):
    pattern = (rf'^fn {name}_code\(\) -> List\[Ins\] \{{(.*?)^\}}' if x64 else
               rf'^const {name.upper()} = """(.*?)"""')
    matches = re.findall(pattern, source, re.M | re.S)
    if len(matches) != 1:
        raise ValueError(f"missing or duplicate body: {name}")
    return arm_lines(matches[0]) if arm else compact(matches[0])


# Explicit instruction contracts, independent of the input at verification time.
# Pre-call regions permit only the audited base/scalar spills and size arithmetic.
# Post-call regions require reloads before pointer derivation. Closed sequences
# also exclude additional GC points, unbalanced exits and alternate copy paths.
NATIVE = {
    ("arm", "array_zero"): """
        enter 2
        str x0 sp 0
        str zr sp 1
        lsli x0 x0 3
        addi x0 x0 8
        call allocate
        ldr x2 sp 0
        lsli x3 x2 32
        mov x1 x0
        strpost x3 x1 8
        cmpi x2 4
        if lo tail
        dupq v0 zr
        dupq v1 zr
        block:
        stpqpost v0 x1 32
        subi x2 x2 4
        cmpi x2 4
        if hs block
        tail:
        ifzero x2 end
        item:
        strpost zr x1 8
        subi x2 x2 1
        ifnotzero x2 item
        end:
        leave
    """,
    ("arm", "array_slice"): """
        enter 4
        sub x2 x2 x1
        str x0 sp 0
        str x1 sp 1
        str x2 sp 2
        str zr sp 3
        lsli x0 x2 3
        addi x0 x0 8
        call allocate
        ldr x1 sp 0
        ldr x3 sp 1
        ldr x2 sp 2
        addwords x1 x1 x3
        addi x1 x1 8
        lsli x3 x2 32
        mov x4 x0
        strpost x3 x4 8
        cmpi x2 4
        if lo tail
        block:
        ldpqpost v0 x1 32
        stpqpost v0 x4 32
        subi x2 x2 4
        cmpi x2 4
        if hs block
        tail:
        ifzero x2 end
        item:
        ldrpost x3 x1 8
        strpost x3 x4 8
        subi x2 x2 1
        ifnotzero x2 item
        end:
        leave
    """,
    ("arm", "array_same"): """
        ldrw x2 x0 1
        ldrw x3 x1 1
        cmp x2 x3
        if ne different
        ifzero x2 same
        cmp x0 x1
        if eq same
        addi x0 x0 8
        addi x1 x1 8
        cmpi x2 4
        if lo tail
        block:
        ldrpost x3 x0 8
        ldrpost x4 x1 8
        eor x3 x3 x4
        ldrpost x4 x0 8
        ldrpost x5 x1 8
        eor x4 x4 x5
        orr x3 x3 x4
        ldrpost x4 x0 8
        ldrpost x5 x1 8
        eor x4 x4 x5
        orr x3 x3 x4
        ldrpost x4 x0 8
        ldrpost x5 x1 8
        eor x4 x4 x5
        orr x3 x3 x4
        ifnotzero x3 different
        subi x2 x2 4
        cmpi x2 4
        if hs block
        tail:
        ifzero x2 same
        item:
        ldrpost x3 x0 8
        ldrpost x4 x1 8
        cmp x3 x4
        if ne different
        subi x2 x2 1
        ifnotzero x2 item
        same:
        int x0 1
        ret
        different:
        int x0 0
        ret
    """,
    ("arm", "array_scan"): """
        ldrw x2 x0 1
        ifzero x2 missing
        addi x0 x0 8
        int x3 0
        item:
        ldrpost x4 x0 8
        cmp x4 x1
        if eq found
        addi x3 x3 1
        cmp x3 x2
        if ne item
        missing:
        int x0 -1
        ret
        found:
        mov x0 x3
        ret
    """,
    ("arm", "concat_parts"): """
        jump concat
    """,
    ("arm", "concat"): """
        enter 2
        str x0 sp 0
        str zr sp 1
        movz x1 0 0
        mov x2 x0
        size:
        ifzero x2 sized
        ldr x3 x2 1
        ldrw x3 x3 1
        add x1 x1 x3
        ldr x2 x2 2
        goto size
        sized:
        str x1 sp 1
        addi x0 x1 8
        call allocate
        ldr x1 sp 1
        ldr x5 sp 0
        str x0 sp 1
        int x2 -1
        lsli x1 x1 32
        add x2 x2 x1
        strpost x2 x0 8
        part:
        ifzero x5 end
        ldr x1 x5 1
        ldr x5 x5 2
        ldrw x3 x1 1
        addi x1 x1 8
        words:
        cmpi x3 8
        if lo bytes
        ldrpost x2 x1 8
        strpost x2 x0 8
        subi x3 x3 8
        goto words
        bytes:
        ifzero x3 part
        ldrbpost x2 x1 1
        strbpost x2 x0 1
        subi x3 x3 1
        goto bytes
        end:
        ldr x0 sp 1
        leave
    """,
    ("x64", "array_zero"): """
        [
        sub64_ri(RSP, 16),
        store64(RSP, 0, RAX),
        store64_zero(RSP, 8),
        shl64_ri(RAX, 3),
        add64_ri(RAX, 8),
        CallTo("allocate"),
        load64(RCX, RSP, 0),
        add64_ri(RSP, 16),
        mov_rr(RDX, RAX),
        mov_rr(RDI, RAX),
        add64_ri(RDI, 8),
        mov_rr(RAX, RCX),
        shl64_ri(RAX, 32),
        store64(RDX, 0, RAX),
        xor32_rr(RAX, RAX),
        Raw([0xFC, 0xF3, 0x48, 0xAB]),
        mov_rr(RAX, RDX),
        ret(),
        ]
    """,
    ("x64", "array_slice"): """
        [
        sub64_ri(RSP, 32),
        sub64_rr(RDX, RCX),
        store64(RSP, 0, RAX),
        store64(RSP, 8, RCX),
        store64(RSP, 16, RDX),
        store64_zero(RSP, 24),
        mov_rr(RAX, RDX),
        shl64_ri(RAX, 3),
        add64_ri(RAX, 8),
        CallTo("allocate"),
        load64(RSI, RSP, 0),
        load64(RDX, RSP, 8),
        load64(RCX, RSP, 16),
        add64_ri(RSP, 32),
        shl64_ri(RDX, 3),
        add64_rr(RSI, RDX),
        add64_ri(RSI, 8),
        mov_rr(RDX, RCX),
        shl64_ri(RDX, 32),
        store64(RAX, 0, RDX),
        mov_rr(RDI, RAX),
        add64_ri(RDI, 8),
        Raw([0xFC, 0xF3, 0x48, 0xA5]),
        ret(),
        ]
    """,
    ("x64", "array_same"): """
        l_true = 1
        l_false = 2
        [
        load32(R8, RAX, 4),
        load32(R9, RCX, 4),
        cmp32_rr(R8, R9),
        Jcc(CC_NE, l_false),
        cmp32_ri(R8, 0),
        Jcc(CC_E, l_true),
        cmp64_rr(RAX, RCX),
        Jcc(CC_E, l_true),
        mov_rr(RSI, RAX),
        add64_ri(RSI, 8),
        mov_rr(RDI, RCX),
        add64_ri(RDI, 8),
        mov_rr(RCX, R8),
        Raw([0xFC, 0xF3, 0x48, 0xA7]),
        Jcc(CC_NE, l_false),
        Mark(l_true),
        load_int(RAX, 1),
        ret(),
        Mark(l_false),
        load_int(RAX, 0),
        ret(),
        ]
    """,
    ("x64", "array_scan"): """
        item = 1
        found = 2
        missing = 3
        [
        load32(R8, RAX, 4),
        load_int(R9, 0),
        Mark(item),
        cmp32_rr(R9, R8),
        Jcc(CC_E, missing),
        Raw([0x4A, 0x39, 0x4C, 0xC8, 0x08]),
        Jcc(CC_E, found),
        add64_ri(R9, 1),
        Jmp(item),
        Mark(found),
        mov_rr(RAX, R9),
        ret(),
        Mark(missing),
        load_int(RAX, -1),
        ret(),
        ]
    """,
    ("x64", "concat_parts"): """
        [JumpTo("concat")]
    """,
    ("x64", "concat"): """
        l_size = 0
        l_sized = 1
        l_part = 2
        l_words = 3
        l_bytes = 4
        l_end = 5
        [
        sub64_ri(RSP, 16),
        store64(RSP, 0, RAX),
        store64_zero(RSP, 8),
        load_int(RCX, 0),
        mov_rr(RDX, RAX),
        Mark(l_size),
        test64_rr(RDX, RDX),
        Jcc(CC_E, l_sized),
        load64(RSI, RDX, 8),
        load32(RSI, RSI, 4),
        add64_rr(RCX, RSI),
        load64(RDX, RDX, 16),
        Jmp(l_size),
        Mark(l_sized),
        store64(RSP, 8, RCX),
        mov_rr(RAX, RCX),
        add64_ri(RAX, 8),
        CallTo("allocate"),
        load64(RCX, RSP, 8),
        load64(R8, RSP, 0),
        store64(RSP, 8, RAX),
        load_int(RDX, -1),
        shl64_ri(RCX, 32),
        add64_rr(RDX, RCX),
        store64(RAX, 0, RDX),
        add64_ri(RAX, 8),
        Mark(l_part),
        test64_rr(R8, R8),
        Jcc(CC_E, l_end),
        load64(RSI, R8, 8),
        load64(R8, R8, 16),
        load32(RDX, RSI, 4),
        add64_ri(RSI, 8),
        Mark(l_words),
        cmp64_ri(RDX, 8),
        Jcc(CC_B, l_bytes),
        load64(RCX, RSI, 0),
        add64_ri(RSI, 8),
        store64(RAX, 0, RCX),
        add64_ri(RAX, 8),
        sub64_ri(RDX, 8),
        Jmp(l_words),
        Mark(l_bytes),
        test64_rr(RDX, RDX),
        Jcc(CC_E, l_part),
        load8(RCX, RSI, 0),
        add64_ri(RSI, 1),
        store8(RAX, 0, RCX),
        add64_ri(RAX, 1),
        sub64_ri(RDX, 1),
        Jmp(l_bytes),
        Mark(l_end),
        load64(RAX, RSP, 8),
        add64_ri(RSP, 16),
        ret(),
        ]
    """,
}


def read_sources(root):
    names = ("runtime", "x64_runtime", "amd64", "wasm_code", "wasm_runtime",
             "wasm_facts", "wasm_kinds", "wasm_codegen", "arm_prims", "x64_low",
             "aarch", "asm_text", "js_prims")
    return {n: (root / "src" / f"{n}.emel").read_bytes().decode("utf-8") for n in names}


# Consume literals whole so a line starting with # inside a DSL remains an instruction.
SOURCE_TOKEN = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|#.*$', re.M)


def strip_comments(source):
    return SOURCE_TOKEN.sub(lambda m: "" if m[0].lstrip().startswith("#") else m[0], source)


def function(source, name):
    bodies = re.findall(rf'^(?:pub )?fn {name}\(.*?^}}', source, re.S | re.M)
    if len(bodies) != 1:
        raise ValueError(f"missing or duplicate function: {name}")
    return compact(bodies[0])


# Audited routine locks. Changes require reviewing the new bodies and ABI together.
HEADERS = {
    "start": "-> | heap:i32",
    "collect": "-> | t:i32 p:i32 n:i32",
    "alloc": "size:i32 -> i32 | p:i32 q:i32",
    "refill": "size:i32 -> i32 | p:i32 n:i32",
    "box": "bits:i64 tag:i32 -> i64 | p:i32",
    "open": "last:i32 -> i32 | p:i32",
    "more": "-> i32 | p:i32 q:i32",
    "compare": "a:i64 b:i64 -> i32 | p:i32 q:i32 s:i32 t:i32 n:i32 m:i32 i:i32 x:f64 y:f64 v:i64 w:i64",
    "same_text": "a:i64 b:i64 -> i32 | p:i32 q:i32 n:i32",
    "concat": "list:i64 -> i64 | c:i32 p:i32 at:i32 total:i64",
    "join": "a:i64 b:i64 c:i64 d:i64 -> i64 | p:i32",
    "slice": "b:i64 from:i32 to:i32 -> i64 | p:i32 n:i32",
    "of_bytes": "list:i64 -> i64 | c:i32 p:i32 at:i32 n:i32",
    "of_words_rev": "list:i64 -> i64 | c:i32 p:i32 at:i32 n:i32",
    "of_chunks": "lists:i64 -> i64 | c:i32 d:i32 p:i32 at:i32 n:i32",
    "array": "list:i64 -> i64 | c:i32 p:i32 at:i32 n:i32",
    "array_fill": "value:i64 n:i32 -> i64 | p:i32 at:i32 end_at:i32",
    "array_copy": "a:i64 -> i64 | p:i32 n:i32",
    "write": "fd:i32 text:i64 -> | p:i32 n:i32 at:i32",
    "arg_count": "-> i32",
    "arg_at": "i:i32 -> i64",
    "program_path": "-> i64",
    "div_zero": "->",
    "share": "v:i64 -> i64 | p:i32",
    "const_open": "cell:i32 name:i64 -> i32",
    "const_failed": "cell:i32 prefix:i64 -> | v:i64",
    "array_zero": "n:i32 -> i64 | p:i32",
    "array_slice": "a:i64 lo:i32 hi:i32 -> i64 | p:i32 n:i32",
    "concat_parts": "list:i64 -> i64 | c:i32 p:i32 at:i32 total:i64",
    "ensure": "to:i32 -> i32 | need:i32 have:i32 step:i32",
    "taken": "size:i32 ->",
    "find": "size:i32 mask:i32 -> i32 | p:i32",
    "carve": "list:i32 size:i32 mask:i32 -> i32 | p:i32 from:i32 to:i32 run_end:i32 next:i32",
    "take": "size:i32 a:i64 b:i64 c:i64 d:i64 -> i32 | p:i32",
    "collect_with": "a:i64 b:i64 c:i64 d:i64 ->",
    "new_text": "size:i64 a:i64 b:i64 c:i64 d:i64 -> i32 | p:i32",
    "copy_bytes": "to:i32 p:i32 n:i32 -> i32 | end_at:i32",
    "text_at": "p:i32 -> i64 | n:i32 q:i32",
    "mark": "from:i32 to:i32 -> | sp:i32 v:i64 p:i32 n:i32 at:i32 bit:i64 bits:i64 tag:i32",
    "set_bits": "at:i32 bit:i64 n:i32 ->",
    "mark_part": "p:i32 -> | i:i32",
    "next_bit": "i:i32 to:i32 flip:i64 -> i32 | w:i64",
    "sweep": "-> | at:i32 from:i32 to:i32 live:i32 size:i32 small:i32 middle:i32 big:i32 p:i32 limit:i32",
    "grow_marks": "-> | step:i32",
    "out_of_memory": "->",
}

WASM_BODIES = {
    "array_zero": """
  n 3 << 8 + 0L 0L 0L 0L take() p:= 0 i32!0
  p n i32!4
  p 8 + 0 n 3 << fill
  p word
""",
    "array_slice": """
  hi lo - n:= 3 << 8 + a 0L 0L 0L take() p:= 0 i32!0
  p n i32!4
  p 8 + a wrap 8 + lo 3 << + n 3 << copy
  p word
""",
    "concat_parts": """
  list wrap c=
  loop:count
    c if
      total c i32@8 i32@4 wide +L total=
      c i32@16 c=
      br:count
    end
  end
  total wrap 15 + -8 & list 0L 0L 0L take() p:= -1 i32!0
  p total wrap i32!4
  p 8 + at=
  list wrap c=
  loop:copy
    c if
      at c i32@8 8 + c i32@8 i32@4 copy_bytes() at=
      c i32@16 c=
      br:copy
    end
  end
  p word
""",
    "concat": """
  list wrap c=
  loop:count
    c if
      total c i32@8 i32@4 wide +L total=
      c i32@16 c=
      br:count
    end
  end
  total list 0L 0L 0L new_text() p:= 8 + at=
  list wrap c=
  loop:copy
    c if
      at c i32@8 8 + c i32@8 i32@4 copy_bytes() at=
      c i32@16 c=
      br:copy
    end
  end
  p word
""",
    "join": """
  a wrap i32@4 wide b wrap i32@4 wide +L c wrap i32@4 wide +L d wrap i32@4 wide +L
  a b c d new_text() p=
  p 8 + a wrap 8 + a wrap i32@4 copy_bytes()
  b wrap 8 + b wrap i32@4 copy_bytes()
  c wrap 8 + c wrap i32@4 copy_bytes()
  d wrap 8 + d wrap i32@4 copy_bytes() drop
  p word
""",
    "new_text": """
  size 0x7FFFFFF0L >uL if out_of_memory() end
  size wrap 15 + -8 & a b c d take() p:= -1 i32!0
  p size wrap i32!4
  p
""",
    "copy_bytes": """
  to n + end_at=
  n 64 >u if
    to p n copy
    end_at return
  end
  n 8 >=u if
    loop:words
      to p i64@0 i64!0
      to 8 + to=
      p 8 + p=
      to 8 + end_at <u br_if:words
    end
    end_at 8 - p end_at + to - 8 - i64@0 i64!0
    end_at return
  end
  loop:bytes
    to end_at <u if
      to p u8@0 u8!0
      to 1 + to=
      p 1 + p=
      br:bytes
    end
  end
  end_at
""",
    "taken": """
  USED size + USED=
  USED BUDGET >=u if 1 DUE= end
""",
}

CODEGEN = {
    "short_concat": """
fn short_concat(list: Core) -> Option[List[Core]] {
  loop go(node: list, rev: [], count: 0) {
    node match {
      Num(0) -> Some(List.reverse(rev))
      Make(shape, [part, rest]) where count < 4 && shape == Scope.cons_shape() -> {
        go(rest, [part, ..rev], count + 1)
      }
      _ -> None
    }
  }
}
""",
    "gen_join": """
fn gen_join(env: Env, g: Gen, parts: List[Core], want: Kind, last: Bool) -> Gen {
  count = List.length(parts)
  if count > 4 {
    list = List.fold(
      List.reverse(parts),
      from: Num(0),
      f: |acc, p| Make(Scope.cons_shape(), [p, acc]),
    )
    gen(env, g, Prim("String.concat", [list]), want, last)
  } else {
    missing = List.map(List.range(count, 4), |_| (Str(""), Word))
    g = push(env, g, List.append(List.map(parts, |p| (p, Word)), missing))
    give(runtime_call(env, g, FN_JOIN), Word, want, last)
  }
}
""",
}

ENCODERS = {
    ("amd64", "load32"): """
pub fn load32(dst: Int, base: Int, disp: Int) -> Ins {
  rm(LOAD32, dst, base, disp)
}
""",
    ("amd64", "store8"): """
pub fn store8(base: Int, disp: Int, src: Int) -> Ins {
  rm(STORE8, src, base, disp)
}
""",
    ("amd64", "sub64_ri"): """
pub fn sub64_ri(dst: Int, n: Int) -> Ins {
  ri(SUB_I, True, dst, n)
}
""",
    ("aarch", "ldr_w"): """
pub fn ldr_w(d: Int, n: Int, index: Int) -> Ins {
  rri(word(0xB940, 0), d, n, index)
}
""",
    ("aarch", "load_small"): """
pub fn load_small(d: Int, n: Int) -> Ins {
  if n < 0 {

    Op(Int.bit_or(word(0x1280, 0), at(Int.bit_not(n), 5) + d))
  } else {
    movz(d, n, 0)
  }
}
""",
}

IR_NAMES = """
$ir.div_unchecked $ir.rem_unchecked $ir.udiv_unchecked $ir.urem_unchecked $ir.shl_in_range
$ir.shr_arith_in_range $ir.shr_logical_in_range $ir.ushl_in_range $ir.ushr_in_range
$ir.array_put $ir.array_set $ir.share $ir.share_if $ir.array_copy $ir.array_zero
$ir.array_slice $ir.array_same $ir.array_scan $ir.concat_parts $ir.array_fill
""".split()
ROUTINE_NAMES = {
    "runtime": """
map collect move allocate compare same_text concat slice bytes words_le_rev byte_chunks array
array_zero array_slice array_same array_scan concat_parts array_fill array_copy from_cstr
argument program_path write cstr fs_read_chunks fs_read_dir_chunks fs_write_file fs_exists
fs_is_dir fs_mkdir fs_unlink start collect_keep current_const throw_defect prepend_const_name
cycle_defect
""".split() + ['divided by zero'],
    "x64_runtime": """
start map collect collect_live move allocate compare same_text concat throw_defect
prepend_const_name cycle_defect slice bytes words_le_rev byte_chunks array array_zero
array_slice array_same array_scan concat_parts array_fill array_copy from_cstr argument
program_path write cstr fs_read_chunks fs_read_dir_chunks fs_write_file fs_exists fs_is_dir
fs_mkdir fs_unlink sys_map sys_unmap sys_write sys_read sys_close sys_open_ro sys_open_dir
sys_open_create sys_unlink sys_mkdir sys_access sys_getdirents sys_is_linux exit
""".split() + ['divided by zero'],
}



DENSE_NAMES = "dense_sum32 dense_and32 dense_or32 dense_xor32 dense_copy_words dense_inc32 dense_not_bool".split()
IR_NAMES.extend("$ir." + name for name in DENSE_NAMES)
for names in ROUTINE_NAMES.values():
    names.extend(DENSE_NAMES)

# Keep the four complete generators reviewable. In particular, length is the high
# word, not the sharing flag, and narrow arithmetic must clear the upper bits.
DENSE_LEAVES = {
    ("runtime", "dense_reduce"): """
fn dense_reduce(op: fn(Int, Int, Int) -> Ins, unit: Int) -> List[Ins] {
  List.flatten([
    [Aarch.ldr_w(2, 0, 1), Aarch.IfZero(2, 4)],
    Aarch.load_int(4, unit),
    [
      Aarch.mov_w(5, 4), Aarch.mov_w(6, 4), Aarch.mov_w(7, 4),
      Aarch.Mark(1), Aarch.cmp_i(2, 4), Aarch.GotoIf(Aarch.LO, 2),
      Aarch.ldr(8, 0, 1), Aarch.ldr(9, 0, 2), Aarch.ldr(10, 0, 3), Aarch.ldr(11, 0, 4),
      op(4, 4, 8), op(5, 5, 9), op(6, 6, 10), op(7, 7, 11),
      Aarch.add_i(0, 0, 32), Aarch.sub_i(2, 2, 4), Aarch.Goto(1),
      Aarch.Mark(2), op(4, 4, 5), op(6, 6, 7), op(4, 4, 6), op(1, 1, 4),
      Aarch.Mark(3), Aarch.IfZero(2, 4),
      Aarch.ldr(8, 0, 1), op(1, 1, 8),
      Aarch.add_i(0, 0, 8), Aarch.sub_i(2, 2, 1), Aarch.Goto(3),
      Aarch.Mark(4), Aarch.mov_w(0, 1), Aarch.ret(),
    ],
  ])
}
""",
    ("runtime", "dense_map"): """
fn dense_map(transform: fn(Int) -> List[Ins]) -> List[Ins] {
  lane = |i| List.flatten([[Aarch.ldr(4, 0, i)], transform(4), [Aarch.str(4, 3, i)]])
  List.flatten([
    [
      Aarch.ldr_w(2, 0, 1), Aarch.mov(3, 1), Aarch.movz(5, 1, 0),
      Aarch.Mark(1), Aarch.cmp_i(2, 4), Aarch.GotoIf(Aarch.LO, 2),
    ],
    lane(1), lane(2), lane(3), lane(4),
    [
      Aarch.add_i(0, 0, 32), Aarch.add_i(3, 3, 32), Aarch.sub_i(2, 2, 4), Aarch.Goto(1),
      Aarch.Mark(2), Aarch.IfZero(2, 3),
    ],
    lane(1),
    [
      Aarch.add_i(0, 0, 8), Aarch.add_i(3, 3, 8), Aarch.sub_i(2, 2, 1), Aarch.Goto(2),
      Aarch.Mark(3), Aarch.mov(0, 1), Aarch.ret(),
    ],
  ])
}
""",
    ("x64_runtime", "dense_reduce"): """
fn dense_reduce(op: Int, unit: Int) -> List[Ins] {
  combine = |d, s| Amd64.rr(op, d, s)
  [
    load32(RDX, RAX, 4),
    load_int(R8, unit), load_int(R9, unit), load_int(R10, unit), load_int(R11, unit),
    Mark(1), Amd64.cmp32_ri(RDX, 4), Jcc(CC_B, 2),
    load32(RSI, RAX, 8), combine(R8, RSI),
    load32(RSI, RAX, 16), combine(R9, RSI),
    load32(RSI, RAX, 24), combine(R10, RSI),
    load32(RSI, RAX, 32), combine(R11, RSI),
    add64_ri(RAX, 32), sub64_ri(RDX, 4), Jmp(1),
    Mark(2), combine(R8, R9), combine(R10, R11), combine(R8, R10), combine(RCX, R8),
    Mark(3), Amd64.cmp32_ri(RDX, 0), Jcc(CC_E, 4),
    load32(RSI, RAX, 8), combine(RCX, RSI),
    add64_ri(RAX, 8), sub64_ri(RDX, 1), Jmp(3),
    Mark(4), Amd64.mov32_rr(RAX, RCX), ret(),
  ]
}
""",
    ("x64_runtime", "dense_map"): """
fn dense_map(transform: List[Ins]) -> List[Ins] {
  lane = |offset| List.flatten([[load64(R8, RAX, offset)], transform, [store64(RDI, offset, R8)]])
  List.flatten([
    [load32(RDX, RAX, 4), mov_rr(RDI, RCX), Mark(1), Amd64.cmp32_ri(RDX, 4), Jcc(CC_B, 2)],
    lane(8), lane(16), lane(24), lane(32),
    [
      add64_ri(RAX, 32), add64_ri(RDI, 32), sub64_ri(RDX, 4), Jmp(1),
      Mark(2), Amd64.cmp32_ri(RDX, 0), Jcc(CC_E, 3),
    ],
    lane(8),
    [
      add64_ri(RAX, 8), add64_ri(RDI, 8), sub64_ri(RDX, 1), Jmp(2),
      Mark(3), mov_rr(RAX, RCX), ret(),
    ],
  ])
}
""",
}

DENSE_BINDINGS = {
    "runtime": """
Routine("dense_sum32", dense_reduce(Aarch.add_w, 0)),
Routine("dense_and32", dense_reduce(Aarch.and_w, -1)),
Routine("dense_or32", dense_reduce(Aarch.orr_w, 0)),
Routine("dense_xor32", dense_reduce(Aarch.eor_w, 0)),
Routine("dense_copy_words", dense_map(|_| [])),
Routine("dense_inc32", dense_map(|r| [Aarch.add_wi(r, r, 1)])),
Routine("dense_not_bool", dense_map(|r| [Aarch.eor_w(r, r, 5)])),
""",
    "x64_runtime": """
written("dense_sum32", dense_reduce(Amd64.ADD, 0)),
written("dense_and32", dense_reduce(Amd64.AND, -1)),
written("dense_or32", dense_reduce(Amd64.OR, 0)),
written("dense_xor32", dense_reduce(Amd64.XOR, 0)),
written("dense_copy_words", dense_map([])),
written("dense_inc32", dense_map([Amd64.add32_ri(R8, 1)])),
written("dense_not_bool", dense_map([Amd64.ri(Amd64.XOR_I, False, R8, 1)])),
""",
    "arm_prims": """
("$ir.dense_sum32", two(Routine("dense_sum32"))),
("$ir.dense_and32", two(Routine("dense_and32"))),
("$ir.dense_or32", two(Routine("dense_or32"))),
("$ir.dense_xor32", two(Routine("dense_xor32"))),
("$ir.dense_copy_words", two(Routine("dense_copy_words"))),
("$ir.dense_inc32", two(Routine("dense_inc32"))),
("$ir.dense_not_bool", two(Routine("dense_not_bool"))),
""",
    "x64_low": """
("$ir.dense_sum32", Routine("dense_sum32")),
("$ir.dense_and32", Routine("dense_and32")),
("$ir.dense_or32", Routine("dense_or32")),
("$ir.dense_xor32", Routine("dense_xor32")),
("$ir.dense_copy_words", Routine("dense_copy_words")),
("$ir.dense_inc32", Routine("dense_inc32")),
("$ir.dense_not_bool", Routine("dense_not_bool")),
""",
}

ENCODERS.update({
    ("aarch", "mov_w"): """
pub fn mov_w(d: Int, n: Int) -> Ins {
  rrr(word(0x2A00, 0), d, 31, n)
}
""",
    ("aarch", "add_w"): """
pub fn add_w(d: Int, n: Int, m: Int) -> Ins {
  rrr(word(0x0B00, 0), d, n, m)
}
""",
    ("aarch", "add_wi"): """
pub fn add_wi(d: Int, n: Int, imm: Int) -> Ins {
  rri(word(0x1100, 0), d, n, imm)
}
""",
    ("aarch", "and_w"): """
pub fn and_w(d: Int, n: Int, m: Int) -> Ins {
  rrr(word(0x0A00, 0), d, n, m)
}
""",
    ("aarch", "orr_w"): """
pub fn orr_w(d: Int, n: Int, m: Int) -> Ins {
  rrr(word(0x2A00, 0), d, n, m)
}
""",
    ("aarch", "eor_w"): """
pub fn eor_w(d: Int, n: Int, m: Int) -> Ins {
  rrr(word(0x4A00, 0), d, n, m)
}
""",
    ("amd64", "rr"): """
pub fn rr(op: Int, reg: Int, other: Int) -> Ins {
  then(head(op, reg, 0, other), 1, modrm(3, reg, other))
}
""",
    ("amd64", "ri"): """
pub fn ri(what: Int, is_wide: Bool, reg: Int, n: Int) -> Ins {
  size = width(n)
  first = head(wide(is_wide, if size == 1 { 0x83 } else { 0x81 }), 0, 0, reg)
  then(then(first, 1, modrm(3, what, reg)), size, n)
}
""",
    ("amd64", "mov32_rr"): """
pub fn mov32_rr(dst: Int, src: Int) -> Ins {
  rr(STORE32, src, dst)
}
""",
    ("amd64", "add32_ri"): """
pub fn add32_ri(dst: Int, n: Int) -> Ins {
  ri(ADD_I, False, dst, n)
}
""",
})


# Hash the complete declaration including the signature and the table builder.
# Re-audit against the nine-patch sources before changing these fingerprints.
SCOPE_LOCKS = {
    "runtime": (r"pub fn routines\(", r"^}[^\n]*", "6d5956a49c07cc96383a3e50099cfd90b5c40628bc317e818b8a1430ac9ee95f"),
    "x64_runtime": (r"pub fn routines\(", r"^}[^\n]*", "ca939bda6e20b0aed60f1c661e496ee3f248e09cd52785e506ce95921afbfb3e"),
    "arm_prims": (r"fn on_objects\(", r"^}[^\n]*", "04f265300c56bab57a4be2df395f5758643b1ebecd54cb56a7c21e947791d803"),
    "x64_low": (r"const PLANS:", r"(?=^fn plan_is_quiet\()", "8fea25e46dd1bd6790a4706d5ef8374b9f2103255ea0c58c4c42935b3c642aa4"),
}


def scope_digest(module, source):
    # Keep offsets into the original text, but never anchor a lock inside a literal.
    code = SOURCE_TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    if module == "arm_prims":
        helpers = list(re.finditer(r"^fn on_two\(.*?^}[^\n]*", code, re.M | re.S))
        if len(helpers) != 1:
            return None
        helper = source[helpers[0].start():helpers[0].end()]
        if arm_lines(helper) != [
            "fn on_two(form: Int, how: How) -> Operation {",
            "Operation([form, form], form, how)",
            "}",
        ]:
            return None
    start, end, _ = SCOPE_LOCKS[module]
    matches = list(re.finditer("^" + start + ".*?" + end, code, re.M | re.S))
    if len(matches) != 1:
        return None
    body = source[matches[0].start():matches[0].end()]
    if any(c in body for c in ("\r", "\t", "\u00a0")):
        return None
    lines = [line for line in arm_lines(body) if not line.startswith("#")]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def scope_mutations(module, body):
    if module in ("runtime", "x64_runtime"):
        decoy = 'const DECOY = """\n' + body + '\n"""\n'
        yield decoy + body.replace("pub fn routines(", "pub  fn routines(", 1).replace(
            "dense_reduce", "wrong", 1)
        head, expr = body[:-1].split("{", 1)
        yield head + "{ wrong match { dense_reduce ->" + expr + "  }\n}"
        yield head + "{ (|dense_reduce| {" + expr + "  })(wrong)\n}"
        yield body.replace("routines(", "routines(dense_reduce: Int, ", 1)
    elif module == "arm_prims":
        yield body.replace("two = |how| on_two(WORD, how)", "two = |how| on_two(WORD, Routine(\"wrong\"))")
        yield body.replace("two = |how| on_two(WORD, how)", "two = |how| one(how)")
    else:
        # x64 uses PLANS directly. Replace its builder or redirect the same entry.
        yield body.replace("List.fold(", "wrong match { two -> List.fold(").rstrip() + " }\n"
        yield body.replace("List.fold(", "(|two| List.fold(").rstrip() + ")(wrong)\n"
        yield body.replace("Table.insert(t, name, plan)", "Table.insert(t, name, Routine(\"wrong\"))")
        yield body.replace('Routine("dense_sum32")', 'Routine("dense_xor32")')
    for separator in ("\t", "\u00a0", "\r\n", " # trailing\n", " "):
        yield body.replace("\n", separator, 1)


def test_scopes(raw):
    count = 0
    for module, (start, end, _) in SCOPE_LOCKS.items():
        source = raw[module]
        match = re.search("^" + start + ".*?" + end, source, re.M | re.S)
        safe = match[0].replace("\n", "\n  # safe\n\n", 1)
        for body in [safe, *scope_mutations(module, match[0])]:
            mutant = source[:match.start()] + body + source[match.end():]
            rejected = ("registration-scope", module) in verify({**raw, module: mutant})
            if rejected != (body != safe):
                raise ValueError(f"registration scope test failed: {module}")
            count += body != safe
    print(f"PASS registration scope mutations {count}/{count} and four safe comments")
    return count


def dense_locks(s):
    for (module, name), contract in DENSE_LEAVES.items():
        bodies = re.findall(rf"^fn {name}\(.*?^}}", s[module], re.S | re.M)
        normalize = arm_lines if module == "runtime" else compact
        if len(bodies) != 1 or normalize(bodies[0]) != normalize(contract):
            yield "dense-leaf", module + "." + name
    for module, contract in DENSE_BINDINGS.items():
        if module == "x64_low":
            table = s[module].partition("const PLANS:")[2]
        else:
            name = "on_objects" if module == "arm_prims" else "routines"
            table = function(s[module], name)
        for line in contract.strip().splitlines():
            if table.count(line) != 1:
                yield "dense-binding", module
    for key, value in (("ADD", "0x03"), ("AND", "0x23"), ("OR", "0x0B"), ("XOR", "0x33"),
                       ("STORE32", "0x89"), ("XOR_I", "6")):
        if re.findall(rf"^pub const {key} = (.*)$", s["amd64"], re.M) != [value]:
            yield "encoder", key


def dense_mutations():
    old = "Operation([form, form], form, how)"
    for new in ("Operation([form], form, how)", 'Operation([form, form], form, Routine("wrong"))'):
        yield ("registration-scope", "arm_prims"), "arm_prims", "fn on_two(", old, new
    for module, signature in (("runtime", "List[Routine] {"), ("x64_runtime", "List[X64Routine] {")):
        for name in ("dense_reduce", "array_same", "array_same_code", "dense_map"):
            yield ("registration-scope", module), module, "pub fn routines(", signature, signature + "\n  " + name + " = wrong"
        entry = DENSE_BINDINGS[module].strip().splitlines()[0]
        yield ("dense-binding", module), module, entry, entry, entry.replace("dense_reduce", "wrong") + " # " + entry

    for module, name, old, new in (
        ("runtime", "dense_reduce", "ldr_w(2, 0, 1)", "ldr_w(2, 0, 0)"),
        ("runtime", "dense_map", "ldr_w(2, 0, 1)", "ldr(2, 0, 0)"),
        ("runtime", "dense_reduce", "mov_w(0, 1)", "mov(0, 1)"),
        ("runtime", "dense_reduce", "op(7, 7, 11)", "op(6, 6, 11)"),
        ("runtime", "dense_reduce", "op(4, 4, 8), ", "op(4, 4, 8),\n"),
        ("runtime", "dense_map", "lane(1), ", "lane(1),\t"),
        ("runtime", "dense_map", "lane(4)", "lane(5)"),
        ("runtime", "dense_map", "Aarch.ret()", "Aarch.CallTo(\"allocate\")"),
        ("x64_runtime", "dense_reduce", "load32(RDX, RAX, 4)", "load64(RDX, RAX, 0)"),
        ("x64_runtime", "dense_map", "load32(RDX, RAX, 4)", "load32(RDX, RAX, 0)"),
        ("x64_runtime", "dense_reduce", "mov32_rr", "mov_rr"),
        ("x64_runtime", "dense_reduce", "combine(R11, RSI)", "combine(R10, RSI)"),
        ("x64_runtime", "dense_map", "store64", "store32"),
        ("x64_runtime", "dense_map", "lane(32)", "lane(40)"),
    ):
        yield ("dense-leaf", module + "." + name), module, "fn " + name, old, new
    for module, body in DENSE_BINDINGS.items():
        for line in body.strip().splitlines():
            yield ("registration", module), module, line, line, line + " " + line
            yield ("dense-binding", module), module, line, line, line.replace("dense_", "wrong_", 1)


def registrations(s):
    for module in ("arm_prims", "x64_low"):
        names = re.findall(r'"(\$ir\.\w+)"', s[module])
        expected = set(IR_NAMES)
        if module == "x64_low":
            expected.add("$ir.item_at")
        if Counter(names) != Counter(expected):
            yield "registration", module
    for module, names in ROUTINE_NAMES.items():
        body = function(s[module], "routines")
        keys = re.findall(r'\(\s*"([^"]+)"\s*,', body)
        if Counter(keys) != Counter(names):
            yield "registration", module


    system = ("sys_map sys_unmap sys_write sys_open_ro sys_open_dir sys_open_create sys_read "
              "sys_close sys_unlink sys_mkdir sys_access sys_getdirents sys_is_linux exit").split()
    for os_name in ("MACOS", "LINUX"):
        entries = re.findall(rf"^const {os_name}: .*? = \[(.*?)^\]", s["runtime"], re.M | re.S)
        if len(entries) != 1 or Counter(re.findall(r'\(\s*"([^"]+)"', entries[0])) != Counter(system):
            yield "registration", os_name


def spot_checks(s):
    for (module, name), contract in ENCODERS.items():
        if function(s[module], name) != compact(contract):
            yield "encoder", name
    for key, value in (("LOAD32", "0x8B"), ("STORE8", "0x1088"), ("SUB_I", "5")):
        if re.findall(rf"^pub const {key} = (.*)$", s["amd64"], re.M) != [value]:
            yield "encoder", key
    for op, fn, expr in (("ldrw", "three", "Aarch.ldr_w(a, b, c)"),
                         ("int", "two", "Aarch.load_small(a, b)")):
        body = function(s["asm_text"], fn)
        if body.count(f'"{op}"') != 1 or f'"{op}" -> {expr}' not in body:
            yield "encoder", op
    for name, fn, contract in (
        ("array_zero", "of_one", """
            zero = JsCode.literal("0")
            elements = JsCode.method(JsCode.call("Array", [a]), "fill", [zero])
            JsCode.object([("t", zero), ("f", elements)])
        """),
        ("array_slice", "of_three", """
            elements = JsCode.with_trace(JsCode.method(JsCode.member(a, "f"), "slice", [b, c]), READS)
            JsCode.object([("t", JsCode.literal("0")), ("f", elements)])
        """),
    ):
        token = f'"$ir.{name}"'
        if (s["js_prims"].count(token) != 1
                or token + " -> { " + compact(contract) + " }" not in function(s["js_prims"], fn)):
            yield "js", name


def native(s):
    yield from registrations(s)
    yield from dense_locks(s)
    yield from spot_checks(s)
    for (arch, name), contract in NATIVE.items():
        x = arch == "x64"
        source = s["x64_runtime" if x else "runtime"]
        actual = block(source, name, x, arm=not x)
        expected_body = compact(contract) if x else arm_lines(contract)
        body = actual if x else "\n".join(actual)
        audited = expected_body if x else "\n".join(expected_body)
        label = f"{arch}.{name}"
        entry = (f'written("{name}", {name}_code())' if x else
                 f'("{name}", {name.upper()})')
        if source.count(entry) != 1:
            yield "binding", label
        if name == "concat":
            table = s["x64_low"].partition("const PLANS:")[2] if x else function(s["arm_prims"], "on_objects")
            binding = 'Routine("concat")' if x else 'one(Routine("concat"))'
            for prim in ("String.concat", "Std.Bytes.concat"):
                if table.count(f'"{prim}"') != 1 or f'("{prim}", {binding})' not in table:
                    yield "binding", f"{arch}.{prim}"
        else:
            arity = {"array_slice": "three", "array_scan": "two", "array_same": "two"}.get(name, "one")
            call = f'Routine("{name}")'
            binding = call if x else f'{arity}({call})'
            if s["x64_low" if x else "arm_prims"].count(f'("$ir.{name}", {binding})') != 1:
                yield "binding", label
        if name == "array_same":
            prefix = ("load32(R8, RAX, 4), load32(R9, RCX, 4), cmp32_rr(R8, R9), Jcc(CC_NE, l_false),"
                      if x else "ldrw x2 x0 1\nldrw x3 x1 1\ncmp x2 x3\nif ne different")
            if prefix not in body:
                yield "length", label
        if name == "array_scan" and x:
            if "mov_simm32" in body or not body.endswith("Mark(missing), load_int(RAX, -1), ret(), ]"):
                yield "sentinel", label
        # Frames are local deltas in the internal ABI. Leaf paths have no frame.
        size = {"array_zero": 16, "array_slice": 32, "concat": 16}.get(name, 0)
        if x:
            changes = re.findall(r'\w+\(RSP, [^,)]+\)|(?:push|pop)\w*\([^)]*\)', body)
            changes = [op for op in changes if not op.startswith("store64_zero(")]
            expected = [f"sub64_ri(RSP, {size})", f"add64_ri(RSP, {size})"] if size else []
        else:
            changes = re.findall(r'enter \d+|leave|(?:addi|subi) sp sp \d+', body)
            expected = [f"enter {size // 8}", "leave"] if size else []
        if changes != expected:
            yield "frame", label
        call = 'CallTo("allocate")' if x else "call allocate"
        if body.count(call) != int(bool(size)) or body.partition(call)[0] != audited.partition(call)[0]:
            yield "precall" if size or call in body else "leaf", label
        if size:
            reloads = {
                ("arm", "array_zero"): "ldr x2 sp 0",
                ("arm", "array_slice"): "ldr x1 sp 0\nldr x3 sp 1\nldr x2 sp 2",
                ("arm", "concat"): "ldr x1 sp 1\nldr x5 sp 0",
                ("x64", "array_zero"): "load64(RCX, RSP, 0)",
                ("x64", "array_slice"): "load64(RSI, RSP, 0), load64(RDX, RSP, 8), load64(RCX, RSP, 16)",
                ("x64", "concat"): "load64(RCX, RSP, 8), load64(R8, RSP, 0)",
            }
            if not body.partition(call)[2].lstrip(", \n").startswith(reloads[arch, name]):
                yield "reload", label
        if actual != expected_body:
            yield "copy" if name == "concat" else "sequence", label
    if (function(s["amd64"], "load_int").split("{", 1)[1].strip() !=
            "if n == 0 { xor32_rr(dst, dst) } else { load_int_keeping_flags(dst, n) } }"
            or not function(s["amd64"], "load_int_keeping_flags").endswith(
                "{ then(head(0xB8 + low3(dst), 0, 0, dst), 4, n) }")):
        yield "sentinel", "amd64.load_int"


def wasm(s):
    runtime = s["wasm_runtime"]
    tables = re.findall(r"^const ROUTINES = \[(.*?)^\]", runtime, re.M | re.S)
    if len(tables) != 1:
        raise ValueError("missing or duplicate Wasm ROUTINES")
    row = re.compile(r'\(\s*"(\w+)",\s*"([^"]+)",\s*(\w+),?\s*\)\s*,')
    rows = row.findall(tables[0])
    if row.sub("", tables[0]).strip() or rows != [(n, h, n.upper()) for n, h in HEADERS.items()]:
        yield "headers", "ROUTINES"
    for name, contract in WASM_BODIES.items():
        if block(runtime, name) != compact(contract):
            yield "body", name
    for name, contract in CODEGEN.items():
        if function(s["wasm_codegen"], name) != compact(contract):
            yield "codegen", name
    code = function(s["wasm_codegen"], "gen_special")
    facts = function(s["wasm_facts"], "collects_itself")
    kinds = function(s["wasm_kinds"], "special")
    if "(FN_START + i, name)" not in runtime or not rows or rows[0][0] != "start":
        yield "index", "base"
    for helper in ("take", "collect_with"):
        if rows.count((helper, HEADERS[helper], helper.upper())) != 1:
            yield "roots", helper
    if not re.search(r'^pub const FN_START = 4$', s["wasm_code"], re.M):
        yield "index", "start"
    for name, index in INDEX.items():
        key = name.upper()
        if (not re.search(rf'^pub const FN_{key} = {index}$', s["wasm_code"], re.M)
                or rows[index - 4:index - 3] != [(name, HEADERS[name], key)]):
            yield "index", name
    for module, body, keys in (
        ("dispatch", code, "array_put array_set share share_if array_fill array_zero array_slice concat_parts array_copy"),
        ("collects", facts, "array_fill array_zero array_slice concat_parts array_copy array_set"),
        ("signature", kinds, "array_put array_set array_fill array_zero array_slice concat_parts array_copy share share_if"),
    ):
        if Counter(re.findall(r'"\$ir\.(\w+)"', body)) != Counter(keys.split()):
            yield "arm-keys", module
    for token in ('"String.concat"', '"Std.Bytes.concat"', '"$ir.array_zero"',
                  '"$ir.array_slice"', '"$ir.concat_parts"'):
        if code.count(token) != 1:
            yield "dispatch-count", token
        if facts.count(token) != 1 or token + " -> True" not in facts:
            yield "collects-count", token
        if kinds.count(token) != 1:
            yield "signature-count", token
    for name, args in (("array_zero", "Small"), ("array_slice", "Word, Small, Small"),
                       ("concat_parts", "Word")):
        if f'"$ir.{name}" -> True' not in facts:
            yield "collects", name
        if f'"$ir.{name}" -> Signature([{args}], Word)' not in kinds:
            yield "signature", name
    for name, route in (
        ("array_zero", '("$ir.array_zero", [_]) -> by_runtime(FN_ARRAY_ZERO)'),
        ("array_slice", '("$ir.array_slice", [_, _, _]) -> by_runtime(FN_ARRAY_SLICE)'),
        ("concat_parts", '("$ir.concat_parts", [list]) -> short_concat(list) match { '
         'Some(parts) -> gen_join(env, g, parts, want, last) None -> by_runtime(FN_CONCAT_PARTS) }'),
        ("join", "runtime_call(env, g, FN_JOIN)"),
        ("concat", '("String.concat", _) -> by_runtime(FN_CONCAT)'),
    ):
        body = function(s["wasm_codegen"], "gen_join") if name == "join" else code
        if body.count(route) != 1:
            yield "dispatch", name
    if '("Std.Bytes.concat", _) -> by_runtime(FN_CONCAT)' not in code:
        yield "dispatch", "bytes"
    take = block(runtime, "take")
    due = "DUE if a b c d collect_with() end"
    retry = ("size 2048 <=u if size alloc() return end size 7 find() p:= not if "
             "a b c d collect_with() size 7 find() p:= not if out_of_memory() end end size taken() p")
    if not take.startswith(due + " "):
        yield "due", "take"
    if not take.endswith(" " + retry) or (take.startswith(due) and take != due + " " + retry):
        yield "retry", "take"
    saves = " ".join(f"TOP {arg} i64!{i * 8}" for i, arg in enumerate("abcd"))
    if block(runtime, "collect_with") != saves + " TOP 32 + TOP= collect() TOP 32 - TOP=":
        yield "roots", "collect_with"
    for name, args in (("concat_parts", "list 0L 0L 0L"), ("array_slice", "a 0L 0L 0L"),
                       ("array_zero", "0L 0L 0L 0L"), ("new_text", "a b c d")):
        if f" {args} take()" not in block(runtime, name):
            yield "take-args", name


# The gen_special lock includes the local by_runtime closure.
DISPATCH_BODIES = {
    ("wasm_codegen", "gen_special"): """
fn gen_special(env: Env, g: Gen, name: String, args: List[Core], want: Kind, last: Bool) -> Gen {
  s = WasmKinds.special(name)
  by_runtime = |index: Int| {
    g = push(env, g, List.zip(args, s.params))
    give(runtime_call(env, g, index), s.result, want, last)
  }
  (name, args) match {
    ("Std.Array.item_at", [_, _]) -> {
      g = push(env, g, List.zip(args, s.params))
      give(load(code(g, INDEXED), 8, want), want, want, last)
    }
    ("$ir.array_put", [a, i, x]) -> give_unit(gen_put(env, g, a, i, x), want, last)
    ("$ir.array_set", [_, _, _]) -> {
      g = push(env, g, List.zip(args, s.params))
      (x, g) = hold(g, Word)
      (i, g) = hold(g, Small)
      (at, g) = hold(g, Word)

      (label, g) = if_void(code(ins(g, Get(at)), HAS_MARK))
      g = runtime_call(env, ins(g, Get(at)), FN_ARRAY_COPY)
      g = end(ins(g, Set(at)), label)
      g = codes(ins(g, Get(at)), [[0xA7], WasmCode.local_get(i), INDEXED])
      g = code(ins(g, Get(x)), WasmCode.i64_store(8))
      give(ins(g, Get(at)), Word, want, last)
    }
    ("$ir.share", [_]) -> {
      g = push(env, g, List.zip(args, s.params))
      give(code(g, WasmCode.call(FN_SHARE)), Word, want, last)
    }
    ("$ir.share_if", [_, _]) -> {
      g = push(
        env,
        g,
        [
          (List.head(args) |> Option.or(Num(0)), Word),
          (List.last(args) |> Option.or(Num(0)), Word),
        ],
      )
      (x, g) = hold(g, Word)
      (label, g) = if_label(code(g, HAS_MARK))
      g = ins(ins(g, If(label, I64)), Get(x))
      g = ins(ins(code(g, WasmCode.call(FN_SHARE)), Else), Get(x))
      give(end(g, label), Word, want, last)
    }
    ("Ord.compare", [a, b]) -> give(gen_order(env, g, a, b), Small, want, last)
    ("Eq.eq", [a, b]) -> {
      k = shared_kind(env, g, a, b)
      g = push(env, g, [(a, k), (b, k)])
      g = if k == Word {
        codes(g, [WasmCode.call(FN_COMPARE), [0x45]])
      } else {
        code(g, [comparison("==", k)])
      }
      give(g, Small, want, last)
    }
    ("UInt.ord", [_, _]) -> give(
      order(push(env, g, List.zip(args, s.params)), Small, 0x4B, 0x49),
      Small,
      want,
      last,
    )
    ("Float.to_bits", [a]) -> give(real_bits(gen(env, g, a, Real, False)), ULong, want, last)
    ("$ir.array_fill", _) -> by_runtime(FN_ARRAY_FILL)
    ("$ir.array_zero", [_]) -> by_runtime(FN_ARRAY_ZERO)
    ("$ir.array_slice", [_, _, _]) -> by_runtime(FN_ARRAY_SLICE)
    ("$ir.concat_parts", [list]) -> short_concat(list) match {
      Some(parts) -> gen_join(env, g, parts, want, last)
      None        -> by_runtime(FN_CONCAT_PARTS)
    }
    ("$ir.array_copy", _) -> by_runtime(FN_ARRAY_COPY)
    ("String.concat", _) -> by_runtime(FN_CONCAT)
    ("Std.Bytes.concat", _) -> by_runtime(FN_CONCAT)
    ("Std.Bytes.of_bytes", _) -> by_runtime(FN_OF_BYTES)
    ("Std.Bytes.of_u32_le_rev", _) -> by_runtime(FN_OF_WORDS_REV)
    ("Std.Bytes.of_byte_chunks", _) -> by_runtime(FN_OF_CHUNKS)
    ("Std.Bytes.slice_between", _) -> by_runtime(FN_SLICE)
    ("Std.Array.from_list", _) -> by_runtime(FN_ARRAY)
    ("Std.Process.arg_at", _) -> by_runtime(FN_ARG_AT)
    ("Std.Process.program_path", _) -> by_runtime(FN_PROGRAM_PATH)
    ("Std.Process.arg_count", _) -> {
      give(code(g, WasmCode.call(FN_ARG_COUNT)), Small, want, last)
    }
    ("Prelude.write", _) -> gen_write(env, g, args, want, last)
    ("Std.Process.write", _) -> gen_write(env, g, args, want, last)
    ("Prelude.exit", [a]) -> {
      ins(gen(env, g, a, Small, False), Leave([0x10, FN_EXIT, 0], False, False))
    }

    ("Prelude.current_const", _) -> give(constant(g, Str(""), want), want, want, last)
    ("Prelude.clear_const", _) -> give_unit(g, want, last)

    _ -> give_unit(push(env, g, List.zip(args, s.params)), want, last)
  }
}
""",
    ("wasm_facts", "collects_itself"): """
pub fn collects_itself(name: String) -> Bool {
  name match {
    "String.concat"            -> True
    "Std.Bytes.concat"         -> True
    "Std.Bytes.of_bytes"       -> True
    "Std.Bytes.of_u32_le_rev"  -> True
    "Std.Bytes.of_byte_chunks" -> True
    "Std.Bytes.slice_between"  -> True
    "Std.Array.from_list"      -> True
    "$ir.array_fill"           -> True
    "$ir.array_zero"           -> True
    "$ir.array_slice"          -> True
    "$ir.concat_parts"         -> True
    "$ir.array_copy"           -> True
    "$ir.array_set"            -> True
    "Std.Process.arg_at"       -> True
    "Std.Process.program_path" -> True
    _                          -> False
  }
}
""",
    ("wasm_kinds", "special"): """
pub fn special(name: String) -> Signature {
  name match {
    "/"                          -> Signature([Small, Small], Small)
    "%"                          -> Signature([Small, Small], Small)
    "UInt./"                     -> Signature([Small, Small], Small)
    "UInt.%"                     -> Signature([Small, Small], Small)
    "UInt8./"                    -> Signature([Small, Small], Small)
    "UInt8.%"                    -> Signature([Small, Small], Small)
    "Int64./"                    -> Signature([Long, Long], Long)
    "Int64.%"                    -> Signature([Long, Long], Long)
    "UInt64./"                   -> Signature([ULong, ULong], ULong)
    "UInt64.%"                   -> Signature([ULong, ULong], ULong)
    "Int.shift_left"             -> Signature([Small, Small], Small)
    "Int.shift_right"            -> Signature([Small, Small], Small)
    "Int.shift_right_unsigned"   -> Signature([Small, Small], Small)
    "UInt.shift_left"            -> Signature([Small, Small], Small)
    "UInt.shift_right"           -> Signature([Small, Small], Small)
    "UInt8.shift_left"           -> Signature([Small, Small], Small)
    "UInt8.shift_right"          -> Signature([Small, Small], Small)
    "Int64.shift_left"           -> Signature([Long, Small], Long)
    "Int64.shift_right"          -> Signature([Long, Small], Long)
    "Int64.shift_right_unsigned" -> Signature([Long, Small], Long)
    "UInt64.shift_left"          -> Signature([ULong, Small], ULong)
    "UInt64.shift_right"         -> Signature([ULong, Small], ULong)
    "UInt.ord"                   -> Signature([Small, Small], Small)
    "Float.to_bits"              -> Signature([Real], ULong)
    "Ord.compare"                -> Signature([Word, Word], Small)
    "Eq.eq"                      -> Signature([Word, Word], Small)
    "Std.Array.item_at"          -> Signature([Address, Small], Word)
    "$ir.array_put"              -> Signature([Address, Small, Word], Small)
    "$ir.array_set"              -> Signature([Word, Small, Word], Word)
    "$ir.array_fill"             -> Signature([Word, Small], Word)
    "$ir.array_zero"             -> Signature([Small], Word)
    "$ir.array_slice"            -> Signature([Word, Small, Small], Word)
    "$ir.concat_parts"           -> Signature([Word], Word)
    "$ir.array_copy"             -> Signature([Word], Word)
    "$ir.share"                  -> Signature([Word], Word)
    "$ir.share_if"               -> Signature([Address, Word], Word)
    "String.concat"              -> Signature([Word], Word)
    "Std.Bytes.concat"           -> Signature([Word], Word)
    "Std.Bytes.of_bytes"         -> Signature([Word], Word)
    "Std.Bytes.of_u32_le_rev"    -> Signature([Word], Word)
    "Std.Bytes.of_byte_chunks"   -> Signature([Word], Word)
    "Std.Bytes.slice_between"    -> Signature([Word, Small, Small], Word)
    "Std.Array.from_list"        -> Signature([Word], Word)
    "Prelude.current_const"      -> Signature([], Word)
    "Prelude.clear_const"        -> Signature([], Small)
    "Prelude.exit"               -> Signature([Small], Small)
    "Prelude.write"              -> Signature([Small, Word], Small)
    "Std.Process.write"          -> Signature([Small, Word], Small)
    "Std.Process.arg_count"      -> Signature([], Small)
    "Std.Process.arg_at"         -> Signature([Small], Word)
    "Std.Process.program_path"   -> Signature([], Word)
    "Std.Fs.is_linux"            -> Signature([], Small)
    "Std.Fs.read_chunks"         -> Signature([Nothing], Word)
    "Std.Fs.read_dir_chunks"     -> Signature([Nothing], Word)
    "Std.Fs.exists"              -> Signature([Nothing], Small)
    "Std.Fs.is_dir"              -> Signature([Nothing], Small)
    "Std.Fs.mkdir"               -> Signature([Nothing], Small)
    "Std.Fs.remove"              -> Signature([Nothing], Small)
    "Std.Fs.write_file"          -> Signature([Nothing, Nothing, Nothing], Small)
    _                            -> panic("wasm: unknown intrinsic #{name}")
  }
}
""",
    ("js_prims", "of_one"): """
fn of_one(name: String, a: Js) -> Js {
  name match {
    "neg"                         -> JsCode.negated(a)
    "not"                         -> JsCode.not(a)
    "Int.bit_not"                 -> inverted(a, Done)
    "Int64.neg"                   -> int64(minus(a))
    "Int64.from_int"              -> JsCode.call("BigInt", [a])
    "Int64.to_int" -> {
      JsCode.call("Number", [JsCode.call("BigInt.asIntN", [JsCode.literal("32"), a])])
    }
    "Int64.bit_not"               -> int64(inverted(a, Done))
    "UInt.to_int64"               -> JsCode.call("BigInt", [a])
    "UInt.from_int_bits"          -> as_uint(a)
    "UInt.to_int_bits"            -> as_int(a)
    "UInt.bit_not"                -> inverted(a, ToUInt(32))
    "UInt64.from_uint"            -> JsCode.call("BigInt", [a])
    "UInt64.from_int64_bits"      -> uint64(a)
    "UInt64.to_int64_bits"        -> int64(a)
    "UInt64.bit_not"              -> uint64(inverted(a, Done))
    "UInt8.to_int"                -> a
    "UInt8.from_int_bits"         -> low_byte(a)
    "UInt8.bit_not"               -> low_byte(inverted(a, Done))
    "Float.neg"                   -> minus(a)
    "Float.from_int"              -> JsCode.value(a)
    "Float.to_bits"               -> JsCode.call("$bits_of_float", [a])
    "Float.from_bits"             -> JsCode.call("$float_of_bits", [a])
    "Prelude.exit"                -> acting("process.exit", [a])
    "String.byte_size"            -> JsCode.member(a, "length")
    "String.concat"               -> JsCode.call("$concat", [a])
    "Std.Bytes.size"              -> JsCode.member(a, "length")
    "Std.Bytes.concat"            -> JsCode.call("$concat", [a])
    "Std.Bytes.of_bytes"          -> JsCode.call("$of_bytes", [a])
    "Std.Bytes.of_u32_le_rev"     -> JsCode.call("$of_u32_le_rev", [a])
    "Std.Bytes.of_byte_chunks"    -> JsCode.call("$of_byte_chunks", [a])
    "Std.Bytes.encode_utf8"       -> a
    "Std.Bytes.decode_valid_utf8" -> a
    "Std.Array.from_list"         -> JsCode.call("$array_from_list", [a])
    "Std.Array.size"              -> JsCode.member(JsCode.member(a, "f"), "length")
    "$ir.array_zero" -> {

      zero = JsCode.literal("0")
      elements = JsCode.method(JsCode.call("Array", [a]), "fill", [zero])
      JsCode.object([("t", zero), ("f", elements)])
    }
    "$ir.array_copy" -> {
      elements = JsCode.with_trace(JsCode.method(JsCode.member(a, "f"), "slice", []), READS)
      JsCode.object([("t", JsCode.literal("0")), ("f", elements)])
    }
    "$ir.share"                   -> acting("$share", [a])
    "Std.Process.arg_at"          -> JsCode.call("$arg_at", [a])
    "Std.Fs.read_chunks"          -> acting("$fs_read_chunks", [a])
    "Std.Fs.read_dir_chunks"      -> acting("$fs_read_dir_chunks", [a])
    "Std.Fs.exists"               -> acting("$fs_exists", [a])
    "Std.Fs.is_dir"               -> acting("$fs_is_dir", [a])
    "Std.Fs.mkdir"                -> acting("$fs_mkdir", [a])
    "Std.Fs.remove"               -> acting("$fs_remove", [a])
    _                             -> unknown(name)
  }
}
""",
    ("js_prims", "of_three"): """
fn of_three(name: String, a: Js, b: Js, c: Js) -> Js {
  name match {
    "Std.Bytes.slice_between" -> JsCode.method(a, "substring", [b, c])
    "$ir.array_slice" -> {
      elements = JsCode.with_trace(JsCode.method(JsCode.member(a, "f"), "slice", [b, c]), READS)
      JsCode.object([("t", JsCode.literal("0")), ("f", elements)])
    }
    "$ir.array_put"           -> JsCode.assignment(element(a, b), c)
    "$ir.array_set"           -> acting("$array_set", [a, b, c])
    "Std.Fs.write_file"       -> acting("$fs_write_file", [a, b, c])
    _                         -> unknown(name)
  }
}
""",
}


def verify(raw):
    errors = {("registration-scope", module) for module, (_, _, expected) in SCOPE_LOCKS.items()
              if scope_digest(module, raw[module]) != expected}
    s = {name: strip_comments(source) for name, source in raw.items()}
    errors.update(native(s))
    errors.update(wasm(s))
    for (module, name), contract in DISPATCH_BODIES.items():
        if function(s[module], name) != compact(contract):
            errors.add(("dispatch-body", name))
    return errors


def mutations(s):
    # (expected diagnostic, module, enclosing body marker, edit)
    for arch, file in (("arm", "runtime"), ("x64", "x64_runtime")):
        x = arch == "x64"
        for name in ("array_zero", "array_slice", "array_same", "array_scan", "concat_parts", "concat"):
            anchor = f"fn {name}_code()" if x else f'const {name.upper()} = """'
            label = f"{arch}.{name}"
            def case(rule, old, new):
                return (rule, label), file, anchor, old, new
            entry = f'written("{name}", {name}_code())' if x else f'("{name}", {name.upper()})'
            yield ("binding", label), file, "", entry, entry.replace(f'"{name}"', '"wrong"')
            if name in ("array_zero", "array_slice", "concat"):
                size = 32 if name == "array_slice" else 16
                if x:
                    yield case("frame", f"sub64_ri(RSP, {size})", "sub64_ri(RSP, 8)")
                    yield case("frame", f"add64_ri(RSP, {size})", "add64_ri(RSP, 8)")
                    yield case("precall", 'CallTo("allocate")',
                               'add64_ri(RSI, 8), store64(RSP, 0, RSI), CallTo("allocate")')
                    yield case("reload", 'CallTo("allocate"),', 'CallTo("allocate"), mov_rr(RSI, RAX),')
                else:
                    yield case("frame", f"enter {size // 8}", "enter 1")
                    yield case("frame", "leave", "ret")
                    yield case("precall", "call allocate", "addi x5 x0 8\n    str x5 sp 0\n    call allocate")
                    yield case("reload", "call allocate", "call allocate\n    mov x5 x0")
            else:
                first = compact(NATIVE[arch, name]).split(" ")[0]
                if x:
                    first = {"array_same": "load32(R8", "array_scan": "load32(R8",
                             "concat_parts": 'JumpTo("concat")'}[name]
                yield case("frame", first, ("sub64_ri(RSP, 8), " if x else "enter 1\n    ") + first)
                yield case("precall", first, ('CallTo("allocate"), ' if x else "call allocate\n    ") + first)
            if name == "array_scan":
                yield case("sequence", "add64_ri(R9, 1)" if x else "addi x3 x3 1",
                           "add64_ri(R9, 2)" if x else "addi x3 x3 2")
            if name == "array_same":
                for reg, base in (("R8", "RAX"), ("R9", "RCX")) if x else (("x2", "x0"), ("x3", "x1")):
                    if x:
                        yield case("length", f"load32({reg}, {base}, 4)", f"load64({reg}, {base}, 0)")
                    else:
                        yield case("length", f"ldrw {reg} {base} 1", f"ldr {reg} {base} 0")
            if name == "array_scan" and x:
                yield case("sentinel", "load_int(RAX, -1)", "mov_simm32(RAX, -1)")
            if name == "concat_parts":
                yield case("leaf", '"concat"' if x else "jump concat", '"wrong"' if x else "jump wrong")
            if name == "concat":
                edits = (("cmp64_ri(RDX, 8)", "cmp64_ri(RDX, 7)"), ("CC_B, l_bytes", "CC_A, l_bytes"),
                         ("load8(", "load64("), ("store8(", "store64("), ("sub64_ri(RDX, 8)", "sub64_ri(RDX, 7)"),
                         ("add64_ri(RAX, 8)", "add64_ri(RAX, 0)"), ("Jcc(CC_E, l_part)", "Jcc(CC_NE, l_part)")) if x else (
                         ("cmpi x3 8", "cmpi x3 7"), ("if lo bytes", "if hi bytes"),
                         ("ldrbpost", "ldrpost"), ("strbpost", "strpost"), ("subi x3 x3 8", "subi x3 x3 7"),
                         ("addi x0 x1 8", "addi x0 x1 0"), ("ifzero x3 part", "ifnotzero x3 part"))
                for old, new in edits:
                    yield case("copy", old, new)
    yield ("sentinel", "amd64.load_int"), "amd64", "pub fn load_int_keeping_flags", "0xB8", "0xC7"
    yield ("index", "base"), "wasm_runtime", "", "(FN_START + i, name)", "(FN_START + i + 1, name)"
    for helper in ("take", "collect_with"):
        yield ("roots", helper), "wasm_runtime", "const ROUTINES", f", {helper.upper()}),", ", ALLOC),"
    for name, index in {"start": 4, **INDEX}.items():
        yield ("index", name), "wasm_code", "", f"FN_{name.upper()} = {index}", f"FN_{name.upper()} = 99"
        if name != "start":
            yield ("index", name), "wasm_runtime", "const ROUTINES", f'"{name}"', '"wrong"'
    for name in ("array_zero", "array_slice", "concat_parts"):
        token = f'"$ir.{name}"'
        facts = s["wasm_facts"].split("fn collects_itself", 1)[1]
        line = next(line for line in facts.splitlines() if token in line)
        yield ("collects", name), "wasm_facts", "fn collects_itself", line, line.replace("True", "False")
        yield ("signature", name), "wasm_kinds", token, "], Word)", "], Small)"
    for name, before in (("array_zero", "by_runtime(FN_ARRAY_ZERO)"),
                         ("array_slice", "by_runtime(FN_ARRAY_SLICE)"),
                         ("concat_parts", "by_runtime(FN_CONCAT_PARTS)"),
                         ("join", "runtime_call(env, g, FN_JOIN)"),
                         ("concat", '("String.concat", _) -> by_runtime(FN_CONCAT)')):
        yield ("dispatch", name), "wasm_codegen", "", before, before.replace("FN_", "BAD_")
    for arg in "abcd":
        for rule, anchor in (("due", "DUE if "), ("retry", "size 7 find() p:= not if\n    ")):
            args = "a b c d"
            yield (rule, "take"), "wasm_runtime", "const TAKE =", (
                anchor + args + " collect_with()"), anchor + args.replace(arg, "0L") + " collect_with()"
        old = f"TOP {arg} i64!{8 * 'abcd'.index(arg)}"
        yield ("roots", "collect_with"), "wasm_runtime", "const COLLECT_WITH =", old, old.replace(f" {arg} ", " 0L ")
    for op in ("+", "-"):
        yield ("roots", "collect_with"), "wasm_runtime", "const COLLECT_WITH =", f"32 {op} TOP=", f"24 {op} TOP="
    for name in ("concat_parts", "array_slice", "array_zero", "new_text"):
        yield ("take-args", name), "wasm_runtime", f"const {name.upper()} =", "take()", "alloc()"


# Exact W4B-R1 misses, including the original unbalanced gen_join edit.
REVIEW_MUTATIONS = [
    (('body', 'concat_parts'), 'wasm_runtime', 'const CONCAT_PARTS =',
     'c i32@8 8 +', 'c i32@8 0 +'),
    (('body', 'concat_parts'), 'wasm_runtime', 'const CONCAT_PARTS =',
     'total wrap 15 +', 'total wrap 0 +'),
    (('body', 'concat_parts'), 'wasm_runtime', 'const CONCAT_PARTS =',
     'p total wrap i32!4', 'p 0 i32!4'),
    (('body', 'array_slice'), 'wasm_runtime', 'const ARRAY_SLICE =',
     'hi lo -', 'lo hi -'),
    (('body', 'array_slice'), 'wasm_runtime', 'const ARRAY_SLICE =',
     'lo 3 <<', '0 3 <<'),
    (('body', 'array_zero'), 'wasm_runtime', 'const ARRAY_ZERO =',
     '0 n 3 << fill', '0 n 4 << fill'),
    (('body', 'join'), 'wasm_runtime', 'const JOIN =',
     'b wrap 8 + b wrap i32@4 copy', 'c wrap 8 + c wrap i32@4 copy'),
    (('body', 'join'), 'wasm_runtime', 'const JOIN =',
     'a b c d new_text()', '0L 0L 0L 0L new_text()'),
    (('body', 'concat'), 'wasm_runtime', 'const CONCAT =',
     'total list 0L 0L 0L new_text()', 'total 0L 0L 0L 0L new_text()'),
    (('body', 'copy_bytes'), 'wasm_runtime', 'const COPY_BYTES =',
     'n 8 >=u if', 'n 1 >=u if'),
    (('body', 'new_text'), 'wasm_runtime', 'const NEW_TEXT =',
     '15 +', '0 +'),
    (('headers', 'ROUTINES'), 'wasm_runtime', 'const ROUTINES',
     '"size:i32 a:i64 b:i64 c:i64 d:i64 -> i32 | p:i32"', '"size:i32 b:i64 a:i64 c:i64 d:i64 -> i32 | p:i32"'),
    (('headers', 'ROUTINES'), 'wasm_runtime', 'const ROUTINES',
     '"a:i64 lo:i32 hi:i32', '"a:i64 hi:i32 lo:i32'),
    (('body', 'taken'), 'wasm_runtime', 'const TAKEN =',
     '1 DUE=', '0 DUE='),
    (('codegen', 'short_concat'), 'wasm_codegen', 'fn short_concat',
     'List.reverse(rev)', 'rev'),
    (('codegen', 'short_concat'), 'wasm_codegen', 'fn short_concat',
     'count < 4', 'count < 1'),
    (('codegen', 'gen_join'), 'wasm_codegen', 'fn gen_join',
     'push(env, g, List.append(', 'push(env, g, List.reverse(List.append('),
    (('dispatch-count', '"$ir.array_slice"'), 'wasm_codegen', '',
     '("$ir.array_zero", [_]) ->', '("$ir.array_slice", _) -> by_runtime(FN_ARRAY_COPY)\n    ("$ir.array_zero", [_]) ->'),
    (('collects-count', '"$ir.array_slice"'), 'wasm_facts', 'fn collects_itself',
     '"$ir.array_slice"', '"$ir.array_slice" -> False\n    "$ir.array_slice"'),
    (('encoder', 'load32'), 'amd64', 'pub fn load32(',
     'rm(LOAD32', 'rm(LOAD'),
    (('encoder', 'store8'), 'amd64', 'pub fn store8(',
     'rm(STORE8', 'rm(STORE'),
    (('encoder', 'sub64_ri'), 'amd64', 'pub fn sub64_ri(',
     'True', 'False'),
    (('registration', 'arm_prims'), 'arm_prims', '',
     '("$ir.array_same", two(Routine("array_same"))),', '("$ir.array_same", two(Routine("array_same"))),\n    ("$ir.array_same", two(Routine("array_scan"))),'),
    (('registration', 'runtime'), 'runtime', '',
     '("array_same", ARRAY_SAME),', '("array_same", ARRAY_SAME), ("array_same", ARRAY_SCAN),'),
]


def extra_mutations():
    yield ("codegen", "gen_join"), "wasm_codegen", "fn gen_join", "List.map(parts,", "List.map(List.reverse(parts),"
    for module, entry, override in (
        ("x64_low", '("$ir.array_same", Routine("array_same")),', '("$ir.array_same", Routine("array_scan")),'),
        ("x64_runtime", 'written("array_same", array_same_code()),', 'written("array_same", array_scan_code()),'),
    ):
        yield ("registration", module), module, "", entry, entry + "\n    " + override
    for module, name, anchor, old, new in (
        ("aarch", "ldr_w", "pub fn ldr_w(", "0xB940", "0xF940"),
        ("aarch", "load_small", "pub fn load_small(", "0x1280", "0x9280"),
        ("asm_text", "ldrw", '"ldrw"', "Aarch.ldr_w", "Aarch.ldr"),
        ("asm_text", "int", '"int"', "Aarch.load_small", "Aarch.movz"),
        ("amd64", "LOAD32", "pub const LOAD32 =", "0x8B", "0x89"),
        ("amd64", "STORE8", "pub const STORE8 =", "0x1088", "0x1089"),
        ("amd64", "SUB_I", "pub const SUB_I =", "5", "0"),
    ):
        yield ("encoder", name), module, anchor, old, new
    for name, old, new in (("array_zero", 'literal("0")', 'literal("1")'),
                           ("array_slice", "[b, c]", "[c, b]")):
        yield ("js", name), "js_prims", f'"$ir.{name}"', old, new
    token = '"$ir.concat_parts"'
    yield ("signature-count", token), "wasm_kinds", "fn special", token, (
        token + " -> Signature([], Small)\n    " + token)


def r4_mutations():
    for name, first, second in (
        ("array_zero", "str x0 sp 0", "str zr sp 1"),
        ("array_slice", "ldpqpost v0 x1 32", "stpqpost v0 x4 32"),
    ):
        yield (("sequence", f"arm.{name}"), "runtime", f"const {name.upper()} =",
               first + "\n    " + second, first + " " + second)
    yield (("sequence", "arm.array_zero"), "runtime", "const ARRAY_ZERO =",
           "enter 2", "enter 2\n    # x0 x0 x0 x0")
    for module, name, arm in (
        ("wasm_codegen", "gen_special", "(_, [_]) -> by_runtime(FN_ARRAY_COPY)"),
        ("wasm_facts", "collects_itself", "_ -> False"),
        ("wasm_kinds", "special", "_ -> Signature([], Small)"),
        ("js_prims", "of_one", "_ -> a"),
        ("js_prims", "of_three", "_ -> a"),
    ):
        yield ("dispatch-body", name), module, f"fn {name}(", "match {", "match {\n    " + arm
    for old, new in (
        ("runtime_call(env, g, index)", "runtime_call(env, g, index + 1)"),
        ("List.zip(args, s.params)", "List.zip(List.reverse(args), s.params)"),
    ):
        yield ("dispatch-body", "gen_special"), "wasm_codegen", "by_runtime = |index", old, new
    for arch, module in (("arm", "arm_prims"), ("x64", "x64_low")):
        for prim, wrong in (("String.concat", "array"), ("Std.Bytes.concat", "bytes")):
            binding = 'Routine("concat")' if arch == "x64" else 'one(Routine("concat"))'
            entry = f'("{prim}", {binding})'
            yield ("binding", f"{arch}.{prim}"), module, "", entry, entry.replace('"concat"', f'"{wrong}"')


def self_test(s):
    counts = Counter()
    if len(REVIEW_MUTATIONS) != 24:
        raise ValueError("incomplete W4B-R1 suite")
    r4 = list(r4_mutations())
    if len(r4) != 14:
        raise ValueError("incomplete W4B-R4 suite")
    r5 = [(("sequence", "arm.array_zero"), "runtime", "const ARRAY_ZERO =", old, old.replace(" ", "\t"))
          for old in ("enter 2", "call allocate")]
    dense = list(dense_mutations())
    for expected, file, anchor, old, new in [*dense, *mutations(s), *REVIEW_MUTATIONS, *extra_mutations(), *r4, *r5]:
        source = s[file]
        start = source.index(anchor)
        pos = source.index(old, start)
        mutant = source[:pos] + new + source[pos + len(old):]
        if expected not in verify({**s, file: mutant}):
            raise ValueError(f"missed {expected}: {old} -> {new}")
        counts[expected[0]] += 1
    for rule, count in sorted(counts.items()):
        print(f"{rule}: {count}/{count}")
    print("PASS W4B-R1 24/24")
    print(f"PASS W4B-R4 {len(r4)}/{len(r4)}")
    print(f"PASS W4B-R5 Minor 1 ASCII-space locks {len(r5)}/{len(r5)}")
    print("PASS W4B-R5 Minor 2 scope stated in module documentation")
    print(f"PASS Dense leaf and registration mutations {len(dense)}/{len(dense)}")
    total = sum(counts.values()) + test_scopes(s)
    print(f"PASS mutations {total}/{total} (100%)")


def check(root, test):
    sources = read_sources(root)
    errors = verify(sources)
    if errors:
        raise ValueError(", ".join(f"{rule}:{where}" for rule, where in sorted(errors)))
    print("PASS Dense scalar leaves, narrow arithmetic, length and registrations")
    print("PASS native arm64+x64: bindings frames allocate reload length sentinel concat")
    print("PASS wasm: 13/14/30/31/32 dispatch collects signature take DUE+retry roots")
    print("PASS audited routine locks: native, wasm, encoder spot checks, JS zero/slice")
    if test:
        self_test(sources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    roots = parser.add_mutually_exclusive_group(required=True)
    roots.add_argument("--patched-root", type=Path, help="already patched tree (read only)")
    roots.add_argument("--selfhost-root", type=Path, help="unpatched source tree (read only)")
    parser.add_argument("--patches", help="ordered comma-separated patch paths")
    parser.add_argument("--expected-sha256", help="optional fingerprint of the input tree")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if (args.selfhost_root is None) != (args.patches is None):
        parser.error("--selfhost-root and --patches must be supplied together")
    source = args.patched_root or args.selfhost_root
    if args.expected_sha256 is not None:
        if not re.fullmatch("[0-9a-fA-F]{64}", args.expected_sha256):
            parser.error("expected a 64-digit hexadecimal fingerprint")
        if fingerprint(source) != args.expected_sha256.lower():
            raise ValueError("unexpected input SHA-256")
    if args.patched_root:
        check(source, args.self_test)
        return
    names = [name.strip() for name in args.patches.split(",")]
    if not all(names):
        parser.error("empty patch path")
    patches = [Path(name).resolve(strict=True) for name in names]
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp) / "selfhost"
        shutil.copytree(source / "src", root / "src")
        shutil.copyfile(source / "Pome.toml", root / "Pome.toml")
        for patch in patches:
            subprocess.run(["git", "apply", "--whitespace=error", str(patch)], cwd=root, check=True)
        print(f"PASS patches {len(patches)}/{len(patches)}")
        check(root, args.self_test)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, IndexError, subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL {exc}")
