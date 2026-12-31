"""Verify the compiler's sectionless ELF executables (Python 3.9+)."""
import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import uuid

DENSE_NAMES = ("sum32", "and32", "or32", "xor32", "copy_words", "inc32", "not_bool")

CASES = {
    "dense_phase1_e2e": {"$ir.dense_" + name: {name} for name in DENSE_NAMES},
    "zero_fill": {"zero_fill": {"main"}},
    "bulk_copy": {"bulk_copy": {"effects", "held", "lengths", "scalars", "under_pressure"}},
    "bulk_compare": {"bulk_compare": {"effects", "lengths", "scalars", "shared_headers"}},
    "concat_adoption": {"string_concat": {"main"}, "bytes_concat": {"main"}},
    "bulk_scan": {"bulk_scan": set()},
    "concat_edge": {
        "string_concat": {"chains", "errors", "evaluation_order", "repeated", "sso_and_multibyte", "wide"},
        "bytes_concat": {"chains", "errors", "evaluation_order", "repeated_bytes", "sso_and_multibyte", "bytes_slices"},
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def executable(path):
    data = path.read_bytes()
    require(data[:7] == b"\x7fELF\x02\x01\x01", "not little-endian ELF64")
    typ, machine, version, entry, ph = struct.unpack_from("<HHIQQ", data, 16)
    require((typ, machine, version) == (2, 62, 1), "not x86-64 ET_EXEC")
    header, stride, count = struct.unpack_from("<HHH", data, 52)
    require((header, stride) == (64, 56), "bad ELF header")
    for i in range(count):
        kind, flags, off, va, _, size, mem = struct.unpack_from("<IIQQQQQ", data, ph + stride*i)
        if kind == 1 and flags & 1 and va <= entry < va + size:
            require(size <= mem and off + size <= len(data), "truncated executable segment")
            return data[off + entry - va:off + size], entry
    raise ValueError("entry outside executable PT_LOAD")


def disassemble(path, code, entry):
    tool = shutil.which("llvm-objdump") or shutil.which("objdump")
    require(tool, "install LLVM objdump or GNU binutils")
    version = subprocess.check_output([tool, "--version"], text=True)
    if "GNU" in version:
        # GNU objdump -d alone prints no code on a sectionless ELF.
        raw = path.with_suffix(".bin")
        raw.write_bytes(code)
        args = ["-D", "--insn-width=15", "-b", "binary", "-m", "i386:x86-64", "-M", "intel",
                "--adjust-vma=" + hex(entry), str(raw)]
    else:
        args = ["-d", "--x86-asm-syntax=intel", "--start-address=" + hex(entry), str(path)]
    listing = subprocess.check_output([tool, *args], text=True, stderr=subprocess.PIPE)
    return parse_listing(listing, entry)


def parse_listing(listing, entry):
    ins = {}
    last = None
    for line in listing.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}(?:\s+|$))+)(.*)", line)
        if not match:
            continue
        address, raw, text = match.groups()
        addr = int(address, 16)
        chunk = bytes.fromhex(raw)
        if text.strip():
            last = addr
            ins[addr] = chunk, text.strip()
        else:
            require(last is not None and last + len(ins[last][0]) == addr, "orphan continuation")
            head, mnemonic = ins[last]
            require(len(head) + len(chunk) <= 15, "overlong instruction")
            ins[last] = head + chunk, mnemonic
    require(entry in ins, "disassembler missed entry")
    return ins


def call_targets(ins):
    calls = set()
    for addr, (raw, text) in ins.items():
        if raw[:1] == b"\xe8" and len(raw) == 5 and text.startswith("call"):
            calls.add(addr + 5 + struct.unpack_from("<i", raw, 1)[0])
    return calls


# Exact instruction boundaries, including short branches, four lanes and tail,
# from the x64 dense_reduce and dense_map emitters in asm-dense.patch.
def dense_leaf(name):
    ops = {"sum32": "03", "and32": "23", "or32": "0b", "xor32": "33"}
    if name in ops:
        init = ("41b8ffffffff 41b9ffffffff 41baffffffff 41bbffffffff" if name == "and32"
                else "4533c0 4533c9 4533d2 4533db")
        pattern = f"""8b5004 {init} 83fa04 7225
            8b7008 44OPc6 8b7010 44OPce 8b7018 44OPd6 8b7020 44OPde
            4883c020 4883ea04 e9d6ffffff 45OPc1 45OPd3 45OPc2 41OPc8
            83fa00 7412 8b7008 OPce 4883c008 4883ea01 e9e9ffffff 89c8 c3"""
        pattern = pattern.replace("OP", ops[name])
    else:
        transform = {"copy_words": "", "inc32": "4183c001", "not_bool": "4183f001"}[name]
        skip, back, tail, repeat = ("7241", "e9baffffff", "741d", "e9deffffff") if transform else (
            "7231", "e9caffffff", "7419", "e9e2ffffff")
        lanes = [f"4c8b40{off} {transform} 4c8947{off}" for off in ("08", "10", "18", "20")]
        pattern = f"""8b5004 4889cf 83fa04 {skip} {' '.join(lanes)}
            4883c020 4883c720 4883ea04 {back} 83fa00 {tail} {lanes[0]}
            4883c008 4883c708 4883ea01 {repeat} 4889c8 c3"""
    return [bytes.fromhex(word) for word in pattern.split()]


# array_code through the call opcode for allocate. Its displacement varies by build.
ARRAY_ENTRY = bytes.fromhex("4883ec10 83f900 7d02 33c9 48890424 48894c2408 4889c8 48c1e003 4883c008 e8")


def dense_targets(ins, calls, code, entry):
    # A linear disassembly can straddle the first mov after embedded data.
    # Decode each wrapper from the actual rel32 call destination.
    array = code.find(ARRAY_ENTRY)
    require(array >= 0 and code.count(ARRAY_ENTRY) == 1, "Dense: expected unique array entry")
    seeds = {"sum32": 2147483647, "and32": 1431655765, "or32": 16, "xor32": 37}
    targets = {}
    for name in DENSE_NAMES:
        matches = []
        for start in calls:
            if not entry <= start < entry + len(code):
                continue
            offset = start - entry
            if name in seeds:
                prefix = b"\xb9" + struct.pack("<I", seeds[name])
                if not code.startswith(prefix, offset):
                    continue
                jump = start + len(prefix)
            else:
                prefix = bytes.fromhex("8b5804 488d6424f8 48890424 4889d9 33c0 e8")
                suffix = bytes.fromhex("4889c1 488b0424 4883c408")
                if not (code.startswith(prefix, offset) and code.startswith(suffix, offset + len(prefix) + 4)):
                    continue
                rel = offset + len(prefix)
                if rel + 4 + struct.unpack_from("<i", code, rel)[0] != array:
                    continue
                jump = entry + rel + 4 + len(suffix)
            raw = ins.get(jump, (b"",))[0]
            if len(raw) != 5 or raw[0] != 0xe9:
                continue
            dest = jump + 5 + struct.unpack_from("<i", raw, 1)[0]
            addr = dest
            for expected in dense_leaf(name):
                if ins.get(addr, (None,))[0] != expected:
                    break
                addr += len(expected)
            else:
                matches.append(dest)
        require(len(matches) == 1, f"Dense {name}: expected one called wrapper and exact scalar leaf")
        targets[name] = matches[0]
    return targets


def test_dense():
    entry = 0x401000
    code = bytearray()
    map_calls = []
    lines = []

    def emit(raw, mnemonic):
        lines.append(f"{entry + len(code):x}: {raw.hex(' ')}  {mnemonic}")
        code.extend(raw)

    emit(ARRAY_ENTRY[:4], "sub rsp, 16")
    code.extend(ARRAY_ENTRY[4:])
    for name, prefix in zip(DENSE_NAMES, (
        "b9ffffff7f", "b955555555", "b910000000", "b925000000",
        *(["8b5804 488d6424f8 48890424 4889d9 33c0 e800000000 4889c1 488b0424 4883c408"] * 3),
    )):
        emit(bytes.fromhex("e800000000"), "call wrapper")
        wrapper = bytearray.fromhex(prefix)
        if "e800000000" in prefix:
            rel = wrapper.index(0xe8) + 1
            map_calls.append(len(code) + rel)
            struct.pack_into("<i", wrapper, rel, -map_calls[-1] - 4)
        code.extend(wrapper)
        emit(bytes.fromhex("e900000000"), "jmp leaf")
        for raw in dense_leaf(name):
            emit(raw, "insn")
    listing = "\n".join(lines)
    for bad in (None, "44 03 c6", "41 83 f0 01", "e8 00 00 00 00"):
        sample = listing if bad is None else listing.replace(bad, "90", 1)
        ins = parse_listing(sample, entry)
        try:
            dense_targets(ins, call_targets(ins), code, entry)
        except ValueError:
            if bad is None:
                raise
        else:
            require(bad is None, f"accepted mutated Dense listing: {bad}")
    ins = parse_listing(listing, entry)
    for rel in map_calls:
        mutant = code.copy()
        mutant[rel] ^= 1
        try:
            dense_targets(ins, call_targets(ins), mutant, entry)
        except ValueError:
            continue
        raise ValueError("accepted redirected Dense map call")
    print("PASS Dense called scalar leaves 7/7, rejected three listing and three rel32 mutations")


def verify(path, name, adopted):
    code, entry = executable(path)
    ins = disassemble(path, code, entry)
    calls = call_targets(ins)
    if name == "dense_phase1_e2e":
        targets = dense_targets(ins, calls, code, entry)
        return " ".join(f"{key}={addr:#x}" for key, addr in targets.items())

    def at(addr, hex_bytes):
        return addr in ins and ins[addr][0] == bytes.fromhex(hex_bytes)

    def find(start, limit, pattern):
        for addr in range(start, start + limit):
            if at(addr, pattern):
                return addr
        raise ValueError(f"{name}: missing {pattern} near {start:#x}")

    def routine(first, second):
        matches = [a for a in calls if at(a, first) and at(a + len(bytes.fromhex(first)), second)]
        require(len(matches) == 1, f"{name}: no unique called routine for {first}")
        return matches[0]

    if name.startswith("concat"):
        for a in calls:
            if a not in ins or ins[a][0][:1] != b"\xe9":
                continue
            dest = a + 5 + struct.unpack_from("<i", ins[a][0], 1)[0]
            if at(dest, "48 83 ec 10") and any(at(dest+i, "8b 56 04") for i in range(128)):
                break
        else:
            raise ValueError("no called concat tail jump")
        p = find(dest, 128, "8b 56 04")
        for pattern in ("48 83 fa 08", "48 8b 0e", "48 89 08", "48 83 ea 08",
                        "0f b6 0e", "88 08", "48 83 ea 01"):
            p = find(p + 1, 24, pattern)
        return f"call {a:#x} -> {dest:#x} len32 + qword + byte"
    if name == "bulk_scan":
        scan = [a for a in ins if at(a, "44 8b 40 04") and at(a+4, "45 33 c9") and at(a+7, "45 3b c8")
                and at(a+12, "4a 39 4c c8 08")]
        require(len(scan) == 1, "scan entry")
        a = scan[0]
        p = find(a, 48, "b8 ff ff ff ff")
        require(at(p + 5, "c3"), "scan sentinel return")
        enabled = "bulk_scan" in adopted
        require((a in calls) == enabled, "scan call and remark disagree")
        return f"{ins[p][1]} scan adopted={enabled}"
    first, second, op = {
        "zero_fill": ("48 83 ec 10", "48 89 04 24", "ab"),
        "bulk_copy": ("48 83 ec 20", "48 2b d1", "a5"),
        "bulk_compare": ("44 8b 40 04", "44 8b 49 04", "a7"),
    }[name]
    if name == "zero_fill":
        matches = [a for a in calls if at(a, first) and at(a+4, second)
                   and at(a+8, "48 c7 44 24 08 00 00 00 00") and at(a+17, "48 c1 e0 03")]
        require(len(matches) == 1, "called zero fill")
        a = matches[0]
    else:
        a = routine(first, second)
    p = find(a, 112, "fc")
    require(at(p+1, "f3 48 " + op), "missing adjacent rep")
    return f"call {a:#x} cld {ins[p+1][1]}"


def check_runner(args, native):
    require(native or args.docker or not args.require_live, "no Linux x64 runner")


def self_test(parser):
    test_dense()
    raw = "48 c7 44 24 08 00 00 00 00"
    wrapped = "401000: 48 c7 44 24 08 00 00  mov QWORD PTR [rsp+8],0\n401007: 00 00"
    full = f"401000: {raw}  mov QWORD PTR [rsp+8],0"
    expected = {0x401000: (bytes.fromhex(raw), "mov QWORD PTR [rsp+8],0")}
    require(parse_listing(wrapped, 0x401000) == parse_listing(full, 0x401000) == expected, "GNU wrap")
    try:
        check_runner(parser.parse_args(["--require-live"]), False)
    except ValueError as error:
        require(str(error) == "no Linux x64 runner", str(error))
    else:
        raise ValueError("accepted --require-live without a runner")
    print("PASS GNU wrap and --require-live rejection")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--ir", type=Path)
    parser.add_argument("--docker", metavar="LOCAL_AMD64_IMAGE")
    parser.add_argument("--require-live", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test(parser)
    native = platform.system() == "Linux" and platform.machine() in ("x86_64", "amd64")
    check_runner(args, native)
    if not args.compiler or not args.ir:
        parser.error("--compiler and --ir are required for ELF checks")
    with tempfile.TemporaryDirectory(prefix="elf64-") as tmp:
        for name, required in CASES.items():
            path = Path(tmp).resolve() / name
            log = path.with_suffix(".jsonl")
            src = args.ir / "tests/programs" / f"ir_{name}.emel"
            subprocess.run([args.compiler.resolve(), "build", src, "--lib", args.ir / "lib",
                            "--target", "linux-x86_64", "--opt-profile", "balanced",
                            "--opt-remarks", log, "-o", path], check=True, timeout=120)
            rows = [json.loads(line) for line in log.read_text().splitlines()]
            if name == "dense_phase1_e2e":
                rows = [r for r in rows if r["pass"] == "IrDenseLower"]
                require(sum(r["kind"] == "FastPathAdopted" for r in rows) == len(DENSE_NAMES),
                        "expected exactly seven IrDenseLower adoptions")
            adopted = {r["reason_code"] for r in rows if r["kind"] == "FastPathAdopted"}
            for reason, symbols in required.items():
                found = {r["fn_symbol"] for r in rows
                         if r["kind"] == "FastPathAdopted" and r["reason_code"] == reason}
                require(found == {"Main." + s for s in symbols}, f"{name}: {reason} in {sorted(found)}")
            detail = verify(path, name, adopted)
            if args.docker:
                container = "emela-elf-" + uuid.uuid4().hex
                cmd = ["docker", "run", "--name", container, "--rm", "--pull=never", "--platform=linux/amd64",
                       "--network=none", "--read-only", "-v", f"{path.parent}:/cases:ro",
                       args.docker, "/cases/" + name]
            elif native:
                cmd = [str(path)]
            else:
                cmd = []
            if cmd:
                try:
                    subprocess.run(cmd, check=True, timeout=120)
                except subprocess.TimeoutExpired:
                    if args.docker:
                        subprocess.run(["docker", "rm", "-f", container], timeout=30, check=False)
                    raise
            print(name, path.stat().st_size, detail, "live PASS" if cmd else "static only", flush=True)


if __name__ == "__main__":
    main()
