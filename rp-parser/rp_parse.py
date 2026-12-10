#!/usr/bin/env python3
"""
rp_parse.py - organize rp++ gadget output and draft ROP skeletons.

Like mona's rop suggestions, but for rp++ (0vercl0k/rp) output. It parses the
gadget dump, buckets gadgets by what they DO (pop / mov / xchg / neg / pushad /
jmp esp / ...), flags bad-char addresses and `retn N` stack adjusts, and drafts
call frames for VirtualAlloc, VirtualProtect (pushad technique) and
WriteProcessMemory (manual frame) - filled in with the cleanest gadgets it found.

    python3 rp_parse.py rp-libspp.dll-rop.txt
    python3 rp_parse.py rp.txt --bad-bytes 00,0a,0d,25,26,3d
    python3 rp_parse.py rp.txt --api vprotect --out libspp --iat 0x10001020
    python3 rp_parse.py rp.txt --find 'pop e.x ; ret'

rp++ already filters addresses when you pass it --bad-bytes; pass --bad-bytes
here too and the skeleton builder will construct null-containing constants
(0x40, 0x1000, ...) with neg/dec tricks that dodge your bad bytes.

The generated skeleton is valid, runnable Python: every unknown value is the
name TODO (defined at the top) and every filler dword is FILL, so you can import
it and see where the holes are instead of hitting a syntax error on 0x????????.
"""
import argparse, re, sys
from collections import defaultdict

REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
MASK = 0xFFFFFFFF
LINE_RE = re.compile(r'^\s*(0x[0-9a-fA-F]+)\s*:\s*(.*?)\s*\(\s*\d+\s+found\s*\)\s*$')

# per-instruction shapes (run against normalized text)
RE_POP    = re.compile(r'^pop (e[a-z]{2})$')
RE_MOVRR  = re.compile(r'^mov (e[a-z]{2}), (e[a-z]{2})$')
RE_MOVRM  = re.compile(r'^mov (e[a-z]{2}), \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\]$')
RE_MOVMR  = re.compile(r'^mov \[(e[a-z]{2})(?:\+(0x[0-9a-f]+))?\], (e[a-z]{2})$')
RE_XCHG   = re.compile(r'^xchg (e[a-z]{2}), (e[a-z]{2})$')
RE_NEG    = re.compile(r'^neg (e[a-z]{2})$')
RE_INCDEC = re.compile(r'^(inc|dec) (e[a-z]{2})$')
RE_ARITH  = re.compile(r'^(add|sub|xor|and|or) (e[a-z]{2}), '
                       r'(e[a-z]{2}|0x[0-9a-f]+|\[e[a-z]{2}(?:\+0x[0-9a-f]+)?\])$')
RE_RET    = re.compile(r'^retn?(?:\s+(0x[0-9a-f]+|\d+))?$')
RE_BR_REG = re.compile(r'^(jmp|call) (e[a-z]{2})$')
RE_BR_MEM = re.compile(r'^(jmp|call) \[(e[a-z]{2})(?:\+0x[0-9a-f]+)?\]$')

# substrings that make a gadget unsafe to drop into a chain as a value-setter
UNSAFE_SUBSTR = ("leave", "call", "jmp", "int", "retf", "iret", "iretd",
                 "sysenter", "syscall", "popad", "popa", "loop", "rep ",
                 "enter", "bound", "pushf", "popf")


def norm(instr):
    s = instr.strip().lower()
    s = re.sub(r'\b(dword|word|byte|ptr)\b', ' ', s)
    s = re.sub(r'\s*\+\s*', '+', s)
    s = re.sub(r'\s+', ' ', s).strip()
    s = re.sub(r'\s*,\s*', ', ', s)
    s = re.sub(r'\[\s*', '[', s)
    s = re.sub(r'\s*\]', ']', s)
    return s


class Gadget:
    __slots__ = ("addr", "hx", "instrs", "tail", "adjust", "raw",
                 "pop_order", "writes", "reads_mem", "safe", "why_unsafe")

    def __init__(self, addr, instrs, raw):
        self.addr = addr & MASK
        self.hx = "0x%08x" % self.addr
        self.instrs = instrs
        self.raw = raw
        self.tail = instrs[-1] if instrs else ""
        m = RE_RET.match(self.tail)
        if m:
            tok = m.group(1)
            self.adjust = (int(tok, 16) if tok and tok.startswith("0x")
                           else int(tok) if tok else 0)
        else:
            self.adjust = None          # ends in a branch (jmp/call reg), not ret
        self.pop_order = []
        self.writes = set()
        self.reads_mem = False
        self.safe = True
        self.why_unsafe = []
        self._analyze()

    def _bad(self, reason):
        self.safe = False
        if reason not in self.why_unsafe:
            self.why_unsafe.append(reason)

    def _analyze(self):
        # a non-ret tail (jmp/call reg) is fine for a dedicated branch gadget but
        # not for a value-setter in the middle of a chain.
        if self.adjust is None:
            self._bad("non-ret tail (%s)" % self.tail)
        for ins in self.instrs[:-1]:
            m = RE_POP.match(ins)
            if m:
                self.pop_order.append(m.group(1))
                self.writes.add(m.group(1))
                if m.group(1) == "esp":
                    self._bad("pop esp")
                continue
            m = RE_MOVRR.match(ins)
            if m:
                self.writes.add(m.group(1))
                if m.group(1) == "esp":
                    self._bad("mov esp")
                continue
            m = RE_MOVRM.match(ins)
            if m:
                self.writes.add(m.group(1)); self.reads_mem = True
                continue
            if RE_MOVMR.match(ins):
                self._bad("memory write")
                continue
            m = RE_XCHG.match(ins)
            if m:
                self.writes.add(m.group(1)); self.writes.add(m.group(2))
                if "esp" in (m.group(1), m.group(2)):
                    self._bad("xchg esp")
                continue
            m = RE_NEG.match(ins)
            if m:
                self.writes.add(m.group(1)); continue
            m = RE_INCDEC.match(ins)
            if m:
                self.writes.add(m.group(2)); continue
            m = RE_ARITH.match(ins)
            if m:
                self.writes.add(m.group(2))
                if m.group(2) == "esp":
                    self._bad("esp arithmetic")
                if m.group(3).startswith("["):
                    self.reads_mem = True
                continue
            if ins in ("nop", "pushad", "pusha", "cdq", "cwde", "ret"):
                continue
            if ins.startswith("push"):
                self._bad("push (%s)" % ins)
                continue
            if any(b in ins for b in UNSAFE_SUBSTR):
                self._bad(ins)
            else:
                self._bad("unmodeled (%s)" % ins)

    @property
    def nbody(self):
        return len(self.instrs) - 1

    def text(self):
        return " ; ".join(self.instrs)


def parse(text, delta=0):
    gadgets = []
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16) + delta
        body = m.group(2).rstrip(" ;")
        instrs = [norm(p) for p in body.split(" ; ") if p.strip()]
        if instrs:
            gadgets.append(Gadget(addr, instrs, body))
    return gadgets


def read_text(path):
    """Read an rp++ dump, tolerating UTF-16 (PowerShell `>` redirection) and BOMs."""
    with open(path, "rb") as f:
        raw = f.read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


def parse_badbytes(s):
    """Accept 00,0a,0d  /  \\x00\\x0a\\x0d  /  0x00 0x0a  /  00 0a 0d, all equal."""
    cleaned = s.replace("\\x", " ").replace("0x", " ").replace(",", " ")
    bs = set()
    for tok in re.findall(r'[0-9a-fA-F]{2}', cleaned):
        bs.add(int(tok, 16))
    return bs


def addr_bytes(a):
    return [(a >> (8 * i)) & 0xFF for i in range(4)]


def has_badchar(a, badset):
    return any(b in badset for b in addr_bytes(a & MASK))


# ---------------------------------------------------------------- categorize
def categorize(gadgets, badset):
    cats = defaultdict(list)

    def add(key, g):
        cats[key].append(g)

    for g in gadgets:
        if badset and has_badchar(g.addr, badset):
            add("_badchar", g)
            continue

        # branch-tail gadgets (useful whole, never as a value-setter)
        if g.tail in ("jmp esp", "call esp"):
            add("jmp/call esp", g)
        else:
            mb = RE_BR_REG.match(g.tail) or RE_BR_MEM.match(g.tail)
            if mb:
                add("branch (%s)" % g.tail, g)

        if g.adjust is None:
            continue  # everything below needs a ret tail

        body = g.instrs[:-1]
        if not body:
            add("ret (ROP NOP)", g)
            continue
        if body == ["pushad"] or body == ["pusha"]:
            add("pushad", g)
        elif "pushad" in body or "pusha" in body:
            add("pushad (dirty)", g)
        if body == ["push esp"]:
            add("push esp # ret", g)
        if len(body) >= 2 and body[0] == "push esp":
            m = RE_POP.match(body[1])
            if m:
                add("capture esp -> %s" % m.group(1), g)
        if (len(body) == 2 and RE_POP.match(body[0]) and RE_POP.match(body[1])):
            add("pop pop ret (SEH)", g)

        for ins in body:
            m = RE_POP.match(ins)
            if m:
                add("pop %s" % m.group(1), g)
            m = RE_XCHG.match(ins)
            if m:
                a, b = sorted([m.group(1), m.group(2)])
                if "esp" in (a, b):
                    add("stack-pivot (xchg esp)", g)
                else:
                    add("xchg %s,%s" % (a, b), g)
            m = RE_MOVRM.match(ins)
            if m:
                off = ("+%s" % m.group(3)) if m.group(3) else ""
                add("deref -> %s" % m.group(1), g)
                if off:
                    add("deref+off -> %s" % m.group(1), g)
            m = RE_MOVMR.match(ins)
            if m:
                add("write [%s] = %s" % (m.group(1), m.group(3)), g)
            m = RE_MOVRR.match(ins)
            if m:
                if m.group(1) == "esp":
                    add("stack-pivot (mov esp)", g)
                else:
                    add("mov %s <- %s" % (m.group(1), m.group(2)), g)
            m = RE_NEG.match(ins)
            if m:
                add("neg %s" % m.group(1), g)
            m = RE_INCDEC.match(ins)
            if m:
                add("%s %s" % (m.group(1), m.group(2)), g)
            m = RE_ARITH.match(ins)
            if m:
                add("%s %s,%s" % (m.group(1), m.group(2), m.group(3)), g)
            if ins == "leave":
                add("stack-pivot (leave)", g)
            m = re.match(r'^add esp, (0x[0-9a-f]+)$', ins)
            if m:
                add("stack-pivot (add esp,%s)" % m.group(1), g)
            m = re.match(r'^sub esp, (0x[0-9a-f]+)$', ins)
            if m:
                add("stack-pivot (sub esp,%s)" % m.group(1), g)
            if ins == "pop esp":
                add("stack-pivot (pop esp)", g)

    # cleanest first: safe before unsafe, then fewer side effects, then adjust, addr
    for k in cats:
        cats[k].sort(key=lambda g: (not g.safe, g.nbody,
                                    g.adjust if g.adjust is not None else 99, g.addr))
    return cats


def best(cats, key):
    lst = cats.get(key)
    return lst[0] if lst else None


def best_xchg(cats, r1, r2):
    a, b = sorted([r1, r2])
    return best(cats, "xchg %s,%s" % (a, b))


def have_safe(cats, key):
    return any(g.safe for g in cats.get(key, ()))


# ------------------------------------------------------------- value builder
def value_forms(target, badset):
    """Pop values (and the ops to apply after) that land on `target` while
    keeping every popped dword badchar-free. Cleanest form first."""
    t = target & MASK
    forms = []
    if not has_badchar(t, badset):
        forms.append((t, []))
    if not has_badchar((-t) & MASK, badset):
        forms.append(((-t) & MASK, ["neg"]))
    if not has_badchar((-(t + 1)) & MASK, badset):
        forms.append(((-(t + 1)) & MASK, ["neg", "dec"]))
    if not has_badchar((-(t - 1)) & MASK, badset):
        forms.append(((-(t - 1)) & MASK, ["neg", "inc"]))
    return forms


# ------------------------------------------------------------------- chain
class Chain:
    """Accumulates a rop chain, tracking retn stack-adjusts (filler lands after
    the FOLLOWING gadget address, where the adjust actually eats the stack) and
    which registers already hold intended values (to warn on clobbers)."""

    def __init__(self, cats, badset, name):
        self.cats = cats
        self.badset = badset
        self.name = name
        self.out = []
        self.pending = 0       # bytes of retn filler owed after the next address
        self.set_regs = set()

    # --- raw emit -----------------------------------------------------------
    def comment(self, c=""):
        self.out.append(("# " + c) if c else "#")

    def blank(self):
        self.out.append("")

    def _dword(self, expr, c):
        self.out.append('%s += pack("<L", %s)%s'
                        % (self.name, expr, ("   # " + c) if c else ""))

    def _flush_pending(self):
        if self.pending:
            for _ in range((self.pending + 3) // 4):
                self._dword("FILL", "^ filler eaten by previous retn stack-adjust")
            if self.pending % 4:
                self.comment("WARNING previous retn adjust 0x%x is not dword-aligned"
                             % self.pending)
            self.pending = 0

    def addr(self, g, label, notes=None):
        extra = []
        if not g:
            extra.append("GADGET NOT FOUND")
        if notes:
            extra.append(notes)
        if g and g.adjust:
            extra.append("retn 0x%x" % g.adjust)
        tag = ("   [" + "; ".join(extra) + "]") if extra else ""
        self._dword(g.hx if g else "TODO", label + tag)
        self._flush_pending()
        self.pending = (g.adjust or 0) if g else 0

    def data(self, expr, c):
        self._dword(expr, c)

    # --- selection ----------------------------------------------------------
    def _pick(self, key, target=None):
        """Cleanest gadget in `key` that does not clobber an already-set reg
        (other than `target`). Returns (gadget_or_None, notes_or_None)."""
        lst = self.cats.get(key) or []
        prot = self.set_regs - ({target} if target else set())
        for g in lst:                              # safe, no clobber
            if g.safe and not (g.writes & prot):
                return g, None
        for g in lst:                              # no clobber, but unsafe
            if not (g.writes & prot):
                return g, "unsafe: " + ", ".join(g.why_unsafe)
        for g in lst:                              # last resort
            notes = []
            if not g.safe:
                notes.append("unsafe: " + ", ".join(g.why_unsafe))
            clob = g.writes & prot
            if clob:
                notes.append("CLOBBERS " + ",".join(sorted(clob)))
            return g, "; ".join(notes) or None
        return None, None

    # --- building blocks ----------------------------------------------------
    def _pop_into(self, reg, value_expr, label):
        g, notes = self._pick("pop %s" % reg, reg)
        self.addr(g, g.text() if g else "pop %s ; ret" % reg, notes)
        if g and g.pop_order:
            placed = False
            for r in g.pop_order:
                if r == reg and not placed:
                    self.data(value_expr, label); placed = True
                else:
                    self.data("FILL", "filler for extra 'pop %s'" % r)
        else:
            self.data(value_expr, label)

    def move(self, src, dst, label):
        g, notes = self._pick("xchg %s,%s" % tuple(sorted([src, dst])), dst)
        if g:
            self.addr(g, "xchg %s, %s   -> %s" % (src, dst, label), notes)
            return
        g, notes = self._pick("mov %s <- %s" % (dst, src), dst)
        if g:
            self.addr(g, "mov %s, %s   -> %s" % (dst, src, label), notes)
            return
        self.addr(None, "move %s -> %s (%s): need xchg/mov gadget" % (src, dst, label))

    def _can_ops(self, reg, ops):
        if not have_safe(self.cats, "pop %s" % reg):
            return False
        return all(have_safe(self.cats, "%s %s" % (op, reg)) for op in ops)

    def set_raw(self, reg, value_expr, label):
        self._pop_into(reg, value_expr, label)
        self.set_regs.add(reg)

    def set_ptr(self, reg, label):
        self._pop_into(reg, "TODO", "%s = %s" % (reg.upper(), label))
        self.set_regs.add(reg)

    def set_const(self, reg, value, label):
        forms = value_forms(value, self.badset)
        # 1) clean value straight into the target register
        for v, ops in forms:
            if not ops and self.cats.get("pop %s" % reg):
                self._pop_into(reg, "0x%08x" % v,
                               "%s = 0x%x   %s" % (reg.upper(), value, label))
                self.set_regs.add(reg)
                return
        # 2) build in a helper (prefer the target, then eax, then any reg) + move
        for v, ops in forms:
            helper = next((h for h in [reg, "eax"] + list(REGS)
                           if self._can_ops(h, ops)), None)
            if helper is None:
                continue
            self._pop_into(helper, "0x%08x" % v,
                           "%s start value (-> %s = 0x%x)"
                           % (helper.upper(), reg.upper(), value))
            for op in ops:
                g, notes = self._pick("%s %s" % (op, helper), helper)
                self.addr(g, "%s %s" % (op, helper), notes)
            if helper != reg:
                self.move(helper, reg, "%s = 0x%x   %s" % (reg.upper(), value, label))
            self.set_regs.add(reg)
            return
        # 3) nothing clean worked
        clean_forms = [ops for _, ops in forms]
        if not forms:
            self.comment("TODO %s = 0x%x (%s): no pop/neg/dec/inc form avoids the "
                         "bad bytes." % (reg.upper(), value, label))
        else:
            self.comment("TODO %s = 0x%x (%s): a badchar-free form exists (%s) but "
                         "the needed neg/dec/inc gadget is missing."
                         % (reg.upper(), value, label,
                            " / ".join("+".join(o) or "direct" for o in clean_forms)))
        self.comment("     build it with a clean add/sub/xor pair, or in pieces.")

    def finish(self):
        if self.pending:
            self.comment("NOTE last gadget has retn 0x%x: first 0x%x bytes of what "
                         "follows are skipped." % (self.pending, self.pending))
            self.pending = 0

    def render(self):
        return '%s = b""\n' % self.name + "\n".join(self.out)


# ------------------------------------------------------------------ skeletons
def pushad_frame(cats, badset, api, size, iat, iat_off):
    name = "VirtualAlloc" if api == "valloc" else "VirtualProtect"
    var = "rop_valloc" if api == "valloc" else "rop_vprotect"
    ch = Chain(cats, badset, var)

    ch.comment("=" * 70)
    ch.comment("%s  via pushad call frame" % name)
    ch.comment("=" * 70)
    ch.comment("pushad lays EDI,ESI,EBP,ESP,EBX,EDX,ECX,EAX; after it (and the two")
    ch.comment("rets that follow) %s runs with:" % name)
    ch.comment("    arg1 = ESP (lpAddress)   arg2 = EBX   arg3 = EDX   arg4 = ECX")
    ch.comment("Set the registers below, then pushad fires the call.")
    ch.blank()

    # ESI = function pointer FIRST: resolving it clobbers scratch regs, so do it
    # before anything else is live.
    ch.comment("--- ESI = %s (resolve at RUNTIME; never hardcode) ---" % name)
    if iat:
        deref = best(cats, "deref -> eax")
        ch._pop_into("eax", "0x%08x" % (iat & MASK), "IAT slot holding %s" % name)
        ch.set_regs.add("eax")
        ch.addr(deref, "mov eax, [eax]   -> eax = %s" % name,
                None if (deref and deref.safe) else "verify this deref")
        if iat_off:
            ch.comment("then add 0x%x to eax (find `add eax, 0x%x` or pop+add)"
                       % (iat_off & MASK, iat_off & MASK))
        ch.move("eax", "esi", "ESI = %s" % name)
        ch.set_regs.add("esi")
    else:
        popesi = best(cats, "pop esi")
        ch.comment("no --iat given. Read a module IAT slot into eax, then:")
        ch.comment("  mov eax,[eax]  ->  (optional add offset)  ->  xchg eax,esi")
        ch.comment("  pop esi candidate: %s" % (popesi.hx if popesi else "none"))
        ch.comment("  rerun with --iat <addr of %s's IAT entry> to auto-draft this."
                   % name)
    ch.blank()

    # EDI = ROP NOP (a bare ret) so pushad's EDI slot is harmless.
    ropnop = best(cats, "ret (ROP NOP)")
    ch.comment("--- EDI = ROP NOP (address of a bare ret) ---")
    ch.set_raw("edi", ropnop.hx if ropnop else "TODO",
               "ROP NOP (ret)%s" % ("" if ropnop else "   [none found]"))
    ch.blank()

    # EBP = return address -> back to the stack / shellcode after the call.
    jesp = best(cats, "jmp/call esp") or best(cats, "push esp # ret")
    ch.comment("--- EBP = return address (lands on shellcode after the call) ---")
    ch.set_raw("ebp", jesp.hx if jesp else "TODO",
               "jmp esp / push esp#ret%s" % ("" if jesp else "   [none found]"))
    ch.blank()

    # EBX / EDX / ECX
    ch.comment("--- EBX = dwSize ---")
    ch.set_const("ebx", size, "dwSize")
    ch.blank()

    if api == "valloc":
        ch.comment("--- EDX = flAllocationType (MEM_COMMIT|MEM_RESERVE) ---")
        ch.set_const("edx", 0x3000, "flAllocationType")
        ch.blank()
        ch.comment("--- ECX = flProtect (PAGE_EXECUTE_READWRITE) ---")
        ch.set_const("ecx", 0x40, "flProtect")
    else:
        ch.comment("--- EDX = flNewProtect (PAGE_EXECUTE_READWRITE) ---")
        ch.set_const("edx", 0x40, "flNewProtect")
        ch.blank()
        ch.comment("--- ECX = lpflOldProtect (any writable address) ---")
        ch.set_ptr("ecx", "lpflOldProtect (writable ptr, e.g. in .data)")
    ch.blank()

    # EAX = landing pad: push esp#ret style returns land here, so NOPs.
    ch.comment("--- EAX = landing pad (NOPs) ---")
    ch.set_raw("eax", "0x90909090", "4 NOPs")
    ch.blank()

    pushad = best(cats, "pushad")
    ch.addr(pushad, "pushad ; ret   <-- fires the call",
            None if pushad else None)
    ch.finish()
    ch.comment("then: NOP pad + shellcode")
    return ch.render()


def wpm_frame(cats, badset):
    ch = Chain(cats, badset, "rop_wpm")
    ch.comment("=" * 70)
    ch.comment("WriteProcessMemory  via MANUAL frame")
    ch.comment("pushad does NOT fit: arg1 is a process handle, but pushad forces")
    ch.comment("arg1 = ESP. Build the frame as literals on the stack.")
    ch.comment("=" * 70)
    ch.comment("WriteProcessMemory(hProcess=-1, lpBaseAddress=<codecave RX>,")
    ch.comment("                   lpBuffer=<shellcode on stack>, nSize=<len>,")
    ch.comment("                   lpNumberOfBytesWritten=<writable addr>)")
    ch.comment("")
    ch.comment("Copy shellcode into an executable code cave, then return into it -")
    ch.comment("DEP never applies because the cave is already executable.")
    ch.comment("")
    ch.comment("Stack layout where EIP lands after WPM is resolved into the slot:")
    ch.comment("  [ WriteProcessMemory ]   resolve at runtime into this slot")
    ch.comment("  [ return -> codecave ]   where execution goes after the copy")
    ch.comment("  [ hProcess   = -1    ]   0xffffffff  (all 0xFF - usually clean)")
    ch.comment("  [ lpBaseAddress      ]   code cave addr (RX, non-ASLR module)")
    ch.comment("  [ lpBuffer           ]   ptr to shellcode on the stack (from ESP)")
    ch.comment("  [ nSize              ]   shellcode length")
    ch.comment("  [ lpNumberOfBytesWritten ] any writable address")
    ch.comment("")
    hints = [
        ("pop eax", "load WPM ptr / scratch"),
        ("pop ebx", "build args"),
        ("pop ecx", "build args"),
        ("pop edx", "build args"),
        ("push esp # ret", "capture ESP to compute lpBuffer"),
        ("jmp/call esp", "return-to-stack"),
    ]
    ch.comment("gadgets in this dump that help build the frame:")
    for key, why in hints:
        g = best(cats, key)
        ch.comment("  %-18s %-12s (%s)" % (key, g.hx if g else "NOT FOUND", why))
    # any write-what-where
    wkey = next((k for k in cats if k.startswith("write [")), None)
    wg = best(cats, wkey) if wkey else None
    ch.comment("  %-18s %-12s (%s)" % (wkey or "write [reg]=reg",
                                       wg.hx if wg else "NOT FOUND",
                                       "write-what-where to place computed slots"))
    ch.comment("")
    forms = value_forms(0xFFFFFFFF, badset)
    if forms and not forms[0][1]:
        ch.comment("hProcess = -1 (0xffffffff): badchar-free, pop it straight in.")
    elif forms:
        v, ops = forms[0]
        ch.comment("hProcess = -1: pop 0x%08x then %s." % (v, " then ".join(ops)))
    else:
        ch.comment("hProcess = -1: 0xffffffff hits a bad byte - build it.")
    return ch.render()


# ----------------------------------------------------------------------- main
def report_categories(cats, max_per, out):
    order = (["pop %s" % r for r in REGS] +
             ["pop pop ret (SEH)", "pushad", "pushad (dirty)",
              "jmp/call esp", "push esp # ret", "ret (ROP NOP)"] +
             sorted(k for k in cats if k.startswith("capture esp")) +
             sorted(k for k in cats if k.startswith("branch (")) +
             sorted(k for k in cats if k.startswith("deref")) +
             sorted(k for k in cats if k.startswith("xchg ")) +
             sorted(k for k in cats if k.startswith("neg ")) +
             sorted(k for k in cats if k.startswith(("inc ", "dec "))) +
             sorted(k for k in cats if k.startswith(("add ", "sub ", "xor ",
                                                     "and ", "or "))) +
             sorted(k for k in cats if k.startswith("mov ")) +
             sorted(k for k in cats if k.startswith("write ")) +
             sorted(k for k in cats if k.startswith("stack-pivot")))
    seen = set()
    for key in order:
        if key in seen or key not in cats:
            continue
        seen.add(key)
        lst = cats[key]
        out.append("")
        out.append("=== %s  (%d) ===" % (key, len(lst)))
        shown = 0
        by_text = defaultdict(list)
        for g in lst:
            by_text[g.text()].append(g)
        for g in lst:
            if shown >= max_per:
                out.append("  ... %d more" % (len(lst) - shown))
                break
            dupes = by_text[g.text()]
            if dupes[0] is not g:
                continue                           # already printed this text
            flags = []
            if g.adjust:
                flags.append("retn 0x%x" % g.adjust)
            if not g.safe:
                flags.append("unsafe: " + ", ".join(g.why_unsafe))
            elif g.nbody > 1:
                flags.append("sidefx")
            if len(dupes) > 1:
                flags.append("+%d more @ %s" %
                             (len(dupes) - 1,
                              ",".join(d.hx for d in dupes[1:4]) +
                              (",..." if len(dupes) > 4 else "")))
            tag = ("  [" + ", ".join(flags) + "]") if flags else ""
            out.append("  %s : %s%s" % (g.hx, g.text(), tag))
            shown += 1


def main():
    ap = argparse.ArgumentParser(description="Organize rp++ output and draft ROP skeletons.")
    ap.add_argument("file", help="rp++ output .txt")
    ap.add_argument("--bad-bytes", default="",
                    help="comma/space/\\x hex, e.g. 00,0a,0d or \\x00\\x0a\\x0d "
                         "(drops badchar addrs + steers value building)")
    ap.add_argument("--api", default="all",
                    choices=["all", "valloc", "vprotect", "wpm", "none"],
                    help="which skeleton(s) to draft (default all)")
    ap.add_argument("--size", type=lambda x: int(x, 0), default=None,
                    help="dwSize (default 1 for valloc, 0x201 for vprotect)")
    ap.add_argument("--iat", type=lambda x: int(x, 0), default=None,
                    help="address of the API's IAT slot (auto-drafts the ESI deref)")
    ap.add_argument("--iat-offset", type=lambda x: int(x, 0), default=0,
                    help="offset to add after derefing the IAT slot")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=None,
                    help="rebase: new module base (gadgets shift by new-old)")
    ap.add_argument("--orig-base", type=lambda x: int(x, 0), default=None,
                    help="original image base for --base (default: inferred)")
    ap.add_argument("--find", default="",
                    help="print gadgets whose normalized text matches this regex, then exit")
    ap.add_argument("--max", type=int, default=12, help="max gadgets shown per category")
    ap.add_argument("--out", default="",
                    help="prefix: write <p>-categorized.txt and <p>-skeleton.py")
    a = ap.parse_args()

    badset = parse_badbytes(a.bad_bytes)
    if not badset:
        sys.stderr.write("[!] no --bad-bytes given: 0x00 is NOT being filtered; "
                         "addresses/values may contain nulls.\n")

    text = read_text(a.file)

    delta = 0
    if a.base is not None:
        raw = parse(text)
        if not raw:
            sys.exit("No gadgets parsed - is this an rp++ output file?")
        orig = a.orig_base
        if orig is None:
            orig = min(g.addr for g in raw) & 0xFFFF0000
            sys.stderr.write("[*] --orig-base not given; inferred 0x%08x "
                             "(override with --orig-base if wrong)\n" % orig)
        delta = (a.base - orig) & MASK
        sys.stderr.write("[*] rebasing by 0x%08x (0x%08x -> 0x%08x)\n"
                         % (delta, orig, a.base))

    gadgets = parse(text, delta)
    if not gadgets:
        sys.exit("No gadgets parsed - is this an rp++ output file?")

    if a.find:
        rx = re.compile(a.find)
        n = 0
        for g in gadgets:
            if rx.search(g.text()):
                flag = "" if g.safe else "   [unsafe: %s]" % ", ".join(g.why_unsafe)
                print("%s : %s%s" % (g.hx, g.text(), flag))
                n += 1
        sys.stderr.write("[*] %d match(es)\n" % n)
        return

    cats = categorize(gadgets, badset)

    cat_lines = ["rp_parse: %d gadgets parsed from %s" % (len(gadgets), a.file)]
    if badset:
        nbad = len(cats.get("_badchar", []))
        cat_lines.append("bad bytes: %s   (%d gadgets dropped for badchar addresses)" %
                         (" ".join("%02x" % b for b in sorted(badset)), nbad))
    report_categories(cats, a.max, cat_lines)
    cat_text = "\n".join(cat_lines)

    frames = []
    if a.api in ("all", "valloc"):
        frames.append(pushad_frame(cats, badset, "valloc",
                                   a.size if a.size is not None else 1,
                                   a.iat, a.iat_offset))
    if a.api in ("all", "vprotect"):
        frames.append(pushad_frame(cats, badset, "vprotect",
                                   a.size if a.size is not None else 0x201,
                                   a.iat, a.iat_offset))
    if a.api in ("all", "wpm"):
        frames.append(wpm_frame(cats, badset))

    skel_text = ""
    if frames:
        header = ("from struct import pack\n\n"
                  "TODO = 0x41414141   # replace every TODO with a real value\n"
                  "FILL = 0x41414141   # filler for extra pops / retn stack-adjusts\n")
        skel_text = header + "\n\n" + "\n\n".join(frames) + "\n"

    if a.out:
        with open(a.out + "-categorized.txt", "w") as f:
            f.write(cat_text + "\n")
        if skel_text:
            with open(a.out + "-skeleton.py", "w") as f:
                f.write(skel_text)
        print("wrote %s-categorized.txt" % a.out +
              ("" if not skel_text else " and %s-skeleton.py" % a.out))
    else:
        print(cat_text)
        if skel_text:
            print("\n\n" + "#" * 74 + "\n# ROP SKELETON(S)\n" + "#" * 74 + "\n")
            print(skel_text)


if __name__ == "__main__":
    main()
