# osed-tools

Small, self-contained tools written while working through EXP-301 / OSED.

Everything here runs offline with no dependencies beyond what the exam VM already
has. Nothing calls out to a network service, and nothing generates code at runtime —
the tools work from fixed tables and arithmetic you can check by hand. They advise;
you still write and test the exploit.

## Contents

| Tool | What it does |
| --- | --- |
| `badchar-workbench.html` | Rewrites for x86 instructions whose encoding contains a byte you can't send. |

## badchar-workbench.html

<img width="1310" height="1001" alt="bcwb1" src="https://github.com/user-attachments/assets/187f31f2-9377-4a1e-87ff-f82f7e3b4b8c" />

Open the file in any browser. No server, no network, no install.

Set your badchars at the top — type them as `\x00\x0a`, `00 0a` or `0x00,0x0a`, or
click bytes in the 16×16 grid. Everything below re-evaluates against that set.



**Immediate** — enter a value and a register. Shows what you wrote, names the
blocking bytes, and lists rewrites shortest-first: negate, complement, per-byte xor
mask, additive delta, low-byte-only patch, inc/dec runs, and the scratch-register
pattern. Example: with `\x00\x09\x0a\x0b\x0c\x0d\x20`, the WSASocketA hash
`0xadf509d9` comes back as

```asm
mov eax, 0xacf408d8      ; b8 d8 08 f4 ac
xor eax, 0x01010101      ; 35 01 01 01 01
```

<img width="1277" height="1118" alt="image" src="https://github.com/user-attachments/assets/d06fe1bc-f1e7-4df0-84fe-39b674a4c7ba" />


**Displacement** — `mov edi, [esi+0x0c]` and the rest of the PEB walk, rewritten as
push/pop plus clean arithmetic.

**Shift / rotate** — splits a blocked count, either into two operations that sum or
by overshooting and coming back. Flags when the single-bit `D1` form applies, since
that carries no immediate byte at all.

**Short jump** — padding amounts that produce a clean displacement, with a reminder
that the padding goes inside the block the jump skips.

**Scan bytes** — paste assembled output, get offsets and a marked hexdump.

**Skeleton** — the find_kernel32 / find_function / resolve-symbols scaffold as a
complete keystone script, with every line pre-assembled. Lines that will produce a
blocked byte under the current set are marked in place and listed with the tab that
fixes them.

**Cookbook** — the recurring rewrites, with the broken version shown alongside.

Every suggestion is displayed with the exact bytes it assembles to, and nothing is
offered unless all of its bytes pass the set. Each result also prints as a block you
can paste straight into a keystone `CODE = ( ... )` tuple.

### Finding the line, not just the offset

Assembling a whole block at once gives you a byte offset and nothing more. Assemble
line by line for a second pass and each bad byte names its source line:

```python
ks = Ks(KS_ARCH_X86, KS_MODE_32)
for line in [l.strip() for l in CODE.split(";") if l.strip()]:
    try:
        b = bytes(ks.asm(line)[0])
    except KsError:
        continue                      # labels and relative jumps
    hit = sorted({c for c in b if c in BADCHARS})
    if hit:
        print("%-34s %-20s %s" % (line, b.hex(" "), hit))
```

Labels and relative jumps won't assemble in isolation, so keep the whole-block
assembly for the real output and use the per-line pass only to find the culprit. A
bad byte inside a jump displacement belongs to no single line — that one goes to the
Short jump tab.

## Exam use

These are reference tools, not exploit generators. Before taking anything in here
into an exam, read the current OffSec exam rules yourself and decide what fits.

## License

MIT. Add a `LICENSE` file if you want it to be unambiguous.
