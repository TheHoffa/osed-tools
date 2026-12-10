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
| `gadget-verifier.html` | Turns mona gadget output into a WinDbg script that disassembles every address. |
| `rp-parser/rp_parse.py` | Buckets rp++ gadget output by function and drafts VirtualAlloc / VirtualProtect / WriteProcessMemory ROP skeletons. |
