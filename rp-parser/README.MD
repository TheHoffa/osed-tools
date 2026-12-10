## rp_parse.py

Parses an [rp++](https://github.com/0vercl0k/rp) gadget dump, groups the gadgets
by what they do (pop, mov, xchg, neg, pushad, jmp esp, stack pivots, SEH
pop-pop-ret, ...), and drafts call frames for VirtualAlloc, VirtualProtect
(pushad technique) and WriteProcessMemory. 

Gadgets at bad-char addresses are
dropped; constants containing bad bytes (`0x40`, `0x1000`, ...) are built with
neg/dec/inc. 

Skeletons track `retn N` stack adjusts and extra-pop filler, avoid
gadgets that break the chain (`leave`, `pop esp`, branch tails, memory writes),
and warn when a gadget clobbers a register already set. The generated `.py` is
runnable: unknown values are the name `TODO`, filler dwords are `FILL`.

```
python3 rp-parser/rp_parse.py rp.txt --bad-bytes 00,0a,0d,25,26,3d
python3 rp-parser/rp_parse.py rp.txt --api vprotect --iat 0x10001020 --out libspp
python3 rp-parser/rp_parse.py rp.txt --find 'pop e.x ; ret$'
```

| Flag | Purpose |
| --- | --- |
| `--bad-bytes` | Bad chars as `00,0a,0d` or `\x00\x0a\x0d` or `0x00 0x0a`; drops badchar addresses and steers value building. |
| `--api` | Which skeleton(s): `all` (default), `valloc`, `vprotect`, `wpm`, `none`. |
| `--size` | `dwSize` (default `1` for valloc, `0x201` for vprotect). |
| `--iat` | Address of the API's IAT slot; auto-drafts the ESI deref chain. |
| `--iat-offset` | Offset to add after dereferencing the IAT slot. |
| `--base` / `--orig-base` | Rebase gadget addresses for a relocated module. |
| `--find` | Print gadgets whose normalized text matches a regex, then exit. |
| `--max` | Max gadgets shown per category (default 12). |
| `--out` | Prefix: write `<p>-categorized.txt` and `<p>-skeleton.py`. |

rp++ dumps redirected through PowerShell (UTF-16) are read correctly.
