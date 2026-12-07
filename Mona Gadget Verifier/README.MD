# Gadget verifier

![image](images/gadgetverifier.png)

Mona's gadget comments come from a pattern search and are sometimes wrong. A pushad # retn can turn out to be pushad ; mov eax,[...] ; pop ebp ; retn 0Ch, which corrupts a register and eats three dwords on the way out. Chains built on a comment like that fail intermittently and the cause is invisible in mona's output.

Paste rop_chains.txt, or raw lines from !mona rop, !mona stackpivot, !mona jmp or !mona ropfunc. You get three things:

Chain layout — every dword in order with its offset from the start of the chain, so it lines up with dds esp when you are stopped at the first gadget. Entries are classified as gadget, pointer, data or filler, and flagged when something is off:

the address contains one of your badchars
the gadget returns with a stack adjustment (retn 0x0C skips the next three dwords, which then have to be filler)
the gadget ends in a branch rather than a ret, so control never comes back

WinDbg script — a .printf of mona's claim followed by a u of the real instructions, for every gadget, plus lm m for each module it saw. Pointers get dd and ln poi() instead, since disassembling an IAT slot tells you nothing. Run it with $$><C:\Tools\verify.txt and read down the output once.

Python chain — the same chain as a function, mona's claim kept as a comment on each line. Supply a module base and it emits base + offset form instead of absolute addresses, so the chain survives a reboot.

The page never disassembles anything itself. That is deliberate: the only disassembly worth trusting is the one taken from the live process.
