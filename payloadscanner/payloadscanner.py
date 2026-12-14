badchars = [0x00,0x0A,0x0D,0x25,0x26,0x3d]

def check_payload(payload):
    bad = [(i, c) for i, c in enumerate(payload) if c in badchars]
    if not bad:
        print("[+] clean: no bad chars in %d bytes" % len(payload))
        return True
    print("[!] %d bad byte(s):" % len(bad))
    for i, c in bad:
        near = payload[max(0, i-3):i+4].hex(" ")
        print("    offset %d (0x%x): 0x%02x   near: %s" % (i, i, c, near))
    return False
