# Final: decrypt all 22 field names + sig; find callers of assembler 0x2B70C
import idautils, ida_funcs, ida_hexrays, ida_bytes, idc, os

OUT = r"D:\77\Documents\shuzilianmeng\out"

def decrypt_blob(addr):
    b = ida_bytes.get_bytes(addr, 512) or b""
    out = bytearray()
    k = 0
    while k < 200:
        idx = 2 * k + 1
        if idx >= len(b) or b[idx] == 0:
            break
        out.append(((b[idx] - 1) & 0xFF) ^ k)
        k += 1
    return out.decode("utf-8", "replace")

blobs = {
    0: 0x65BAC, 1: 0x6FE84, 2: 0x7015C, 3: 0x5BD7C, 4: 0x613F8, 5: 0x6ECEC,
    6: 0x6CDE4, 7: 0x6EB0C, 8: 0x601AC, 9: 0x6B510, 10: 0x6B198, 11: 0x645A8,
    12: 0x659F8, 13: 0x5E184, 14: 0x618DC, 15: 0x5ED5C, 16: 0x6807C, 17: 0x66268,
    18: 0x64034, 19: 0x6C28C, 20: 0x5F9BC, 21: 0x68AAC,
}
print("=== field names ===")
print("sig 5DEC8 = %r" % decrypt_blob(0x5DEC8))
for i, a in blobs.items():
    print("slot %2d (%x) = %r" % (i, a, decrypt_blob(a)))

print("=== callers of assembler 0x2B70C ===")
callers = set()
for xr in idautils.XrefsTo(0x2B70C):
    f = ida_funcs.get_func(xr.frm)
    if f and f.start_ea != 0x2B70C:
        callers.add(f.start_ea)
for c in sorted(callers):
    print("caller: %x" % c)
    try:
        cf = ida_hexrays.decompile(c)
        path = os.path.join(OUT, "asm_caller_%x.c" % c)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(str(cf))
        print("  dumped ->", path)
    except Exception as e:
        print("  dump fail", repr(e))

idc.qexit(0)
