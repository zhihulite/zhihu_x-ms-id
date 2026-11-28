import ida_hexrays, idc, os
OUT = r"D:\77\Documents\shuzilianmeng\out"
cf = ida_hexrays.decompile(0x13F3C)
open(os.path.join(OUT, "ask_13f3c.c"), "w", encoding="utf-8").write(str(cf))
print("dumped 13f3c")
idc.qexit(0)
