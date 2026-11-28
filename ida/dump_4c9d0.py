import ida_hexrays, idc, os
OUT = r"D:\77\Documents\shuzilianmeng\out"
cf = ida_hexrays.decompile(0x4C9D0)
open(os.path.join(OUT, "ask_4c9d0.c"), "w", encoding="utf-8").write(str(cf))
print("dumped 4c9d0")
idc.qexit(0)
