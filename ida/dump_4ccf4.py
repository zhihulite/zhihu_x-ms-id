import ida_hexrays, idc, os
OUT = r"D:\77\Documents\shuzilianmeng\out"
cf = ida_hexrays.decompile(0x4CCF4)
open(os.path.join(OUT, "ask_4ccf4.c"), "w", encoding="utf-8").write(str(cf))
print("dumped 4ccf4")
idc.qexit(0)
