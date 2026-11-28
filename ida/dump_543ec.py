import ida_hexrays, idc, os
OUT = r"D:\77\Documents\shuzilianmeng\out"
for ea, name in ((0x543EC, "typed_put"), (0x540C0, "put_str"), (0x54724, "put_int"), (0x54688, "put_obj")):
    cf = ida_hexrays.decompile(ea)
    open(os.path.join(OUT, "put_%s_%x.c" % (name, ea)), "w", encoding="utf-8").write(str(cf))
    print("dumped", name, hex(ea), "lines:", str(cf).count("\n"))
idc.qexit(0)
