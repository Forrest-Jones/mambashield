import json, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect("/tmp/mambalab-qmp.sock"); f = s.makefile("rw")
def rd():
    while True:
        m = json.loads(f.readline())
        if "event" in m: continue
        return m
rd()
def cmd(c, **a):
    f.write(json.dumps({"execute": c, **({"arguments": a} if a else {})}) + "\n"); f.flush(); return rd()
cmd("qmp_capabilities")
for c in sys.argv[1:]:
    name, _, arg = c.partition(":")
    print(json.dumps(cmd(name, **(json.loads(arg) if arg else {}))))
