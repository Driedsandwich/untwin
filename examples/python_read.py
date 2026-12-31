"""Hold 400,000 numbers, then only read them. KIND=list makes 400,000 small lists, KIND=array one flat array.

Start it as the machine's command, wait for /ready, capture a point, then trace:
    rm -f /done; echo read > /cmd; while [ ! -s /done ]; do sleep .05; done
"""
import array
import gc
import os

N = 400_000
objects = [[i] for i in range(N)] if os.environ["KIND"] == "list" else array.array("q", range(N))
os.path.exists("/cmd") or os.mkfifo("/cmd")
gc.disable()
open("/ready", "w").write("1")
while True:
    command = open("/cmd").read().strip()
    if command == "read":
        total = 0
        if os.environ["KIND"] == "list":
            for item in objects:
                total += item[0]
        else:
            for item in objects:
                total += item
    open("/done", "w").write(command)
