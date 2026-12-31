"""A trajrl whose sandboxes are this machine: exec runs the command here, cp
copies files here, replacing them whole as the sandbox's API does, and new, show, start, unlock and rm keep a JSON file.

$BOX_STATE is that file: {"boxes": {NAME: STATE}, "ids": {NAME: ID}, "new": how new ends (ok,
refused before the sandbox exists, or failed after), "rm": ok or failed,
"chunk": bytes a line of exec's output holds}.
"""

import base64
import json
import os
import shutil
import subprocess
import sys


def die(message, code=1):
    sys.stderr.write(json.dumps({"error": message, "code": code}) + "\n")
    sys.exit(code)


def main():
    args = sys.argv[1:]
    cmd = args.pop(0)
    with open(os.environ["BOX_STATE"]) as f:
        state = json.load(f)
    boxes = state["boxes"]

    def save():
        with open(os.environ["BOX_STATE"], "w") as f:
            json.dump(state, f)

    def say(obj):
        print(json.dumps(obj), flush=True)

    if cmd == "version":
        return say({"version": "0.0.0", "min_entry": None})
    ids = state.setdefault("ids", {})
    for n in boxes:
        ids.setdefault(n, "sbx-" + n)
    if cmd == "ls":
        return say([{"name": n, "state": s, "id": ids[n]} for n, s in boxes.items()])
    if cmd == "share":
        _, name, port, _ = args
    else:
        name = args[0].partition(":")[0]
    if cmd == "cp":
        inward = not args[0].startswith("/")
        name = (args[0] if inward else args[1]).partition(":")[0]
        src, dst = args[0], args[1]
        if inward:
            src = src.partition(":")[2]
        else:
            dst = dst.partition(":")[2]
        try:
            shutil.copy(src, dst + ".new")
            os.chown(dst + ".new", os.getuid(), os.getgid())
            os.replace(dst + ".new", dst)
        except OSError as e:
            die("open %s: %s" % (src, (e.strerror or "").lower()))
        return say({"direction": "x", "path": src, "bytes": os.path.getsize(dst)})
    if cmd == "new":
        if name in boxes:
            die("there is a sandbox %s already" % name)
        if state["new"] == "refused":
            die("no free slot")
        boxes[name] = "running" if state["new"] == "ok" else "waiting for its owner's key"
        ids[name] = "sbx-%s" % os.urandom(8).hex()
        save()
        if state["new"] == "failed":
            die("the unlock was refused")
        return say({"name": name, "state": "running", "verified": True})
    if name not in boxes:
        die("sandbox %s not found" % name)
    if cmd == "rm":
        if state["rm"] == "failed":
            die("the entry point was not reached", 255)
        del boxes[name], ids[name]
        save()
        return say({"removed": name})
    if cmd in ("start", "unlock"):
        boxes[name] = "running"
        save()
        return say({"name": name, "state": "running"})
    if cmd == "show":
        return say({"name": name, "state": boxes[name], "id": ids[name]})
    if cmd == "share":
        ports = state.setdefault("ports", {}).setdefault(name, {})
        if port not in ports and len(ports) >= 10:
            die("at most 10 open ports per sandbox")
        if port not in ports:
            state["next"] = state.get("next", 30000) + 1
            ports[port] = "192.0.2.%d:%d" % (len(name), state["next"])
            save()
        silent = state.get("silent")
        return say({"name": name, "state": boxes[name], "shared_ports": [
            {"port": int(p), **({} if silent else {"address": a})} for p, a in sorted(ports.items(), key=lambda x: int(x[0]))]})
    if boxes[name] == "stopped":
        die("%s is stopped: run trajrl start %s" % (name, name), 255)
    if cmd == "exec":
        dash = args.index("--")
        flags, argv = args[1:dash], args[dash + 1:]
        env, cwd, limit = dict(os.environ), "/", 60
        env.pop("TRAJRL_EXEC_ENV", None)
        while flags:
            f = flags.pop(0)
            if f == "-cwd":
                cwd = flags.pop(0)
            elif f == "-e":
                k, eq, v = flags.pop(0).partition("=")
                env[k] = v if eq else json.loads(os.environ["TRAJRL_EXEC_ENV"])[k]
            elif f == "-timeout":
                limit = int(flags.pop(0))
        late = False
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out, err = p.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
            late = True
        for field, data in (("stdout", out), ("stderr", err)):
            for i in range(0, len(data), state["chunk"]):
                say({field: base64.b64encode(data[i:i + state["chunk"]]).decode()})
        if late:
            say({"error": "timed out after %ds; the process group was killed" % limit})
        code = p.returncode if p.returncode >= 0 else 128 - p.returncode
        say({"exit_code": code})
        sys.exit(code)
    die("box trajrl: no %s" % cmd, 2)


if __name__ == "__main__":
    main()
