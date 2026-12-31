"""trajrl.e2b against a trajrl whose sandboxes are this machine
(box_trajrl.py). Inputs are generated; TRAJRL_PBT_SEED and TRAJRL_PBT_ROUNDS
choose others."""

import inspect
import io
import json
import os
import random
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from trajrl import Client, TrajrlError, e2b
from trajrl.e2b import Sandbox

HERE = Path(__file__).parent
SEED = int(os.environ.get("TRAJRL_PBT_SEED", "1"))
ROUNDS = int(os.environ.get("TRAJRL_PBT_ROUNDS", "12"))
LETTERS = "ab -'\"$`\\*?;&|<>\n\t#~!é中😀:=%"


class Box:
    def __init__(self, tmp_path, monkeypatch):
        self.bin = tmp_path / "trajrl"
        self.bin.write_text("#!" + sys.executable + "\n" + (HERE / "box_trajrl.py").read_text())
        self.bin.chmod(0o755)
        self.file = tmp_path / "state.json"
        self.root = tmp_path / "root"
        self.root.mkdir()
        self.set({}, new="ok", rm="ok", chunk=4096)
        monkeypatch.setenv("BOX_STATE", str(self.file))
        monkeypatch.delenv("TRAJRL_PASSPHRASE_FILE", raising=False)
        monkeypatch.setattr(e2b, "HOME", str(self.root))
        self.client = Client(trajrl_bin=self.bin)

    def set(self, boxes=None, **kw):
        state = json.loads(self.file.read_text()) if self.file.exists() else {}
        if boxes is not None:
            state["boxes"] = boxes
            state["ids"] = {}
        self.file.write_text(json.dumps({**state, **kw}))

    @property
    def boxes(self):
        return json.loads(self.file.read_text())["boxes"]


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


@pytest.fixture
def sandbox(box):
    box.set({"web": "running"})
    return Sandbox.connect("web", client=box.client)


def rounds(salt):
    for i in range(ROUNDS):
        yield random.Random(f"{SEED}-{salt}-{i}")


def text(rnd, most=12, least=0):
    return "".join(rnd.choice(LETTERS) for _ in range(rnd.randint(least, most)))


def file_name(rnd):
    while True:
        n = text(rnd, least=1)
        if n not in (".", ".."):
            return n


def test_only_what_create_made_is_removed(box):
    for rnd in rounds("with"):
        others = {f"old{i}": rnd.choice(["running", "stopped", "waiting for its owner's key"]) for i in range(3)}
        box.set(others, rm="ok", new="ok")
        found = rnd.random() < 0.5
        name = rnd.choice([None, "mine"])
        breaks = rnd.random() < 0.5
        try:
            with (
                Sandbox.connect("old1", client=box.client) if found else Sandbox.create(name=name, client=box.client)
            ) as s:
                assert s.is_running()
                assert s.sandbox_id in box.boxes
                if breaks:
                    raise KeyError
        except KeyError:
            assert breaks
        assert set(box.boxes) == set(others)
        assert not found or box.boxes["old1"] == "running"


def test_a_create_that_fails_leaves_no_unnamed_sandbox(box):
    for rnd in rounds("create"):
        others = {"old": "running", "mine": "running"} if rnd.random() < 0.5 else {"old": "running"}
        new, rm = rnd.choice(["refused", "failed"]), rnd.choice(["ok", "failed"])
        name = rnd.choice([None, "mine"])
        box.set(others, new=new, rm=rm)
        with pytest.raises(e2b.SandboxException) as e:
            Sandbox.create(name=name, client=box.client)
        assert set(others) <= set(box.boxes)
        for left in set(box.boxes) - set(others) - {"mine"}:
            assert rm == "failed" and left in str(e.value)


def test_with_removes_its_own_sandbox_whatever_the_names_are_by_then(box):
    for rnd in rounds("names"):
        box.set({"old": "running"}, rm="ok", new="ok")
        renamed, gone, taken = rnd.random() < 0.5, rnd.random() < 0.3, rnd.random() < 0.7
        with Sandbox.create(name=rnd.choice([None, "web"]), client=box.client) as s:
            state = json.loads(box.file.read_text())
            name, mine = s.sandbox_id, state["ids"][s.sandbox_id]
            if renamed or gone:
                was, ident = state["boxes"].pop(name), state["ids"].pop(name)
                if not gone:
                    state["boxes"]["moved"], state["ids"]["moved"] = was, ident
                if taken:
                    state["boxes"][name], state["ids"][name] = "running", "sbx-another"
            box.file.write_text(json.dumps(state))
            assert s.is_running() is (not gone)
        after = json.loads(box.file.read_text())
        assert mine not in after["ids"].values()
        assert set(after["boxes"]) == {"old"} | ({name} if (renamed or gone) and taken else set())


def test_a_removal_that_fails_names_the_sandbox(box):
    with pytest.raises(e2b.SandboxUnreachableException) as e:
        with Sandbox.create(client=box.client) as s:
            box.set(rm="failed")
    assert f"trajrl rm {s.sandbox_id} --yes" in str(e.value)


def test_a_sandbox_left_when_the_program_ends_is_named(box):
    for rnd in rounds("exit"):
        kill = rnd.random() < 0.5
        code = (
            "from trajrl import Client; from trajrl.e2b import Sandbox; "
            f"s = Sandbox.create(client=Client(trajrl_bin={str(box.bin)!r})); print(s.sandbox_id); "
            + ("s.kill()" if kill else "")
        )
        r = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, check=True,
            env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        )
        assert (f"trajrl rm {r.stdout.strip()} --yes" in r.stderr) is not kill
        assert (r.stdout.strip() in box.boxes) is not kill


def test_a_stopped_sandbox_is_not_running(sandbox, box):
    box.set({"web": "stopped"})
    with pytest.raises(e2b.SandboxNotRunningException):
        sandbox.commands.run("true")


def test_kill_says_whether_it_was_there(sandbox, box):
    assert sandbox.kill() is True
    assert sandbox.kill() is False
    assert sandbox.is_running() is False
    with pytest.raises(e2b.SandboxNotFoundException):
        Sandbox.connect("web", client=box.client)


def test_output_is_what_was_printed_however_it_is_cut(sandbox, box):
    for rnd in rounds("output"):
        out, err, code = text(rnd, 40), text(rnd, 40), rnd.choice([0, 0, 1, 7, 137, 255])
        box.set(chunk=rnd.randint(1, 5))
        seen = {"out": [], "err": []}
        run = lambda: sandbox.commands.run(
            'printf %s "$OUT"; printf %s "$ERR" >&2; exit $CODE',
            envs={"OUT": out, "ERR": err, "CODE": str(code)},
            on_stdout=seen["out"].append,
            on_stderr=seen["err"].append,
        )
        if code:
            with pytest.raises(e2b.CommandExitException) as e:
                run()
            r = e.value
        else:
            r = run()
        assert (r.stdout, r.stderr, r.exit_code) == (out, err, code)
        assert ("".join(seen["out"]), "".join(seen["err"])) == (out, err)
        assert "\ufffd" not in "".join(seen["out"] + seen["err"])


def test_envs_of_create_and_of_the_command(box):
    s = Sandbox.create(envs={"A": "1", "B": "2"}, client=box.client)
    assert s.commands.run('echo "$A$B"', envs={"B": "3"}).stdout == "13\n"
    assert s.commands.run('echo "$A$B"; pwd', cwd=str(box.root)).stdout == f"12\n{box.root}\n"


def test_a_command_over_its_time_is_a_timeout(sandbox):
    with pytest.raises(e2b.TimeoutException):
        sandbox.commands.run("exec sleep 20", timeout=1)


def test_files_are_a_file_system(sandbox, box):
    for n, rnd in enumerate(rounds("files")):
        top = f"r{n}"
        names = [file_name(rnd) for _ in range(4)]
        model = {}
        for _ in range(8):
            d, f = rnd.choice(names), rnd.choice(names) + "f"
            path = f"{top}/{d}/{f}"
            do = rnd.choice(["write", "write", "read", "rename", "remove", "exists"])
            if do == "write":
                data = text(rnd, 60).encode() if rnd.random() < 0.7 else rnd.randbytes(rnd.randint(0, 300))
                given = rnd.choice([data, bytearray(data), io.BytesIO(data), iter([data[:3], data[3:]])])
                info = sandbox.files.write(path, given)
                assert (info.path, info.name) == (str(box.root / path), f)
                model[path] = data
            elif do == "read" and path not in model:
                with pytest.raises(e2b.FileNotFoundException):
                    sandbox.files.read(path)
            elif do == "read":
                assert sandbox.files.read(path, format="bytes") == model[path]
                assert b"".join(sandbox.files.read(path, format="stream")) == model[path]
                assert sandbox.files.read(path) == model[path].decode("utf-8", "replace")
            elif do == "rename" and path in model:
                to = f"{top}/{d}/{rnd.choice(names)}g"
                assert sandbox.files.rename(path, to).size == len(model[path])
                model[to] = model.pop(path)
            elif do == "remove":
                sandbox.files.remove(path)
                model.pop(path, None)
            elif do == "exists":
                assert sandbox.files.exists(path) is (path in model)
        if sandbox.files.make_dir(top):
            assert not model
        here = {str(p) for p in (box.root / top).rglob("*") if p.is_file()}
        assert here == {str(box.root / p) for p in model}
        listed = sandbox.files.list(top, depth=None)
        assert {e.path: e.size for e in listed if e.type is e2b.FileType.FILE} == {
            str(box.root / p): len(v) for p, v in model.items()
        }
        near = sandbox.files.list(top)
        assert {e.name for e in near} == {p.name for p in (box.root / top).iterdir()}


def test_write_keeps_a_mode_and_a_symlink(sandbox, box):
    sandbox.files.write("new", "x")
    assert stat.S_IMODE((box.root / "new").stat().st_mode) == 0o644
    for rnd in rounds("mode"):
        mode = rnd.choice([0o600, 0o644, 0o755, 0o700, 0o4755, 0o2750])
        owner = rnd.choice([0, 1000]) if os.getuid() == 0 else os.getuid()
        (box.root / "real").write_text("old")
        os.chown(box.root / "real", owner, owner if os.getuid() == 0 else -1)
        (box.root / "real").chmod(mode)
        link = box.root / "link"
        if not link.is_symlink():
            link.symlink_to("real")
        sandbox.files.write(rnd.choice(["real", "link"]), "new")
        assert link.is_symlink() and (box.root / "real").read_text() == "new"
        now = (box.root / "real").stat()
        assert (stat.S_IMODE(now.st_mode), now.st_uid) == (mode, owner)
        info = sandbox.files.get_info("real")
        assert (info.mode, info.type) == (mode, e2b.FileType.FILE)
        assert sandbox.files.get_info("link").symlink_target == "real"


def test_what_is_not_supported_is_refused_and_nothing_is_made(sandbox, box):
    before = box.boxes
    for name in [*e2b._CREATE_INSTEAD, "some_new_argument"]:
        with pytest.raises(e2b.NotSupportedException, match=name):
            Sandbox.create(client=box.client, **{name: rnd_value(name)})
    for bad in [["A=1"], {"A": 1}, {"A=B": "1"}, {"": "1"}, {"A": "x" * 140000}, {"A": "\0"}]:
        with pytest.raises(e2b.InvalidArgumentException):
            Sandbox.create(client=box.client, envs=bad)
        with pytest.raises(e2b.InvalidArgumentException):
            sandbox.commands.run("true", envs=bad)
    for cmd in ["echo " + "a" * 140000, "a\0b", ["true"]]:
        with pytest.raises(e2b.InvalidArgumentException):
            sandbox.commands.run(cmd)
    f = sandbox.files
    for call in [
        lambda **k: sandbox.commands.run("true", **k), lambda **k: f.read("x", **k), lambda **k: f.write("x", "y", **k),
        lambda **k: f.write_files([], **k), lambda **k: f.list(".", **k), lambda **k: f.exists("x", **k),
        lambda **k: f.get_info(".", **k), lambda **k: f.make_dir("x", **k), lambda **k: f.rename("x", "y", **k),
        lambda **k: f.remove("x", **k),
    ]:
        for option in [{"user": "nobody"}, {"request_timeout": 1}]:
            with pytest.raises(e2b.NotSupportedException):
                call(**option)
    for name in e2b._ATTRIBUTE_INSTEAD:
        with pytest.raises(e2b.NotSupportedException, match=name):
            getattr(sandbox, name)
    assert not hasattr(type(sandbox), "nothing") and not isinstance(getattr(sandbox, "nothing", None), str)
    for bad in [{"timeout": 0}, {"timeout": None}, {"timeout": 301}, {"background": True}, {"stdin": True}, {"user": "user"}]:
        with pytest.raises(e2b.NotSupportedException):
            sandbox.commands.run("true", **bad)
    with pytest.raises(e2b.InvalidArgumentException):
        sandbox.files.remove("/../..")
    assert box.boxes == before


def test_get_host_answers_where_exactly_that_port_is(box):
    rnd = random.Random(SEED)
    for _ in range(ROUNDS):
        names = ["web", "w2", "other"]
        box.set({n: "running" for n in names}, ports={}, silent=False)
        sandboxes = {n: Sandbox.connect(n, client=box.client) for n in names}
        told = {}
        for _ in range(rnd.randrange(4, 12)):
            n, port = rnd.choice(names), rnd.choice([1, 22, 80, 443, 3000, 8000, 65535])
            host = sandboxes[n].get_host(port)
            assert told.setdefault((n, port), host) == host
            assert json.loads(box.file.read_text())["ports"][n][str(port)] == host
        assert len(set(told.values())) == len(told)
        have = json.loads(box.file.read_text())["ports"]
        assert {(n, int(p)) for n in have for p in have[n]} == set(told)
        for bad in [0, -1, 65536, "80", None, True, 80.0]:
            with pytest.raises(e2b.InvalidArgumentException):
                sandboxes["web"].get_host(bad)
        assert json.loads(box.file.read_text())["ports"] == have
        box.set(silent=True)
        with pytest.raises(e2b.SandboxException, match="did not say where"):
            sandboxes["web"].get_host(9000)
        free = [p for p in range(4000, 4011) if ("w2", p) not in told]
        box.set(silent=False)
        with pytest.raises(e2b.SandboxException, match="at most 10"):
            for port in free:
                told["w2", port] = sandboxes["w2"].get_host(port)
        assert len(set(told.values())) == len(told)
        state = json.loads(box.file.read_text())
        state["boxes"]["moved"] = state["boxes"].pop("other")
        state["ids"].update(moved=state["ids"].pop("other"), web="sbx-somebody-elses")
        box.file.write_text(json.dumps(state))
        assert sandboxes["other"].get_host(5000) == json.loads(box.file.read_text())["ports"]["moved"]["5000"]
        before = json.loads(box.file.read_text())["ports"]
        with pytest.raises(e2b.SandboxNotFoundException):
            sandboxes["web"].get_host(5001)
        assert json.loads(box.file.read_text())["ports"] == before


def rnd_value(name):
    return random.Random(name).choice([0, False, 300, "x", {}])


def test_every_failure_is_a_sandbox_exception(sandbox, box):
    box.set({})
    calls = [
        lambda: sandbox.commands.run("true"),
        lambda: sandbox.files.read("x"),
        lambda: sandbox.files.write("x", "y"),
        lambda: sandbox.files.list("."),
    ]
    for call in calls:
        with pytest.raises(e2b.SandboxException):
            call()
    assert issubclass(e2b.SandboxException, TrajrlError)


def test_it_reads_as_e2b():
    real = pytest.importorskip("e2b")
    if not hasattr(real, "FileNotFoundException"):
        pytest.skip("an e2b older than the one this was written to (2.68)")
    from e2b.sandbox_sync.commands.command import Commands
    from e2b.sandbox_sync.filesystem.filesystem import Filesystem

    for ours, theirs, names in [
        (e2b.Commands, Commands, ["run"]),
        (e2b.Filesystem, Filesystem, [n for n in vars(e2b.Filesystem) if not n.startswith("_")]),
    ]:
        for n in names:
            have = [p for p in inspect.signature(getattr(ours, n)).parameters]
            want = [p for p in inspect.signature(getattr(theirs, n)).parameters]
            assert have == want[: len(have)], n
    for n in ["CommandExitException", "SandboxException", "TimeoutException", "NotFoundException",
              "FileNotFoundException", "SandboxNotFoundException", "SandboxNotRunningException",
              "SandboxUnreachableException", "InvalidArgumentException"]:
        assert hasattr(real, n) and hasattr(e2b, n)
