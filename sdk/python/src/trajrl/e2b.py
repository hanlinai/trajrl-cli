"""E2B's Sandbox calls, on TrajRL's sandboxes.

    from trajrl.e2b import Sandbox

    with Sandbox.create() as sandbox:
        sandbox.files.write("/root/hello.py", "print('hello')")
        print(sandbox.commands.run("python3 /root/hello.py").stdout)

It runs the local trajrl, as the rest of this package does. What it cannot do
as E2B does raises NotSupportedException, which says what to do instead.
"""

from __future__ import annotations

import atexit
import codecs
import os
import posixpath
import secrets
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import IO, Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

from . import errors
from .client import Client, Sandboxes
from .sandbox import ExecResult
from .sandbox import Sandbox as _Box

HOME = "/root"
MAX_COMMAND_TIMEOUT = 300
MAX_WORD = 128 * 1024 - 1

WriteData = Union[str, bytes, bytearray, IO[Any], Iterable[bytes]]


class SandboxException(errors.TrajrlError):
    """Any failure of this module's calls."""


class InvalidArgumentException(SandboxException):
    """An argument that is wrong."""


class NotSupportedException(InvalidArgumentException):
    """E2B has it and TrajRL's sandboxes do not. The message says what to do."""


class TimeoutException(SandboxException):
    """The command was stopped at its time limit."""


class SandboxUnreachableException(TimeoutException):
    """The platform or the sandbox was not reached, or the connection broke."""


class SandboxNotRunningException(TimeoutException):
    """The sandbox exists and is not running."""


class NotFoundException(SandboxException):
    """Something is not there."""


class SandboxNotFoundException(NotFoundException):
    """The account has no sandbox of that name."""


class FileNotFoundException(NotFoundException):
    """The sandbox has no such file or directory."""


@dataclass
class CommandResult:
    stderr: str
    stdout: str
    exit_code: int
    error: Optional[str] = None


class CommandExitException(SandboxException):
    """The command ended with an exit code other than 0."""

    def __init__(self, stderr: str, stdout: str, exit_code: int, error: Optional[str] = None) -> None:
        super().__init__(f"Command exited with code {exit_code} and error:\n{stderr}", code=exit_code, stderr=stderr)
        self.stdout = stdout
        self.exit_code = exit_code
        self.error = error


class FileType(Enum):
    FILE = "file"
    DIR = "dir"
    SYMLINK = "symlink"


@dataclass
class WriteInfo:
    name: str
    type: Optional[FileType]
    path: str


@dataclass
class EntryInfo(WriteInfo):
    size: int
    mode: int
    permissions: str
    owner: str
    group: str
    modified_time: datetime
    symlink_target: Optional[str] = None


def _translated(e: errors.TrajrlError) -> SandboxException:
    cls = SandboxException
    if isinstance(e, errors.SandboxNotFound):
        cls = SandboxNotFoundException
    elif isinstance(e, errors.SandboxNotRunning):
        cls = SandboxNotRunningException
    elif isinstance(e, errors.TransportError):
        cls = SandboxUnreachableException
    return cls(
        e.message, code=e.code, stderr=e.stderr, error_code=e.error_code, result=e.result, argv=e.argv
    )


@contextmanager
def _e2b_errors() -> Iterator[None]:
    try:
        yield
    except SandboxException:
        raise
    except errors.TrajrlError as e:
        raise _translated(e) from e


def _refuse(given: Mapping[str, Any], instead: Mapping[str, str]) -> None:
    for name, value in given.items():
        if value is not None:
            raise NotSupportedException(f"{name}= is not supported here: {instead.get(name, 'leave it out')}")


def _options(user: Optional[str], request_timeout: Optional[float]) -> None:
    _refuse(
        {"request_timeout": request_timeout},
        {"request_timeout": "timeout= of commands.run limits a command, and Client(timeout=) every call"},
    )
    if user not in (None, "root"):
        raise NotSupportedException(
            f"user={user!r} is not supported here: commands and files are root's. Use su or runuser in the command"
        )


def _envs(envs: Optional[Mapping[str, str]]) -> Dict[str, str]:
    if envs is None:
        return {}
    if not isinstance(envs, Mapping):
        raise InvalidArgumentException(f"envs is a dict of names and values, not {type(envs).__name__}")
    for k, v in envs.items():
        if not isinstance(k, str) or not isinstance(v, str) or not k or "=" in k or "\0" in k + v:
            raise InvalidArgumentException(f"not an environment variable: {k!r}")
        if len(f"{k}={v}".encode("utf-8", "surrogateescape")) > MAX_WORD:
            raise InvalidArgumentException(f"the value of {k} is over 128 KiB: write it to a file with files.write")
    return dict(envs)


def _path(path: str) -> str:
    if not isinstance(path, str) or not path or "\0" in path:
        raise InvalidArgumentException(f"not a path: {path!r}")
    return posixpath.normpath(posixpath.join(HOME, path))


_CREATE_INSTEAD = {
    "timeout": "a sandbox is kept, and charged for, until kill(); leave timeout out and call kill(), or use with",
    "template": "every sandbox starts from the platform's image; install what you need with commands.run",
    "metadata": "label it with trajrl tag NAME TAG",
    "allow_internet_access": "use trajrl egress NAME open | none | allow DEST...",
    "network": "use trajrl egress NAME open | none | allow DEST...",
    "mcp": "start the MCP server with commands.run",
    "volume_mounts": "a sandbox keeps its own disk; choose its size with disk=",
    "lifecycle": "a sandbox is kept until kill()",
    "api_key": "trajrl is signed in on this machine: run trajrl setup",
}

_ATTRIBUTE_INSTEAD = {
    "run_code": "there is no notebook kernel; write a file and run it with commands.run",
    "set_timeout": "a sandbox is kept, and charged for, until kill()",
    "pause": "a TDX sandbox's memory cannot be saved; trajrl stop NAME keeps its disk",
    "create_snapshot": "a TDX sandbox's memory cannot be saved; trajrl snapshot new NAME copies its disk",
    "get_mcp_url": "start the MCP server with commands.run and open its port with get_host",
    "pty": "use trajrl ssh NAME",
    "git": "run git with commands.run",
}


class Commands:
    """sandbox.commands"""

    def __init__(self, box: _Box, envs: Mapping[str, str]) -> None:
        self._box = box
        self._envs = _envs(envs)

    def run(
        self,
        cmd: str,
        background: Optional[bool] = None,
        envs: Optional[Dict[str, str]] = None,
        user: Optional[str] = None,
        cwd: Optional[str] = None,
        on_stdout: Optional[Callable[[str], None]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        stdin: Optional[bool] = None,
        timeout: Optional[float] = 60,
        request_timeout: Optional[float] = None,
    ) -> CommandResult:
        """Run cmd in a login bash and wait for it. An exit code other than 0
        raises CommandExitException; the time limit, in seconds and at most
        300, raises TimeoutException."""
        if not isinstance(cmd, str):
            raise InvalidArgumentException(f"cmd is one string for the shell, not {type(cmd).__name__}")
        if "\0" in cmd or len(cmd.encode("utf-8", "surrogateescape")) > MAX_WORD:
            raise InvalidArgumentException(
                "a command holds no NUL and is at most 128 KiB: write a longer one to a file with files.write and run that"
            )
        _options(user, request_timeout)
        if background:
            raise NotSupportedException(
                "background=True is not supported here: run 'nohup CMD >/tmp/out 2>&1 </dev/null &' instead"
            )
        if stdin:
            raise NotSupportedException("stdin=True is not supported here: write a file and read it with CMD < FILE")
        if not timeout or not 0 < timeout <= MAX_COMMAND_TIMEOUT:
            raise NotSupportedException(
                f"timeout={timeout!r} is not supported here: a command may run 1 to {MAX_COMMAND_TIMEOUT} seconds. "
                "Run a longer one as 'nohup CMD >/tmp/out 2>&1 </dev/null &'"
            )
        text = {k: codecs.getincrementaldecoder("utf-8")("replace") for k in ("stdout", "stderr")}
        out: Dict[str, List[str]] = {"stdout": [], "stderr": []}
        tell = {"stdout": on_stdout, "stderr": on_stderr}
        error: Optional[str] = None
        code = -1

        def took(kind: str, piece: str) -> None:
            if piece:
                out[kind].append(piece)
                if tell[kind] is not None:
                    tell[kind](piece)  # type: ignore[misc]

        with _e2b_errors():
            for kind, data in self._box.exec_stream(
                ["/bin/bash", "-l", "-c", cmd],
                cwd=None if cwd is None else _path(cwd),
                env={**self._envs, **_envs(envs)},
                timeout=timeout,  # type: ignore[arg-type]
            ):
                if kind in out:
                    took(kind, text[kind].decode(data))  # type: ignore[arg-type]
                elif kind == "error":
                    error = str(data)
                elif kind == "exit":
                    code = int(data)
        for kind in out:
            took(kind, text[kind].decode(b"", True))
        stdout, stderr = "".join(out["stdout"]), "".join(out["stderr"])
        if error is not None and code == 137:
            raise TimeoutException(error, code=code, stderr=stderr)
        if code != 0:
            raise CommandExitException(stderr=stderr, stdout=stdout, exit_code=code, error=error)
        return CommandResult(stderr=stderr, stdout=stdout, exit_code=code, error=error)


_TYPES = {"f": FileType.FILE, "d": FileType.DIR, "l": FileType.SYMLINK}
_FIELDS = ("%y", "%s", "%m", "%M", "%u", "%g", "%T@", "%l", "%p")
_PRINTF = "\\0".join(_FIELDS) + "\\0"


def _entries(out: bytes) -> List[EntryInfo]:
    words = [w.decode("utf-8", "surrogateescape") for w in out.split(b"\0")[:-1]]
    if len(words) % len(_FIELDS):
        raise SandboxException(f"find printed {len(words)} fields, not a multiple of {len(_FIELDS)}")
    found = []
    for i in range(0, len(words), len(_FIELDS)):
        kind, size, mode, permissions, owner, group, modified, target, path = words[i : i + len(_FIELDS)]
        if kind not in _TYPES:
            continue
        found.append(
            EntryInfo(
                name=posixpath.basename(path),
                type=_TYPES[kind],
                path=path,
                size=int(size),
                mode=int(mode, 8),
                permissions=permissions[1:],
                owner=owner,
                group=group,
                modified_time=datetime.fromtimestamp(float(modified), timezone.utc),
                symlink_target=target if kind == "l" else None,
            )
        )
    return found


class Filesystem:
    """sandbox.files"""

    def __init__(self, box: _Box) -> None:
        self._box = box

    def _run(self, argv: Sequence[str], path: str) -> ExecResult:
        with _e2b_errors():
            r = self._box.exec(argv, cwd="/", env={"LC_ALL": "C"}, timeout=MAX_COMMAND_TIMEOUT)
        if r.exit_code != 0:
            said = r.error or r.stderr.decode("utf-8", "replace").strip() or f"exit code {r.exit_code}"
            cls = FileNotFoundException if "No such file or directory" in said else SandboxException
            raise cls(f"{path}: {said}", code=r.exit_code)
        return r

    def read(
        self,
        path: str,
        format: str = "text",
        user: Optional[str] = None,
        request_timeout: Optional[float] = None,
    ) -> Union[str, bytearray, Iterator[bytes]]:
        """The file's content: a str, or with format="bytes" a bytearray, or
        with format="stream" an iterator of bytes."""
        if format not in ("text", "bytes", "stream"):
            raise InvalidArgumentException(f"format is text, bytes or stream, not {format!r}")
        _options(user, request_timeout)
        p = _path(path)
        with tempfile.TemporaryDirectory(prefix="trajrl-") as d:
            local = os.path.join(d, "file")
            try:
                with _e2b_errors():
                    self._box.download(p, local)
            except SandboxException as e:
                if "no such file or directory" in e.message.lower():
                    raise FileNotFoundException(e.message, code=e.code, stderr=e.stderr, argv=e.argv) from e
                raise
            with open(local, "rb") as f:
                data = f.read()
        if format == "text":
            return data.decode("utf-8", "replace")
        if format == "bytes":
            return bytearray(data)
        return iter([data[i : i + 65536] for i in range(0, len(data), 65536)])

    def write(
        self,
        path: str,
        data: WriteData,
        user: Optional[str] = None,
        request_timeout: Optional[float] = None,
    ) -> WriteInfo:
        """Write the file, making the directories it needs. A file that is
        there keeps its mode and owner, and a symlink its target."""
        _options(user, request_timeout)
        p = _path(path)
        with tempfile.TemporaryDirectory(prefix="trajrl-") as d:
            local = os.path.join(d, "file")
            with open(local, "wb") as f:
                for piece in _pieces(data):
                    f.write(piece)
            r = self._run(
                [
                    "/bin/sh",
                    "-c",
                    'mkdir -p -- "$1" && realpath -mz -- "$2" && { stat -Lc "%a %u:%g" -- "$2" 2>/dev/null || echo 644 0:0; }',
                    "sh",
                    posixpath.dirname(p),
                    p,
                ],
                p,
            )
            where, _, kept = r.stdout.partition(b"\0")
            target = where.decode("utf-8", "surrogateescape")
            mode, owner = kept.decode("ascii").split()
            os.chmod(local, int(mode, 8) & 0o777)
            with _e2b_errors():
                self._box.upload(local, target)
            if owner != "0:0" or int(mode, 8) > 0o777:
                self._run(
                    ["/bin/sh", "-c", 'chown -- "$1" "$3" && chmod -- "$2" "$3"', "sh", owner, mode, target], p
                )
        return WriteInfo(name=posixpath.basename(p), type=FileType.FILE, path=p)

    def write_files(
        self,
        files: Sequence[Mapping[str, Any]],
        user: Optional[str] = None,
        request_timeout: Optional[float] = None,
    ) -> List[WriteInfo]:
        """write for each {"path": ..., "data": ...}, in order."""
        _options(user, request_timeout)
        return [self.write(f["path"], f["data"]) for f in files]

    def list(
        self,
        path: str,
        depth: Optional[int] = 1,
        user: Optional[str] = None,
        request_timeout: Optional[float] = None,
    ) -> List[EntryInfo]:
        """What the directory holds, down to depth, sorted by path."""
        if depth is not None and depth < 1:
            raise InvalidArgumentException("depth should be at least 1")
        _options(user, request_timeout)
        p = _path(path)
        if self.get_info(p).type is FileType.FILE:
            raise InvalidArgumentException(f"{p} is not a directory")
        deep = [] if depth is None else ["-maxdepth", str(int(depth))]
        r = self._run(["find", "-H", p, "-mindepth", "1", *deep, "-printf", _PRINTF], p)
        return sorted(_entries(r.stdout), key=lambda e: e.path)

    def get_info(
        self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None
    ) -> EntryInfo:
        _options(user, request_timeout)
        p = _path(path)
        found = _entries(self._run(["find", p, "-maxdepth", "0", "-printf", _PRINTF], p).stdout)
        if not found:
            raise SandboxException(f"{p} is neither a file, a directory nor a symlink")
        return found[0]

    def exists(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> bool:
        _options(user, request_timeout)
        try:
            self._run(["find", _path(path), "-maxdepth", "0", "-printf", ""], path)
        except FileNotFoundException:
            return False
        return True

    def make_dir(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> bool:
        """Make the directory and those above it. False if it was there."""
        _options(user, request_timeout)
        p = _path(path)
        r = self._run(["mkdir", "-pv", "--", p], p)
        return bool(r.stdout)

    def rename(
        self,
        old_path: str,
        new_path: str,
        user: Optional[str] = None,
        request_timeout: Optional[float] = None,
    ) -> EntryInfo:
        _options(user, request_timeout)
        old, new = _path(old_path), _path(new_path)
        self._run(["mv", "-fT", "--", old, new], old)
        return self.get_info(new)

    def remove(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> None:
        """Remove a file, or a directory with all it holds."""
        _options(user, request_timeout)
        p = _path(path)
        if posixpath.normpath("/" + p.lstrip("/")) == "/":
            raise InvalidArgumentException("not removing /")
        self._run(["rm", "-rf", "--", p], p)


_kept: Dict[str, "Sandbox"] = {}


@atexit.register
def _say_what_is_kept() -> None:
    for s in _kept.values():
        print(
            f"trajrl: sandbox {s.sandbox_id} is kept, and charged for, until you remove it: "
            f"trajrl rm {s.sandbox_id} --yes",
            file=sys.stderr,
        )


class Sandbox:
    """One sandbox: make it with Sandbox.create() or Sandbox.connect(name).

    sandbox_id is its name. Leaving a with block kills a sandbox that create
    made; one that connect found is kept.
    """

    def __init__(self, box: _Box, envs: Optional[Mapping[str, str]] = None, *, created: bool = False) -> None:
        if not isinstance(box, _Box):
            raise InvalidArgumentException("use Sandbox.create() or Sandbox.connect(name)")
        self._box = box
        self._created = created
        self._id: str = box.id or ""
        self.sandbox_id: str = box.name
        self.commands = Commands(box, envs or {})
        self.files = Filesystem(box)

    @classmethod
    def create(
        cls,
        template: Optional[str] = None,
        timeout: Optional[int] = None,
        metadata: Optional[Dict[str, str]] = None,
        envs: Optional[Dict[str, str]] = None,
        *,
        name: Optional[str] = None,
        size: Optional[str] = None,
        disk: Optional[int] = None,
        client: Optional[Client] = None,
        **others: Any,
    ) -> "Sandbox":
        """A new sandbox, its TD verified and its disk unlocked. envs are set
        for every command run through this object. name (default: a random
        one), size (1c2g, 2c4g, 4c8g) and disk (GiB) are TrajRL's own. One that
        is still there when the program ends is named on stderr."""
        _refuse({"template": template, "timeout": timeout, "metadata": metadata, **others}, _CREATE_INSTEAD)
        envs = _envs(envs)
        with _e2b_errors():
            c = client or Client()
        given = name or "sb-" + secrets.token_hex(8)
        try:
            with _e2b_errors():
                box = c.sandboxes.create(given, size=size, disk=disk).refresh()
        except BaseException as e:
            if name is None:
                try:
                    c.sandboxes.get(given).remove()
                except errors.SandboxNotFound:
                    pass
                except errors.TrajrlError as left:
                    raise SandboxException(
                        f"{e}; and sandbox {given} may be left, and charged for ({left.message}): "
                        f"look with trajrl ls, remove it with trajrl rm {given} --yes"
                    ) from e
            raise
        made = cls(box, envs, created=True)
        _kept[made._id] = made
        return made

    @classmethod
    def connect(
        cls,
        sandbox_id: str,
        timeout: Optional[int] = None,
        *,
        envs: Optional[Dict[str, str]] = None,
        client: Optional[Client] = None,
        **others: Any,
    ) -> "Sandbox":
        """The sandbox of that name, started or unlocked first if it needs it."""
        _refuse({"timeout": timeout, **others}, _CREATE_INSTEAD)
        with _e2b_errors():
            box = (client or Client()).sandboxes.get(sandbox_id)
            made = cls(box, envs)
            if box.state == "stopped":
                box.start()
            elif box.state == "waiting for its owner's key":
                box.unlock()
        return made

    def _now(self) -> Optional[_Box]:
        """This very sandbox, whatever its name is by now, not another that
        has its old name."""
        with _e2b_errors():
            for box in Sandboxes(self._box._cli).list():
                if self._id and box.id == self._id:
                    return box
        return None

    def is_running(self, request_timeout: Optional[float] = None) -> bool:
        _options(None, request_timeout)
        box = self._now()
        return box is not None and box.state == "running"

    def get_host(self, port: int) -> str:
        """IP:PORT where anybody on the Internet reaches this TCP port of the
        sandbox. Opens the port if it is closed; trajrl share port-rm NAME PORT
        closes it. Nothing adds TLS: http://IP:PORT, unless the program in the
        sandbox has a certificate."""
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise InvalidArgumentException(f"not a TCP port: {port!r}")
        box = self._now()
        if box is None:
            raise SandboxNotFoundException(f"sandbox {self.sandbox_id} is gone")
        with _e2b_errors():
            shown = box._cli.run(["share", "port", box.name, str(port), "--json"])
        for p in shown.get("shared_ports") or ():
            if p.get("port") == port and p.get("address"):
                return p["address"]
        raise SandboxException(f"port {port} of {box.name} is open, and its machine did not say where: trajrl show {box.name}")

    def kill(self) -> bool:
        """Remove the sandbox and its disk, for good. False if it was gone."""
        name = self.sandbox_id
        try:
            box = self._now()
            if box is not None:
                name = box.name
                with _e2b_errors():
                    box.remove()
        except SandboxNotFoundException:
            box = None
        except SandboxException as e:
            raise type(e)(
                f"sandbox {name} may be left, and charged for ({e.message}): remove it with trajrl rm {name} --yes",
                code=e.code,
                stderr=e.stderr,
                error_code=e.error_code,
                argv=e.argv,
            ) from e
        _kept.pop(self._id, None)
        return box is not None

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc: object) -> None:
        if self._created:
            self.kill()

    def __repr__(self) -> str:
        return f"Sandbox(sandbox_id={self.sandbox_id!r})"

    def __getattr__(self, name: str) -> Any:
        if name in _ATTRIBUTE_INSTEAD:
            raise NotSupportedException(f"{name} is not supported here: {_ATTRIBUTE_INSTEAD[name]}")
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


def _pieces(data: WriteData) -> Iterator[bytes]:
    if isinstance(data, str):
        yield data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        yield bytes(data)
    elif hasattr(data, "read"):
        while True:
            piece = data.read(1 << 20)  # type: ignore[union-attr]
            if not piece:
                return
            yield piece.encode("utf-8") if isinstance(piece, str) else piece
    else:
        for piece in data:
            if not isinstance(piece, (bytes, bytearray)):
                raise InvalidArgumentException(f"an iterable to write gives bytes, not {type(piece).__name__}")
            yield bytes(piece)
