"""The audit log: who did what in Taintline, one JSON object per line, each chained to the one before.

Every entry holds the SHA-256 of the previous line, so changing, removing or reordering an earlier line
breaks the chain and `check` names the place. The limit: someone who can write to the file can also rebuild
the whole chain, or cut lines off the end. To catch that, note the newest hash somewhere they can't
reach (`taintline audit-log` prints it) and give it back later: `taintline audit-log --expect HASH`.

It records names and actions, never transcripts, tokens or planted data.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

START = "0" * 64
_lock = threading.Lock()


def path_for(db: str | Path | None = None) -> Path:
    """$TAINTLINE_AUDIT_LOG, or audit.jsonl next to the run history."""
    from . import runstore
    given = os.environ.get("TAINTLINE_AUDIT_LOG")
    return Path(given).expanduser() if given else runstore.db_path(str(db) if db else None).with_name("audit.jsonl")


def digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


@contextmanager
def _locked(f):
    """One writer at a time, across processes where the system has flock."""
    with _lock:
        try:
            import fcntl
        except ImportError:                 # Windows: only threads of this process are kept apart
            yield
            return
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _last_line(f) -> tuple[bytes, bool]:
    """The file's last line, and whether it ends in a newline (a crash can leave half a line)."""
    end = f.seek(0, os.SEEK_END)
    if not end:
        return b"", True
    size, data = 0, b""
    while size < end:
        size = min(end, size + 8192)
        f.seek(end - size)
        data = f.read(size)
        if b"\n" in data[:-1]:
            break
    whole = data.endswith(b"\n")
    return (data[:-1] if whole else data).rsplit(b"\n", 1)[-1], whole


def append(path: Path, who: str, action: str, **details) -> str:
    """Add one entry and return its hash. Raises OSError when it can't be written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "r+b") as f, _locked(f):
        last, whole = _last_line(f)
        try:
            n = int(json.loads(last)["n"]) + 1 if last else 1
        except (ValueError, KeyError, TypeError):
            n = 0                           # the line before is damaged; `check` reports it
        entry = {"n": n, "time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "who": who,
                 "action": action, **details, "previous": digest(last) if last else START}
        line = json.dumps(entry, ensure_ascii=True, separators=(",", ":")).encode()
        f.seek(0, os.SEEK_END)
        f.write((b"" if whole else b"\n") + line + b"\n")
        f.flush()
        os.fsync(f.fileno())
    return digest(line)


def local_user() -> str:
    try:
        return f"{getpass.getuser()} (command line)"
    except (KeyError, OSError):
        return "unknown (command line)"


def record_local(action: str, db: str | None = None, **details) -> None:
    """For commands: a log that can't be written is a warning, not a reason to stop."""
    try:
        append(path_for(db), local_user(), action, **details)
    except OSError as e:
        print(f"WARNING: not in the audit log: {e}", file=sys.stderr)


def read(path: Path) -> list[bytes]:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    return data.rstrip(b"\n").split(b"\n") if data.strip() else []


def check(path: Path, expect: str | None = None) -> dict:
    """{"ok", "entries", "newest", "problems"}. `expect`: a hash noted earlier that must still be in the chain."""
    lines, problems, previous, seen = read(path), [], START, set()
    for i, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
            linked, n = entry["previous"], entry["n"]
        except (ValueError, KeyError, TypeError):
            problems.append(f"line {i} is damaged")
        else:
            if linked != previous:
                problems.append(f"line {i} doesn't follow the line before it: something was changed, removed or added there")
            elif n != i:
                problems.append(f"line {i} is numbered {n}")
        previous = digest(line)
        seen.add(previous)
    if expect and expect.lower() not in seen:
        problems.append("the hash you noted is not in this log: entries were cut off, or the log was rebuilt")
    return {"ok": not problems, "entries": len(lines), "newest": previous if lines else None, "problems": problems}


def entries(path: Path, last: int = 200) -> list[dict]:
    """The newest entries first; a damaged line is shown as one."""
    out = []
    for line in reversed(read(path)[-last:]):
        try:
            entry = json.loads(line)
            out.append(entry if isinstance(entry, dict) else {"action": "damaged line"})
        except ValueError:
            out.append({"action": "damaged line"})
    return out


def describe(entry: dict) -> str:
    """What an entry adds beyond who, when and the action."""
    return ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in entry.items()
                     if k not in ("n", "time", "who", "action", "previous"))


def run_audit_log(a) -> int:
    p = path_for(a.db)
    r = check(p, a.expect)
    if not r["entries"] and not a.expect:
        print(f"no entries yet in {p}")
        return 0
    for x in reversed(entries(p, a.last)):
        print(f"{x.get('n', '?'):>5}  {x.get('time', '?')}  {ascii(x.get('who', '?'))[1:-1]}  {x.get('action')}"
              + (f"  ({ascii(describe(x))[1:-1]})" if describe(x) else ""))
    print(f"\n{p}: {r['entries']} entries")
    for x in r["problems"]:
        print(f"PROBLEM: {x}")
    if r["ok"]:
        print("chain intact" + (", and it still holds the hash you noted" if a.expect else
                                ". Note this hash elsewhere to catch a rebuilt log later:"))
    if r["newest"]:
        print(f"newest: {r['newest']}")
    return 0 if r["ok"] else 1
