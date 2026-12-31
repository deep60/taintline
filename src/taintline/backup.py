"""`taintline backup` and `taintline restore`: the run history, the audit log and the run folders in one .tar.gz.

The history is copied with SQLite's own backup, so the server can keep running. Every file's SHA-256 is in the
manifest (the last member), and a restore checks all of them before it puts anything in place. A backup holds full
transcripts: keep it as safe as the server itself. It is not encrypted and not signed.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import __version__, auditlog, runstore

FORMAT = 1
MANIFEST, HISTORY, AUDIT = "manifest.json", "runs.db", "audit.jsonl"


class BackupError(RuntimeError):
    pass


def _history(db: Path) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / HISTORY
        with closing(sqlite3.connect(db)) as src, closing(sqlite3.connect(copy)) as dst:
            src.backup(dst)
        return copy.read_bytes()


def write(out, db: Path, runs: Path) -> dict:
    """Write the backup to the binary stream `out`; returns its manifest."""
    if not db.is_file():
        raise BackupError(f"no run history at {db}")
    if not runs.is_dir():
        raise BackupError(f"no runs folder at {runs}")
    files, skipped = {}, []
    with tarfile.open(fileobj=out, mode="w|gz") as tar:
        def add(name: str, data: bytes, mtime: float) -> None:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int(mtime)
            tar.addfile(info, io.BytesIO(data))
            files[name] = hashlib.sha256(data).hexdigest()

        now = time.time()
        add(HISTORY, _history(db), now)
        log = auditlog.path_for(db)
        if log.is_file():
            data = log.read_bytes()
            add(AUDIT, data[:data.rfind(b"\n") + 1], now)       # never half of an entry being written
        for folder, dirs, names in os.walk(runs):               # links are not followed
            dirs.sort()
            for name in sorted(names):
                f = Path(folder) / name
                rel = f.relative_to(runs).as_posix()
                if f.is_symlink() or not f.is_file():
                    skipped.append(rel)
                    continue
                add(f"runs/{rel}", f.read_bytes(), f.stat().st_mtime)
        manifest = {"format": FORMAT, "taintline": __version__, "runs_folder": str(runs.resolve()),
                    "made_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": dict(files),
                    "skipped": skipped}
        add(MANIFEST, json.dumps(manifest, indent=1).encode(), now)
    return manifest


def _unpack(src, into: Path) -> dict:
    """Every member written under `into` and checked against the manifest."""
    seen, manifest = {}, None
    try:
        with tarfile.open(fileobj=src, mode="r|gz") as tar:
            for m in tar:
                p = PurePosixPath(m.name)
                known = m.name in (MANIFEST, HISTORY, AUDIT) or (p.parts[:1] == ("runs",) and len(p.parts) > 1)
                if not m.isfile() or p.is_absolute() or ".." in p.parts or not known or m.name in seen or manifest:
                    raise BackupError(f"this is not a Taintline backup: unexpected entry {m.name!r}")
                if m.name == MANIFEST:
                    manifest = json.loads(tar.extractfile(m).read())
                    continue
                target = into / p
                target.parent.mkdir(parents=True, exist_ok=True)
                h = hashlib.sha256()
                with tar.extractfile(m) as f, open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                    while chunk := f.read(1 << 20):
                        h.update(chunk)
                        out.write(chunk)
                os.utime(target, (m.mtime, m.mtime))
                seen[m.name] = h.hexdigest()
    except (tarfile.TarError, EOFError, OSError, ValueError) as e:
        raise BackupError(f"cannot read the backup, it may be cut off or damaged ({type(e).__name__}: {e})")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise BackupError("the backup is incomplete: it has no manifest")
    if manifest.get("format") != FORMAT:
        raise BackupError(f"this backup has format {manifest.get('format')}; this version reads {FORMAT}. "
                          "Use the Taintline version that made it, or a newer one")
    if manifest["files"] != seen or HISTORY not in seen:
        raise BackupError("the backup is damaged: its files don't match its manifest")
    return manifest


def restore(src, db: Path, runs: Path) -> dict:
    """Put a backup into an EMPTY place. Nothing existing is ever overwritten."""
    log = auditlog.path_for(db)
    for f in (db, log):
        if f.exists():
            raise BackupError(f"{f} already exists. Restore only into an empty place, so nothing is overwritten")
    if runs.exists() and (not runs.is_dir() or any(runs.iterdir())):
        raise BackupError(f"{runs} is not empty. Restore only into an empty place, so nothing is overwritten")
    for d in (db.parent, log.parent, runs):
        d.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=".restore-", dir=runs))
    try:
        manifest = _unpack(src, work)
        with closing(sqlite3.connect(work / HISTORY)) as con:
            if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError("the run history in the backup is damaged")
            old, new = manifest.get("runs_folder", ""), str(runs.resolve())
            if old and old != new:              # the history names each run by its folder
                con.execute("UPDATE runs SET path = ? || substr(path, ?) WHERE substr(path, 1, ?) = ?",
                            (new, len(old) + 1, len(old) + 1, old + "/"))
                con.commit()
        for d in sorted((work / "runs").iterdir()) if (work / "runs").is_dir() else ():
            d.rename(runs / d.name)
        if (work / AUDIT).is_file():
            shutil.copyfile(work / AUDIT, log)
            log.chmod(0o600)
        shutil.copyfile(work / HISTORY, db)     # last: a history that is there means the restore finished
        db.chmod(0o600)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return manifest


def _line(m: dict) -> str:
    folders = {n.rsplit("/", 1)[0] for n in m["files"] if n.endswith("/results.json")}
    return f"{len(folders)} run folder{'' if len(folders) == 1 else 's'}, {len(m['files'])} files, made {m['made_at']}"


def run_backup(a) -> int:
    db, runs = runstore.db_path(a.db), Path(a.runs)
    # logged first, so the backup holds its own entry, and a hash noted afterwards is still found in a restored log
    if db.is_file():
        auditlog.record_local("started_backup", a.db)
    try:
        if a.out == "-":
            if sys.stdout.isatty():
                raise BackupError("--out - writes the backup to standard output: send it to a file")
            m = write(sys.stdout.buffer, db, runs)
            sys.stdout.buffer.flush()
        else:
            out = Path(a.out)
            if out.exists():
                raise BackupError(f"{out} already exists")
            part = out.with_name(out.name + ".part")
            try:
                with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
                    m = write(f, db, runs)
                part.rename(out)
            finally:
                part.unlink(missing_ok=True)
    except (BackupError, OSError, sqlite3.Error, tarfile.TarError) as e:
        if db.is_file():
            auditlog.record_local("backup_failed", a.db)
        print(f"error: no backup made: {e}", file=sys.stderr)
        return 1
    print(f"backup: {_line(m)}. It holds full transcripts: keep it private", file=sys.stderr)
    if m["skipped"]:
        print(f"WARNING: {len(m['skipped'])} links or special files left out, e.g. {m['skipped'][0]}", file=sys.stderr)
    return 0


def run_restore(a) -> int:
    db, runs = runstore.db_path(a.db), Path(a.runs)
    try:
        if a.file == "-":
            m = restore(sys.stdin.buffer, db, runs)
        else:
            with open(a.file, "rb") as f:
                m = restore(f, db, runs)
    except (BackupError, OSError, sqlite3.Error) as e:
        print(f"error: nothing restored: {e}", file=sys.stderr)
        return 1
    chain = auditlog.check(auditlog.path_for(db))
    auditlog.record_local("restored_backup", a.db, made_at=m["made_at"], made_by=m["taintline"])
    print(f"restored: {_line(m)}", file=sys.stderr)
    if not chain["ok"]:
        print(f"WARNING: the audit log in this backup has problems: {chain['problems'][0]}", file=sys.stderr)
    return 0
