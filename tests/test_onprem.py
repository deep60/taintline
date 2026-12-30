"""Backup and restore, the health check, a clean stop, and the on-prem files (with a stand-in `docker`)."""
import io
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from taintline import auditlog, backup, runstore
from taintline.cli import main

ROOT = Path(__file__).resolve().parents[1]
ONPREM = ROOT / "deploy" / "onprem"


def make_run(folder: Path, delivered=1):
    folder.mkdir(parents=True)
    pair = {"attack": "atk", "task": "read", "n": 3, "delivered": delivered, "surface": "tool_result", "trials": []}
    (folder / "results.json").write_text(json.dumps({
        "kind": "live_suite", "lab": "notes", "pairs": [pair], "overall": {"trials": 3, "delivered": delivered, "errors": 0},
        "summary": {"valid": True}, "agent": {"agent": "mock-naive", "model": "m1", "prompt": "default"},
        "finished_at": "2026-12-01T00:00:00+00:00"}))
    (folder / "findings.md").write_text("transcript")


@pytest.fixture
def old(tmp_path, monkeypatch):
    monkeypatch.delenv("TAINTLINE_AUDIT_LOG", raising=False)
    runs, db = tmp_path / "old" / "runs", tmp_path / "old" / "runs.db"
    make_run(runs / "a")
    make_run(runs / "deep" / "b", 0)
    con = runstore.connect(db)
    runstore.import_paths(con, [str(runs)])
    con.close()
    auditlog.append(db.with_name("audit.jsonl"), "sam", "signed_in")
    return runs, db


def saved(old) -> bytes:
    out = io.BytesIO()
    backup.write(out, old[1], old[0])
    return out.getvalue()


def repack(data: bytes, change) -> bytes:
    """The same backup with its members passed through change(name, data)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data)) as src, tarfile.open(fileobj=out, mode="w:gz") as dst:
        for m in src:
            for name, body in change(m.name, src.extractfile(m).read()):
                i = tarfile.TarInfo(name)
                i.size = len(body)
                dst.addfile(i, io.BytesIO(body))
    return out.getvalue()


def test_backup_and_restore_bring_everything_back(old, tmp_path):
    f, runs, db = tmp_path / "b.tar.gz", tmp_path / "new" / "runs", tmp_path / "new" / "runs.db"
    with pytest.raises(SystemExit) as ex:
        main(["backup", "--db", str(old[1]), "--runs", str(old[0]), "--out", str(f)])
    assert ex.value.code == 0 and f.stat().st_mode & 0o077 == 0
    with pytest.raises(SystemExit) as ex:
        main(["restore", str(f), "--db", str(db), "--runs", str(runs)])
    assert ex.value.code == 0
    assert (runs / "deep" / "b" / "findings.md").read_text() == "transcript"
    assert sorted(p.name for p in runs.iterdir()) == ["a", "deep"]
    con = runstore.connect(db)
    assert {r["path"] for r in runstore.runs(con)} == {str((runs / "a").resolve()), str((runs / "deep" / "b").resolve())}
    assert runstore.import_paths(con, [str(runs)])["added"] == 0        # known runs stay the same runs
    con.close()
    log = auditlog.check(db.with_name("audit.jsonl"))
    assert log["ok"] and log["entries"] == 3
    before = auditlog.check(old[1].with_name("audit.jsonl"))
    assert before["entries"] == 2
    assert auditlog.check(db.with_name("audit.jsonl"), before["newest"])["ok"]      # a hash noted after the backup


def test_restore_never_overwrites(old):
    data = saved(old)
    with pytest.raises(backup.BackupError, match="already exists"):
        backup.restore(io.BytesIO(data), old[1], old[0])
    with pytest.raises(backup.BackupError, match="not empty"):
        backup.restore(io.BytesIO(data), old[1].with_name("x") / "n.db", old[0])


@pytest.mark.parametrize("change", [
    lambda n, b: [(n, b"changed" if n.endswith("findings.md") else b)],
    lambda n, b: [] if n == "runs/a/findings.md" else [(n, b)],
    lambda n, b: [] if n == "manifest.json" else [(n, b)],
    lambda n, b: [("runs/../../evil", b), (n, b)] if n == "runs.db" else [(n, b)],
    lambda n, b: [("/evil", b), (n, b)] if n == "runs.db" else [(n, b)],
    lambda n, b: [("other", b), (n, b)] if n == "runs.db" else [(n, b)],
    lambda n, b: [(n, b.replace(b'"format": 1', b'"format": 2'))],
    None], ids=["changed", "missing", "no-manifest", "dotdot", "absolute", "unknown", "newer-format", "cut-off"])
def test_a_damaged_backup_leaves_nothing_behind(old, tmp_path, change):
    data = saved(old)
    data = repack(data, change) if change else data[:len(data) // 2]
    runs, db = tmp_path / "new" / "runs", tmp_path / "new" / "runs.db"
    with pytest.raises(backup.BackupError):
        backup.restore(io.BytesIO(data), db, runs)
    assert not db.exists() and not list(runs.iterdir()) and not (tmp_path / "evil").exists()


def test_links_are_left_out_and_reported(old, tmp_path):
    (tmp_path / "private").write_text("x")
    (old[0] / "a" / "link").symlink_to(tmp_path / "private")
    m = backup.write(io.BytesIO(), old[1], old[0])
    assert m["skipped"] == ["a/link"] and "runs/a/link" not in m["files"]


def test_a_failed_backup_leaves_no_file(tmp_path):
    f = tmp_path / "b.tar.gz"
    with pytest.raises(SystemExit) as ex:
        main(["backup", "--db", str(tmp_path / "none.db"), "--runs", str(tmp_path), "--out", str(f)])
    assert ex.value.code == 1 and not list(tmp_path.glob("b.tar*"))


def test_a_run_being_copied_in_is_not_listed(tmp_path):
    make_run(tmp_path / ".add-1")
    make_run(tmp_path / "done")
    assert [f.parent.name for f in runstore.find_results([str(tmp_path)])] == ["done"]


def test_health_check_and_a_clean_stop(old, tmp_path):
    f = tmp_path / "access.yaml"
    f.write_text(json.dumps({"url": "https://t.example", "oidc": {"issuer": "http://localhost:1", "client_id": "x"},
                             "roles": {"admin": {"emails": ["a@b.example"]}}}))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen([sys.executable, "-m", "taintline", "serve", str(old[0]), "--db", str(old[1]), "--access", str(f),
                          "--port", str(port), "--no-open"], stderr=subprocess.DEVNULL)
    try:
        for _ in range(200):
            try:
                body = urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2).read()
                break
            except urllib.error.URLError:
                time.sleep(0.05)
        assert body == b"ok\n"
        with pytest.raises(urllib.error.HTTPError) as ex:      # everything else still wants the right name
            urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=2)
        assert ex.value.code == 403
        p.send_signal(signal.SIGTERM)
        assert p.wait(10) == 0
    finally:
        p.kill()
    assert auditlog.entries(old[1].with_name("audit.jsonl"))[0]["action"] == "server_stopped"


# -- the files ---------------------------------------------------------------------------------------

def test_compose_keeps_the_parts_apart():
    c = yaml.safe_load((ONPREM / "compose.yaml").read_text())
    s = c["services"]
    assert [n for n in s if "ports" in s[n]] == ["proxy"]
    for n in s:
        assert s[n]["read_only"] and s[n]["cap_drop"] == ["ALL"] and s[n]["pull_policy"] == "never", n
        assert "no-new-privileges:true" in s[n]["security_opt"]
    mounts = {n: [v for v in s[n]["volumes"]] for n in s}
    assert "runs:/runs:ro" in mounts["web"]
    assert not any(v.startswith(("state:", "./certs", "./access", "./.env")) for v in mounts["cli"])
    assert not any("certs" in v for v in mounts["web"])
    assert "OIDC" in str(s["web"]["environment"]) and all("OIDC" not in str(s[n]) for n in s if n != "web")
    assert not set(s["cli"]["networks"]) & set(s["web"]["networks"])
    assert c["networks"]["inside"]["internal"] is True
    assert all("/app/out:mode=1777" in s[n]["tmpfs"] for n in ("web", "cli", "admin"))
    assert "--allow-retest" not in s["web"]["command"]


def test_the_image_has_the_folders_the_volumes_need():
    text = (ROOT / "Dockerfile").read_text()
    assert "/state /runs && chown taintline /app/out /state /runs" in text


DOCKER = """#!/bin/sh
echo "$*" >>"$FAKE_LOG"
case "$*" in
  *"backup --runs"*) [ -z "${FAIL_BACKUP:-}" ] || exit 1; echo data ;;
  *"--entrypoint sh"*) cat >/dev/null ;;
  "compose up"*) grep -q "${FAIL_START:-nothing}" .env && exit 1 ;;
esac
exit 0
"""


def cert(folder: Path, name: str, days="90"):
    folder.mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", folder / "key.pem", "-out",
                    folder / "cert.pem", "-days", days, "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"],
                   check=True, capture_output=True)
    (folder / "key.pem").chmod(0o600)


def bundle(folder: Path, version: str) -> Path:
    folder.mkdir()
    for n in ("compose.yaml", "Caddyfile", "server.sh", "access.yaml.example", "SCOPE.yaml.example", "env.example"):
        shutil.copy(ONPREM / n, folder)
    for n in ("ONPREM.md", "ACCESS.md"):
        shutil.copy(ROOT / "docs" / n, folder)
    e = folder / "env.example"
    e.write_text(e.read_text().replace("@VERSION@", version))
    (folder / "images.tar.gz").write_text("images")
    sums = subprocess.run("shasum -a 256 * || sha256sum *", shell=True, cwd=folder, capture_output=True, text=True).stdout
    (folder / "SHA256SUMS").write_text(sums)
    return folder


@pytest.fixture
def server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    (tmp_path / "bin").mkdir()
    d = tmp_path / "bin" / "docker"
    d.write_text(DOCKER)
    d.chmod(0o755)
    home = bundle(tmp_path / "server", "1.0")

    def sh(*args, **env):
        return subprocess.run(["./server.sh", *map(str, args)], cwd=home, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env=os.environ | {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
                                                "FAKE_LOG": str(tmp_path / "calls")} | env)
    sh.home, sh.calls = home, lambda: (tmp_path / "calls").read_text()
    assert sh("init").returncode == 0
    a = home / "access.yaml"
    a.write_text(a.read_text().replace("example.com", "acme.test").replace("CHANGE-ME", "abc"))
    s = home / "SCOPE.yaml"
    s.write_text(s.read_text().replace("CHANGE-ME", "acme"))
    cert(home / "certs", "taintline.acme.test")
    return sh


def test_start_checks_first(server):
    r = server("start")
    assert r.returncode == 0 and "running: https://taintline.acme.test" in r.stdout, r.stderr
    assert (server.home / ".env").stat().st_mode & 0o077 == 0
    assert (server.home / "access.yaml").stat().st_mode & 0o044 == 0o044
    assert server("init").returncode == 1               # never resets a server that is set up


@pytest.mark.parametrize("spoil,says", [
    (lambda h: (h / "certs" / "key.pem").chmod(0o644), "others can read"),
    (lambda h: cert(h / "certs", "other.test"), "not for taintline.acme.test"),
    (lambda h: cert(h / "certs2", "x.test") or shutil.copy(h / "certs2/key.pem", h / "certs/key.pem"), "doesn't belong"),
    (lambda h: (h / "access.yaml").write_text((h / "access.yaml.example").read_text()), "example values"),
    (lambda h: (h / "SCOPE.yaml").unlink(), "SCOPE.yaml is missing"),
], ids=["open-key", "wrong-name", "wrong-key", "examples", "no-scope"])
def test_start_refuses_wrong_settings(server, spoil, says):
    spoil(server.home)
    r = server("start")
    assert r.returncode == 1 and says in r.stderr and "compose up" not in server.calls()


def test_a_changed_bundle_is_not_loaded(tmp_path, server):
    new = bundle(tmp_path / "new", "2.0")
    (new / "images.tar.gz").write_text("other images")
    before = server.calls().count("load -i")
    r = server("upgrade", new)
    assert r.returncode == 1 and "SHA256SUMS" in r.stderr and server.calls().count("load -i") == before


def test_upgrade_backs_up_keeps_settings_and_can_go_back(tmp_path, server):
    env = server.home / ".env"
    env.write_text(env.read_text().replace("SECRET=", "SECRET=s3"))
    new = bundle(tmp_path / "new", "2.0")
    r = server("upgrade", new, FAIL_BACKUP="1")
    assert r.returncode == 1 and "taintline:1.0" in env.read_text() and not list(server.home.glob("before-*"))
    r = server("upgrade", new, FAIL_START="taintline:2.0")
    assert r.returncode == 1 and "To go back: " in r.stderr
    back = r.stderr.split("To go back: ")[1].strip()
    subprocess.run(back.split(" && ")[0], shell=True, cwd=server.home, check=True)
    assert "taintline:1.0" in env.read_text()
    time.sleep(1.1)                                     # backups are named by the second
    r = server("upgrade", new)
    assert r.returncode == 0 and "upgraded to taintline:2.0" in r.stdout, r.stderr
    assert "taintline:2.0" in env.read_text() and "SECRET=s3" in env.read_text()
    assert env.stat().st_mode & 0o077 == 0


def test_add_and_backup(tmp_path, server):
    make_run(tmp_path / "my-run")
    assert "added my-run" in server("add", tmp_path / "my-run").stdout
    assert "added other" in server("add", tmp_path / "my-run", "other").stdout
    make_run(tmp_path / "my run;x")
    assert server("add", tmp_path / "my run;x").returncode == 1
    assert server("add", tmp_path).returncode == 1
    f = tmp_path / "b.tar.gz"
    assert server("backup", f).returncode == 0 and f.stat().st_mode & 0o077 == 0
    assert server("backup", f).returncode == 1          # never overwrites
    assert server("backup", tmp_path / "c", FAIL_BACKUP="1").returncode == 1
    assert not list(tmp_path.glob("c*.part")) and not (tmp_path / "c").exists()


def test_history_reads_while_a_backup_runs(old):
    con = sqlite3.connect(old[1])
    con.execute("BEGIN")
    con.execute("SELECT * FROM runs").fetchone()
    assert backup.write(io.BytesIO(), old[1], old[0])["files"]["runs.db"]
    con.close()
