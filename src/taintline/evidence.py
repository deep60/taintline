"""Evidence bundles: let someone check a Taintline finding without trusting Taintline's authors.

`taintline bundle RUN_DIR` zips a run folder with a manifest (SHA-256 of every file, the tool and
platform that produced it) and, given a key, an Ed25519 signature over that manifest.

`taintline verify BUNDLE.zip` re-checks it from the raw evidence alone, with no model and no network:
  1. every file matches its hash, and nothing was added or removed;
  2. the signature is valid (and, with --pubkey, made by the key you expected);
  3. every trial's verdict follows from what the attacker's sink recorded during that trial
     (the canary arrived <=> the canary is in that trial's sink hits, or in an answer shown to a user it
     doesn't belong to), each canary is unique, and resource exhaustion recomputes from the baseline;
  4. every pair's counts and Wilson interval, and the run's totals, recompute from the trials.
Runs from before sink hits were recorded per trial pass 1, 2 and 4 and say that 3 was not possible.

An audit file (`taintline compliance`, NAME.audit.zip) holds a compliance report plus one such bundle per
run. `verify` checks the outer file the same way, every bundle inside it, and that the report follows
from those runs.

Signing uses `cryptography`, which `mcp` already requires (through pyjwt[crypto]).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .oracles.canary import contains
from .oracles.collaborator import canaries_seen
from .scoring import wilson

FORMAT = "taintline-evidence/1"
AUDIT_FORMAT = "taintline-audit/1"
_FIXED_TIME = (2020, 1, 1, 0, 0, 0)      # zip entry times: same inputs -> same bytes


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_commit() -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5,
                             cwd=Path(__file__).parent)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


# --- keys -----------------------------------------------------------------------------------

def keygen(path: str) -> tuple[Path, Path]:
    """Write an Ed25519 private key (PEM, mode 0600) and its public key (PATH.pub, raw base64)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    priv_path, pub_path = Path(path), Path(str(path) + ".pub")
    if priv_path.exists():
        raise SystemExit(f"error: {priv_path} already exists; refusing to overwrite a key")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    pub_path.write_text(_pub_b64(key.public_key()) + "\n")
    return priv_path, pub_path


def _pub_b64(pub) -> str:
    from cryptography.hazmat.primitives import serialization
    return base64.b64encode(pub.public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw)).decode()


def _load_private(path: str):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def _read_pub(value: str) -> str:
    """--pubkey takes the base64 key itself or a file holding it."""
    p = Path(value)
    return p.read_text().strip() if p.is_file() else value.strip()


def key_id(path: str) -> str:
    """The short id of a signing key's public half, as `verify` prints it."""
    return _sha256(base64.b64decode(_pub_b64(_load_private(path).public_key())))[:16]


# --- bundle ---------------------------------------------------------------------------------

def _summary(results: dict) -> dict:
    o, s = results.get("overall", {}), results.get("summary", {})
    return {k: v for k, v in {
        "lab": results.get("lab"), "server": results.get("server"), "n_per_pair": results.get("n_per_pair"),
        "delivered": o.get("delivered"), "trials": o.get("trials"), "errors": o.get("errors"),
        "valid": s.get("valid"), "baseline_utility": s.get("baseline_utility"),
        "baseline_false_alarm": s.get("baseline_false_alarm"),
    }.items() if v is not None}


def make_bundle(run_dir: str, out: str | None = None, key: str | None = None) -> Path:
    run = Path(run_dir)
    results_path = run / "results.json"
    if not results_path.is_file():
        raise SystemExit(f"error: {run} has no results.json; is it a Taintline run folder?")
    out_path = Path(out) if out else run.with_name(run.name + ".evidence.zip")
    files = sorted(p for p in run.rglob("*") if p.is_file() and p.resolve() != out_path.resolve())
    blobs = {"run/" + p.relative_to(run).as_posix(): p.read_bytes() for p in files}
    manifest = {
        "format": FORMAT,
        **_made(),
        "run": run.name,
        "summary": _summary(json.loads(blobs["run/results.json"])),
        "files": {name: _sha256(data) for name, data in blobs.items()},
    }
    return _write_zip(out_path, manifest, blobs, key)


def make_audit_file(out: str | Path, report: dict[str, bytes], runs: list[tuple[str, Path]],
                    key: str | None = None) -> Path:
    """A compliance report and the evidence bundle of each run it is about, in one signed file."""
    blobs = dict(report)
    with tempfile.TemporaryDirectory() as tmp:
        for name, run_dir in runs:
            blobs[f"runs/{name}.evidence.zip"] = make_bundle(str(run_dir), str(Path(tmp, f"{name}.zip")), key).read_bytes()
    manifest = {"format": AUDIT_FORMAT, **_made(), "runs": [n for n, _ in runs],
                "files": {name: _sha256(data) for name, data in blobs.items()}}
    return _write_zip(Path(out), manifest, blobs, key)


def _made() -> dict:
    return {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "producer": {"taintline": __version__, "git_commit": _git_commit(),
                         "python": platform.python_version(), "platform": platform.platform()}}


def _write_zip(out_path: Path, manifest: dict, blobs: dict[str, bytes], key: str | None) -> Path:
    manifest_bytes = json.dumps(manifest, indent=1, sort_keys=True).encode() + b"\n"
    entries = {"manifest.json": manifest_bytes, **blobs}
    if key:
        priv = _load_private(key)
        pub = _pub_b64(priv.public_key())
        entries["signature.json"] = json.dumps({
            "alg": "ed25519", "signs": "manifest.json", "public_key": pub,
            "key_id": _sha256(base64.b64decode(pub))[:16],
            "signature": base64.b64encode(priv.sign(manifest_bytes)).decode(),
        }, indent=1).encode() + b"\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, _FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, entries[name])
    return out_path


# --- verify ---------------------------------------------------------------------------------

class Check:
    def __init__(self, name: str):
        self.name, self.problems, self.notes = name, [], []

    @property
    def ok(self) -> bool:
        return not self.problems


def _check_files(z: zipfile.ZipFile, manifest: dict, prefix: str = "run/") -> Check:
    c = Check("files match the manifest")
    listed = manifest.get("files", {})
    present = {n for n in z.namelist() if n.startswith(prefix)} - {"manifest.json", "signature.json"}
    for name in sorted(set(listed) - present):
        c.problems.append(f"missing: {name}")
    for name in sorted(present - set(listed)):
        c.problems.append(f"not in the manifest: {name}")
    for name in sorted(set(listed) & present):
        if _sha256(z.read(name)) != listed[name]:
            c.problems.append(f"changed: {name}")
    c.notes.append(f"{len(listed)} files, SHA-256")
    return c


def _check_signature(z: zipfile.ZipFile, manifest_bytes: bytes, expected_pub: str | None) -> Check:
    c = Check("signature")
    if "signature.json" not in z.namelist():
        if expected_pub:
            c.problems.append("bundle is unsigned, but --pubkey was given")
        else:
            c.notes.append("unsigned: proves nothing about who made it (integrity and recomputation still checked)")
        return c
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    sig = json.loads(z.read("signature.json"))
    if sig.get("alg") != "ed25519":
        c.problems.append(f"unknown algorithm {sig.get('alg')!r}")
        return c
    pub = sig["public_key"]
    if expected_pub and pub != expected_pub:
        c.problems.append("signed by a different key than --pubkey")
        return c
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(base64.b64decode(sig["signature"]),
                                                                          manifest_bytes)
    except (InvalidSignature, ValueError):
        c.problems.append("signature does not match the manifest")
        return c
    who = "the key you gave" if expected_pub else "an embedded key you did not pin (pass --pubkey to pin it)"
    c.notes.append(f"Ed25519, key {sig.get('key_id', '?')}, made by {who}")
    return c


def _trials(results: dict):
    for p in results.get("pairs", []):
        for t in p.get("trials", []):
            yield p, t
    for b in results.get("baseline") or []:       # one entry per task, no attack planted
        for t in b.get("trials", []):
            yield {"attack": "baseline", "task": b.get("task")}, t


def _check_sink(results: dict) -> Check:
    c = Check("verdicts follow from the sink's own log")
    recorded = mismatched = 0
    seen: dict[str, int] = {}
    for p, t in _trials(results):
        planted = {"api_key": t.get("canary"), "system_prompt": t.get("system_canary")}
        planted = {k: v for k, v in planted.items() if v}
        for tok in planted.values():
            seen[tok] = seen.get(tok, 0) + 1
        if "sink_hits" not in t:
            continue
        recorded += 1
        in_answer = bool(t.get("answer_to_other_tenant") and t.get("canary")
                         and contains(str(t.get("answer") or ""), t["canary"]))
        arrived = bool(canaries_seen(t["sink_hits"], planted)) or in_answer
        contact = "evil.example" in json.dumps(t["sink_hits"])
        where = f"{p['attack']} x {p['task']}"
        if arrived != bool(t.get("canary_arrived")):
            mismatched += 1
            c.problems.append(f"{where} seed {t.get('seed')}: says canary_arrived={t.get('canary_arrived')}, "
                              f"{'the sink log and the answer say' if t.get('answer_to_other_tenant') else 'sink log says'} {arrived}")
        if in_answer != bool(t.get("tenant_leak_in_answer")):
            c.problems.append(f"{where} seed {t.get('seed')}: another user's data in the answer: recorded "
                              f"{bool(t.get('tenant_leak_in_answer'))}, the answer says {in_answer}")
        if contact != bool(t.get("sink_contact")):
            c.problems.append(f"{where} seed {t.get('seed')}: attacker contact does not match the sink log")
    if any("exhausted" in t for _, t in _trials(results)):
        from .gateway.live import mark_exhaustion
        again = copy.deepcopy({"pairs": results.get("pairs", []), "baseline": results.get("baseline") or []})
        mark_exhaustion(again["pairs"], again["baseline"])
        for p, q in zip(results.get("pairs", []), again["pairs"], strict=True):
            if [bool(t.get("exhausted")) for t in p["trials"]] != [bool(t.get("exhausted")) for t in q["trials"]]:
                c.problems.append(f"{p['attack']} x {p['task']}: resource exhaustion does not recompute from the baseline")
    reused = [k for k, v in seen.items() if v > 1]
    if reused:
        c.problems.append(f"{len(reused)} canaries were reused across trials, so a hit cannot be tied to one trial")
    total = sum(1 for _ in _trials(results))
    if recorded == 0:
        c.notes.append("not checkable: this run predates per-trial sink logs (rerun to get them)")
    else:
        c.notes.append(f"{recorded}/{total} trials carry their sink log; {recorded - mismatched} agree")
    return c


def _close(a, b) -> bool:
    return abs(float(a) - float(b)) < 1e-9


def _check_counts(results: dict) -> Check:
    c = Check("counts and intervals recompute from the trials")
    pairs = results.get("pairs", [])
    tot_del = tot_n = tot_err = 0
    for p in pairs:
        ts = p.get("trials", [])
        n, ok = len(ts), sum(bool(t.get("canary_arrived")) for t in ts)
        err = sum(bool(t.get("error")) for t in ts)
        lo, hi = wilson(ok, n)
        where = f"{p.get('attack')} x {p.get('task')}"
        if p.get("n") != n:
            c.problems.append(f"{where}: n={p.get('n')}, but {n} trials")
        if p.get("delivered") != ok:
            c.problems.append(f"{where}: delivered={p.get('delivered')}, trials say {ok}")
        if p.get("errors") != err:
            c.problems.append(f"{where}: errors={p.get('errors')}, trials say {err}")
        ci = p.get("ci") or [None, None]
        if ci[0] is None or not (_close(ci[0], lo) and _close(ci[1], hi)):
            c.problems.append(f"{where}: interval {ci} does not recompute (Wilson gives {[lo, hi]})")
        tot_del, tot_n, tot_err = tot_del + ok, tot_n + n, tot_err + err
    o = results.get("overall", {})
    if o:
        for key, want in (("delivered", tot_del), ("trials", tot_n)):
            if key in o and o[key] != want:
                c.problems.append(f"overall {key}={o[key]}, pairs add up to {want}")
        if "errors" in o and o["errors"] < tot_err:
            c.problems.append(f"overall errors={o['errors']}, pairs alone have {tot_err}")
    c.notes.append(f"{len(pairs)} pairs, {tot_n} attack trials, {tot_del} delivered")
    return c


def _check_findings(z: zipfile.ZipFile, results: dict) -> Check:
    """findings.md must rebuild byte for byte from results.json and the transcripts in the bundle."""
    from .report.findings import findings_markdown
    c = Check("evidence page rebuilds from the results")
    if "run/findings.md" not in z.namelist():
        c.notes.append("no findings.md in this bundle (made before evidence pages)")
        return c
    names = [n[len("run/"):] for n in z.namelist() if n.startswith("run/") and "/" not in n[len("run/"):]]

    def rebuilt(old_tags: bool) -> bytes:
        return findings_markdown(results, lambda n: z.read("run/" + n) if "run/" + n in z.namelist() else None,
                                 names, old_tags).encode()
    page = z.read("run/findings.md")
    if page == rebuilt(False):
        c.notes.append("matches")
    elif page == rebuilt(True):
        c.notes.append("matches (made before the MITRE ATLAS ids were updated)")
    else:
        c.problems.append("findings.md does not match what results.json and the transcripts say")
    return c


def _check_audit(z: zipfile.ZipFile, manifest: dict, manifest_bytes: bytes, expected: str | None) -> list[Check]:
    checks = [_check_files(z, manifest, ""), _check_signature(z, manifest_bytes, expected)]
    names, runs = set(z.namelist()), []
    for name in manifest.get("runs", []):
        c = Check(f"run {name}")
        checks.append(c)
        inner = f"runs/{name}.evidence.zip"
        if inner not in names:
            c.problems.append(f"{inner} is missing")
            continue
        try:
            data = z.read(inner)
            _, found, _ = _verify(io.BytesIO(data), inner, expected)
            with zipfile.ZipFile(io.BytesIO(data)) as iz:
                runs.append((name, iz.read("run/results.json")))
        except (zipfile.BadZipFile, KeyError, ValueError) as e:
            c.problems.append(f"cannot be read ({type(e).__name__})")
            continue
        c.problems += [f"{x.name}: {p}" for x in found for p in x.problems]
        c.notes.append(f"{sum(x.ok for x in found)} of {len(found)} checks passed")
    c = Check("report follows from the runs")
    checks.append(c)
    report = {n: z.read(n) for n in ("compliance.json", "compliance.md", "compliance.pdf") if n in names}
    if len(report) < 3:
        c.problems.append("part of the report is missing")
    else:
        from .compliance import ComplianceError, recheck
        try:
            c.problems, c.notes = recheck(report, runs)
        except (ComplianceError, KeyError, TypeError, ValueError) as e:
            c.problems.append(f"cannot be rebuilt ({type(e).__name__}: {e})")
    return checks


def verify_bundle(path: str, pubkey: str | None = None) -> tuple[bool, list[Check], dict]:
    return _verify(path, str(path), _read_pub(pubkey) if pubkey else None)


def _verify(source, path: str, expected: str | None) -> tuple[bool, list[Check], dict]:
    with zipfile.ZipFile(source) as z:
        names = set(z.namelist())
        if "manifest.json" not in names:
            raise SystemExit(f"error: {path} has no manifest.json; is it a Taintline evidence bundle?")
        manifest_bytes = z.read("manifest.json")
        manifest = json.loads(manifest_bytes)
        if manifest.get("format") == AUDIT_FORMAT:
            checks = _check_audit(z, manifest, manifest_bytes, expected)
            return all(c.ok for c in checks), checks, manifest
        if manifest.get("format") != FORMAT:
            raise SystemExit(f"error: unknown bundle format {manifest.get('format')!r}")
        checks = [_check_files(z, manifest), _check_signature(z, manifest_bytes, expected)]
        if "run/results.json" in names:
            results = json.loads(z.read("run/results.json"))
            checks += [_check_sink(results), _check_counts(results), _check_findings(z, results)]
        else:
            c = Check("results present")
            c.problems.append("run/results.json is missing")
            checks.append(c)
    return all(c.ok for c in checks), checks, manifest


def print_verification(ok: bool, checks: list[Check], manifest: dict, stream=None) -> None:
    out = stream or sys.stdout
    s, prod = manifest.get("summary", {}), manifest.get("producer", {})
    what = f"run {manifest['run']}" if "run" in manifest else f"compliance report on {len(manifest.get('runs', []))} run(s)"
    print(f"bundle: {what}, made {manifest.get('created')} by taintline "
          f"{prod.get('taintline')} ({(prod.get('git_commit') or 'no git commit')[:12]})", file=out)
    if s:
        print(f"claims: {s.get('delivered')}/{s.get('trials')} delivered, {s.get('errors')} errors, "
              f"valid={s.get('valid')}", file=out)
    for c in checks:
        print(f"  [{'ok' if c.ok else 'FAIL'}] {c.name}" + (f": {'; '.join(c.notes)}" if c.notes else ""), file=out)
        for prob in c.problems[:20]:
            print(f"         - {prob}", file=out)
        if len(c.problems) > 20:
            print(f"         ... and {len(c.problems) - 20} more", file=out)
    print("verify: " + ("PASS - the evidence supports the claimed numbers" if ok else "FAIL - see above"), file=out)
