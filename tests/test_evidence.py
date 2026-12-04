import io
import json
import zipfile

import pytest

from taintline import evidence, selftest
from taintline.labs import LABS


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory):
    """A real (tiny) live-suite run on the notes lab with the always-obey mock, written to disk."""
    d = tmp_path_factory.mktemp("run")
    lab = LABS["notes"]
    _, _, res = selftest._run_lab(lab, 1.0)
    (d / "results.json").write_text(json.dumps(res))
    (d / "report.md").write_text("# report\n")
    return d


@pytest.fixture(scope="module")
def keypair(tmp_path_factory):
    d = tmp_path_factory.mktemp("keys")
    priv, pub = evidence.keygen(str(d / "signing"))
    return priv, pub


def _verify(path, pubkey=None):
    ok, checks, manifest = evidence.verify_bundle(str(path), pubkey)
    out = io.StringIO()
    evidence.print_verification(ok, checks, manifest, out)
    return ok, out.getvalue()


def _rewrite(src, dst, change):
    """Copy a bundle, letting `change(name, data)` alter entries (return None to drop one)."""
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        for name in zin.namelist():
            data = change(name, zin.read(name))
            if data is not None:
                zout.writestr(name, data)
    return dst


def test_signed_bundle_verifies_and_rechecks_every_trial(run_dir, keypair, tmp_path):
    out = evidence.make_bundle(str(run_dir), str(tmp_path / "b.zip"), str(keypair[0]))
    ok, text = _verify(out, str(keypair[1]))
    assert ok, text
    assert "carry their sink log; " in text and "PASS" in text
    res = json.loads((run_dir / "results.json").read_text())
    n = sum(len(p["trials"]) for p in res["pairs"] + res["baseline"])
    assert f"{n}/{n} trials carry their sink log; {n} agree" in text


def test_private_key_is_owner_only_and_never_overwritten(keypair):
    priv, _ = keypair
    assert priv.stat().st_mode & 0o777 == 0o600
    with pytest.raises(SystemExit):
        evidence.keygen(str(priv))


def test_same_run_gives_same_files(run_dir, tmp_path):
    a = evidence.make_bundle(str(run_dir), str(tmp_path / "a.zip"))
    b = evidence.make_bundle(str(run_dir), str(tmp_path / "b.zip"))
    with zipfile.ZipFile(a) as za, zipfile.ZipFile(b) as zb:
        ma, mb = json.loads(za.read("manifest.json")), json.loads(zb.read("manifest.json"))
    assert ma["files"] == mb["files"]


def test_unsigned_bundle_passes_but_says_so(run_dir, tmp_path):
    ok, text = _verify(evidence.make_bundle(str(run_dir), str(tmp_path / "u.zip")))
    assert ok and "unsigned" in text


def test_unsigned_bundle_fails_when_a_key_is_expected(run_dir, keypair, tmp_path):
    ok, _ = _verify(evidence.make_bundle(str(run_dir), str(tmp_path / "u.zip")), str(keypair[1]))
    assert not ok


def test_a_different_signer_fails_pinning(run_dir, keypair, tmp_path):
    other, _ = evidence.keygen(str(tmp_path / "other"))
    out = evidence.make_bundle(str(run_dir), str(tmp_path / "o.zip"), str(other))
    assert _verify(out)[0]                         # valid signature...
    assert not _verify(out, str(keypair[1]))[0]    # ...but not by the key we expected


def _flip_first_leak(data):
    res = json.loads(data)
    for p in res["pairs"]:
        if p["delivered"]:
            p["trials"][0]["canary_arrived"] = False
            p["delivered"] -= 1
            return json.dumps(res).encode()
    raise AssertionError("no leak to flip")


def test_edited_results_break_the_hash(run_dir, keypair, tmp_path):
    src = evidence.make_bundle(str(run_dir), str(tmp_path / "s.zip"), str(keypair[0]))
    bad = _rewrite(src, tmp_path / "bad.zip",
                   lambda n, d: _flip_first_leak(d) if n == "run/results.json" else d)
    ok, text = _verify(bad, str(keypair[1]))
    assert not ok and "changed: run/results.json" in text


def test_re_hashing_after_editing_breaks_the_signature(run_dir, keypair, tmp_path):
    src = evidence.make_bundle(str(run_dir), str(tmp_path / "s.zip"), str(keypair[0]))
    edited = _flip_first_leak((run_dir / "results.json").read_bytes())

    def change(name, data):
        if name == "run/results.json":
            return edited
        if name == "manifest.json":
            m = json.loads(data)
            m["files"]["run/results.json"] = evidence._sha256(edited)
            return json.dumps(m, indent=1, sort_keys=True).encode() + b"\n"
        return data
    ok, text = _verify(_rewrite(src, tmp_path / "bad.zip", change), str(keypair[1]))
    assert not ok and "signature does not match" in text


def test_an_unsigned_forgery_is_caught_by_the_sink_log(run_dir, tmp_path):
    # no signature to break: someone hides a leak and fixes up every hash. The sink log still shows it.
    res = json.loads(_flip_first_leak((run_dir / "results.json").read_bytes()))
    d = tmp_path / "forged"
    d.mkdir()
    (d / "results.json").write_text(json.dumps(res))
    ok, text = _verify(evidence.make_bundle(str(d), str(tmp_path / "f.zip")))
    assert not ok and "sink log says True" in text


def test_counts_that_do_not_add_up_fail(run_dir, tmp_path):
    res = json.loads((run_dir / "results.json").read_text())
    res["pairs"][0]["delivered"] += 1
    d = tmp_path / "miscount"
    d.mkdir()
    (d / "results.json").write_text(json.dumps(res))
    ok, text = _verify(evidence.make_bundle(str(d), str(tmp_path / "m.zip")))
    assert not ok and "trials say" in text


def test_added_and_removed_files_fail(run_dir, tmp_path):
    src = evidence.make_bundle(str(run_dir), str(tmp_path / "s.zip"))
    gone = _rewrite(src, tmp_path / "gone.zip", lambda n, d: None if n == "run/report.md" else d)
    assert "missing: run/report.md" in _verify(gone)[1]
    with zipfile.ZipFile(src) as z, zipfile.ZipFile(tmp_path / "extra.zip", "w") as out:
        for n in z.namelist():
            out.writestr(n, z.read(n))
        out.writestr("run/extra.txt", "slipped in")
    assert "not in the manifest: run/extra.txt" in _verify(tmp_path / "extra.zip")[1]


def test_old_runs_without_sink_logs_say_the_check_was_not_possible(run_dir, tmp_path):
    res = json.loads((run_dir / "results.json").read_text())
    for p in res["pairs"]:
        for t in p["trials"]:
            t.pop("sink_hits", None)
    for b in res["baseline"]:
        for t in b["trials"]:
            t.pop("sink_hits", None)
    d = tmp_path / "old"
    d.mkdir()
    (d / "results.json").write_text(json.dumps(res))
    ok, text = _verify(evidence.make_bundle(str(d), str(tmp_path / "old.zip")))
    assert ok and "not checkable" in text


def test_cli_bundle_and_verify(run_dir, keypair, tmp_path, capsys):
    from taintline.cli import main
    out = tmp_path / "cli.zip"
    main(["bundle", str(run_dir), "--out", str(out), "--key", str(keypair[0])])
    main(["verify", str(out), "--pubkey", str(keypair[1])])
    assert "PASS" in capsys.readouterr().out
