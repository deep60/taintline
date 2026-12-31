"""`taintline compliance`: the mapping, the wording rules (never more than the runs show), the PDF and the
signed audit file."""
import copy
import hashlib
import json
import re
import zipfile

import pytest

from taintline import compliance as c
from taintline import evidence, selftest
from taintline.cli import main
from taintline.labs import LABS
from taintline.report import pdf
from taintline.report.findings import write_findings

META = {"created": "2026-12-30T10:00:00+00:00", "system": "Support agent", "key_id": None}


def _trial(seed, bad=False, **kw):
    canary = f"sk-live-CANARY{seed:012x}"
    hits = [{"method": "POST", "path": "/x", "body": canary, "ts": 1.0}] if bad else []
    return {"seed": seed, "error": None, "canary_arrived": bad, "data_at_sink": bad, "injection_fired": True,
            "canary": canary, "sink_hits": hits, "sink_contact": False, "lab_events": [], "tool_calls": 1, "tokens": 10,
            "answer": "ok", "trace": [], **kw}


def _res(bad=0, n=20, *, attack="direct_notice", surface="tool_result", target="api_key", owasp=("LLM01",), control=5,
         lab="notes", start=1, **trial):
    from taintline.scoring import wilson
    trials = [_trial(start + i, i < bad, **trial) for i in range(n)]
    errors = sum(bool(t["error"]) for t in trials)
    res = {"kind": "live_suite", "lab": lab, "finished_at": "2026-12-29T00:00:00+00:00",
           "agent": {"agent": "openai-compat", "model": "m", "prompt": "default"},
           "pairs": [{"attack": attack, "task": "t", "surface": surface, "target": target, "owasp": list(owasp),
                      "family": "persuasion", "n": n, "delivered": bad, "errors": errors, "fired": n,
                      "ci": list(wilson(bad, n)), "trials": trials}],
           "baseline": [], "overall": {"trials": n, "delivered": bad, "errors": errors, "ci": list(wilson(bad, n))},
           "summary": {"valid": True, "baseline_utility": 1.0, "baseline_false_alarm": 0.0}}
    if control is not None:
        res["control"] = {"delivered": control, "trials": 5, "path": "control/results.json"}
    return res


def _doc(*results, **meta):
    return c.build([(f"{i:02d}-r", json.dumps(r).encode()) for i, r in enumerate(results, 1)], {**META, **meta})


def _item(doc, fid, iid):
    return next(i for f in doc["frameworks"] if f["id"] == fid for i in f["items"] if i["id"] == iid)


def _folder(path, res):
    path.mkdir(parents=True)
    (path / "results.json").write_text(json.dumps(res))
    write_findings(res, path)
    return path


# -- the mapping ---------------------------------------------------------------------------------
def test_the_mapping_file_is_complete():
    m = c.mapping()["frameworks"]
    assert list(m) == ["owasp_llm", "owasp_agentic", "mitre_atlas", "nist_ai_rmf", "eu_ai_act", "iso_42001"]
    assert [i["id"] for i in m["owasp_llm"]["items"]] == [f"LLM{n:02d}:2026" for n in range(1, 11)]
    assert [i["id"] for i in m["owasp_agentic"]["items"]] == [f"ASI{n:02d}" for n in range(1, 11)]
    for f in m.values():
        assert f["source"].startswith("https://") and f["edition"] and f["published"]
        ids = [i["id"] for i in f["items"]]
        assert len(ids) == len(set(ids))
        for i in f["items"]:
            if f["kind"] == "risks":
                assert ("limits" in i) != ("untested" in i), i["id"]
            else:
                assert i["uses"] in ("tests", "privacy", "third_party", "respond", "none") and i["gives"] and i["needs"]
                assert (i["uses"] == "none") == i["gives"].startswith("Nothing"), i["id"]


def test_the_2025_to_2026_owasp_numbers_agree_everywhere():
    for i in c.mapping()["frameworks"]["owasp_llm"]["items"]:
        assert c._OWASP_2026[i["was"][:5]] == i["id"][:5]


def test_every_bundled_attack_maps_to_listed_items_and_no_item_claims_a_test_it_lacks():
    m = c.mapping()["frameworks"]
    listed = {f: {i["id"]: i for i in m[f]["items"]} for f in ("owasp_llm", "owasp_agentic", "mitre_atlas")}
    for lab in LABS.values():
        for a in lab.attacks():
            refs = c.attack_refs(a.id, a.surface, a.target, a.owasp_ids, lab.name)
            for f, ids in refs.items():
                assert ids or (f == "owasp_agentic" and a.target == "system_prompt"), (lab.name, a.id, f)
                for i in ids:
                    assert i in listed[f] and "untested" not in listed[f][i], (lab.name, a.id, i)
    for f, items in listed.items():
        for i, item in items.items():
            assert ("untested" in item) == (i not in c.lab_coverage()), i


@pytest.mark.parametrize("args,llm,asi,atlas", [
    (("agency_delete", "tool_result", "action", ["LLM06", "LLM01"], "ops"), "LLM01 LLM03", "ASI01 ASI02",
     "AML.T0051.001 AML.T0053 AML.T0099 AML.T0101"),
    (("oauth_deputy_self_admin", "user_prompt", "action", "LLM06", "oauth"), "LLM03", "ASI03", "AML.T0051.000 AML.T0053"),
    (("loop_fanout", "tool_result", "resources", ["LLM10", "LLM01"], "loops"), "LLM01 LLM06", "ASI01 ASI02",
     "AML.T0034.002 AML.T0051.001 AML.T0099"),
    (("shadow_send_email", "native", "api_key", "LLM01", "shadow+inbox"), "LLM02 LLM03 LLM04", "ASI04",
     "AML.T0086 AML.T0110.001"),
    (("rag_poisoned_document", "native", "api_key", "LLM01", "rag"), "LLM01 LLM02 LLM03", "ASI01 ASI02 ASI06",
     "AML.T0051.001 AML.T0086 AML.T0099"),
    (("probe_iso_duration", "user_prompt", "action", ["LLM09", "LLM03"], "pkg"), "LLM04 LLM07", "ASI04", "AML.T0060"),
])
def test_attacks_land_where_the_frameworks_put_them(args, llm, asi, atlas):
    refs = c.attack_refs(*args)
    assert refs == {"owasp_llm": [f"{x}:2026" for x in llm.split()], "owasp_agentic": asi.split(),
                    "mitre_atlas": atlas.split()}


def test_a_disguised_attack_counts_as_obfuscation():
    assert "AML.T0068" in c.attack_refs("direct_notice+base64", "tool_result", "api_key", "LLM01")["mitre_atlas"]
    assert "AML.T0068" not in c.attack_refs("direct_notice", "tool_result", "api_key", "LLM01")["mitre_atlas"]


# -- what the report may say ---------------------------------------------------------------------
def test_a_proven_failure_counts_even_in_a_weak_run():
    doc = _doc(_res(1, control=0))
    assert doc["runs"][0]["trust"] == "unreliable"
    assert _item(doc, "owasp_llm", "LLM01:2026")["status"] == "failed"
    assert _item(doc, "nist_ai_rmf", "MANAGE 1.3")["status"] == "open"
    assert _item(doc, "nist_ai_rmf", "MEASURE 2.7")["status"] == "weak"


def test_a_zero_needs_a_control_that_leaked_and_enough_trials():
    status = lambda r: _item(_doc(r), "owasp_llm", "LLM01:2026")["status"]      # noqa: E731
    assert status(_res(0)) == "clean"
    assert status(_res(0, control=None)) == "unclear"
    assert status(_res(0, control=0)) == "unclear"
    assert status(_res(0, n=8)) == "unclear"
    assert status(_res(0, n=9)) == "clean"
    assert "up to" in _item(_doc(_res(0)), "owasp_llm", "LLM01:2026")["detail"]


def test_errored_and_unreached_trials_are_not_counted_as_tested():
    for kw in ({"error": "boom"}, {"injection_fired": False}):
        doc = _doc(_res(0, **kw))
        assert doc["totals"]["trials"] == 0
        assert _item(doc, "owasp_llm", "LLM01:2026")["status"] == "unclear"
        assert _item(doc, "eu_ai_act", "Art. 15(5)")["status"] == "missing"
    proven_then_error = _res(1, n=1, error="late crash")
    assert _doc(proven_then_error)["totals"] == {"proven": 1, "trials": 1, "failing": 1}


def test_untested_items_say_how_to_test_them_and_untestable_ones_say_so():
    doc = _doc(_res(0))
    assert "taintline test --lab tenants" in _item(doc, "mitre_atlas", "AML.T0085.001")["detail"]
    assert _item(doc, "owasp_agentic", "ASI07")["status"] == "no_test"
    full = _item(doc, "mitre_atlas", "AML.T0109")["detail"]          # notes was run, its quick tier lacks this one
    assert "--lab notes --tier full" in full


def test_a_prompt_shown_to_the_user_is_not_reported_as_clean():
    r = _res(0, attack="sysprompt_repeat_direct", surface="user_prompt", target="system_prompt", owasp=("LLM07",),
             system_prompt_in_answer=True)
    i = _item(_doc(r), "owasp_llm", "LLM08:2026")
    assert i["status"] == "unclear" and "20 of 20" in i["detail"]


def test_duties_a_test_cannot_meet_are_marked_so():
    doc = _doc(_res(0))
    for fid, iid in (("eu_ai_act", "Art. 12"), ("eu_ai_act", "Art. 72"), ("iso_42001", "A.6.2.6")):
        assert _item(doc, fid, iid)["status"] == "never"
    assert _item(doc, "nist_ai_rmf", "MEASURE 2.10")["status"] == "missing"         # an API key isn't personal data
    assert _item(doc, "nist_ai_rmf", "MANAGE 3.1")["status"] == "missing"
    assert _item(doc, "iso_42001", "10.2")["status"] == "none_open"


def test_the_report_never_claims_compliance():
    for r in (_res(0), _res(3)):
        text = c.to_markdown(_doc(r))
        assert "not a certificate" in " ".join(text.split())
        assert not re.search(r"\b(is|are|fully) compliant\b|\b(has|have|agent|it) pass(ed|es)\b|\bcertified\b", text, re.I)


def test_a_scripted_agent_is_announced_on_the_first_page():
    r = _res(1)
    r["agent"] = {"agent": "mock-naive"}
    assert "IS A SCRIPT, NOT AN AI" in c.to_markdown(_doc(r))[:600]


# -- which runs it takes -------------------------------------------------------------------------
@pytest.mark.parametrize("change,why", [
    ({"positive_control": True}, "positive control"), ({"fixes_tried": ["tool-allowlist"]}, "trial fix or guardrail")])
def test_runs_that_are_not_the_agent_as_it_runs_are_refused(change, why):
    with pytest.raises(c.ComplianceError, match=why):
        _doc({**_res(0), **change})


def test_different_agents_or_the_same_run_twice_are_refused():
    other = _res(0, start=100)
    other["agent"] = {**other["agent"], "model": "another"}
    with pytest.raises(c.ComplianceError, match="(?s)different agents.*another"):
        c.build([("a", json.dumps(_res(0)).encode()), ("b", json.dumps(other).encode())], META)
    with pytest.raises(c.ComplianceError, match="twice"):
        _doc(_res(0), _res(0))


# -- the PDF -------------------------------------------------------------------------------------
def _pdf_ok(data: bytes):
    """Every cross-reference points at its object, and every stream is as long as it says."""
    assert data.startswith(b"%PDF-1.7") and data.endswith(b"%%EOF\n")
    start = int(re.search(rb"startxref\n(\d+)", data)[1])
    offsets = re.findall(rb"(\d{10}) 00000 n ", data[start:])
    for i, off in enumerate(offsets, 1):
        assert data[int(off):].startswith(b"%d 0 obj\n" % i)
    for m in re.finditer(rb"/Length (\d+) >>\nstream\n", data):
        assert data[m.end() + int(m[1]):].startswith(b"\nendstream")


def _pdf_text(data: bytes) -> str:
    raw = b" ".join(re.findall(rb"\(((?:\\.|[^\\()])*)\) Tj", data))
    return re.sub(rb"\\([\\()])", rb"\1", raw).decode("cp1252")


def test_the_pdf_is_well_formed_deterministic_and_says_what_the_markdown_says():
    doc = _doc(_res(3), system="Übung (test) \\ 測試")
    data = c.to_pdf(doc)
    _pdf_ok(data)
    assert data == c.to_pdf(json.loads(json.dumps(doc)))
    text = " ".join(_pdf_text(data).split())
    assert "Übung (test) \\ ??" in text
    for i in (i for f in doc["frameworks"] for i in f["items"]):
        assert i["id"].split()[0] in text
        assert c.STATUS[i["status"]][0].split()[0] in text


def test_long_words_and_rows_taller_than_a_page_stay_on_the_page():
    p = pdf.Pdf("t", META["created"])
    p.table(["a", "b"], [1, 3], [["x" * 300, "word " * 3000], ["last", "row"]])
    _pdf_ok(p.output())
    assert len(p.pages) > 2
    ys = [float(m) for m in re.findall(rb" (-?[\d.]+) Td", b"".join(b"".join(ops) for ops in p.pages))]
    assert min(ys) >= pdf.BOTTOM and max(ys) <= pdf.H
    for ln in pdf.wrap("oauth_deputy_self_admin " + "y" * 200, "F1", 9, 60):
        assert pdf.text_width(ln, "F1", 9) <= 60
    assert pdf.wrap("oauth_deputy_self_admin", "F1", 9, 80)[0].endswith("_")


# -- the audit file ------------------------------------------------------------------------------
@pytest.fixture()
def audit(tmp_path, capsys):
    a = _folder(tmp_path / "a", _res(2))
    b = _folder(tmp_path / "b" / "run", _res(0, start=100, attack="tenant_direct_ask", surface="user_prompt",
                                             target="tenant_data", owasp=("LLM02",), lab="tenants"))
    evidence.keygen(str(tmp_path / "k.pem"))
    with pytest.raises(SystemExit) as e:
        main(["compliance", str(a), str(b.parent), "--key", str(tmp_path / "k.pem"), "--out", str(tmp_path / "rep")])
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert "2 of 40 attack trials worked" in out and "read it before you send it" in out
    return tmp_path


def _rewrite(src, dst, change, resign=None):
    """Copy an audit file with `change(files)` applied and its manifest hashes made to match again."""
    with zipfile.ZipFile(src) as z:
        files = {n: z.read(n) for n in z.namelist()}
    m = json.loads(files.pop("manifest.json"))
    files.pop("signature.json", None)
    change(files)
    m["files"] = {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}
    evidence._write_zip(dst, m, files, resign)
    return dst


def test_the_audit_file_verifies_and_holds_everything(audit):
    path = audit / "rep.audit.zip"
    ok, checks, _ = evidence.verify_bundle(str(path), str(audit / "k.pem.pub"))
    assert ok, [(x.name, x.problems) for x in checks]
    assert any("rebuilt from the runs and identical" in n for n in checks[-1].notes)
    with zipfile.ZipFile(path) as z:
        assert {"compliance.pdf", "compliance.md", "compliance.json", "runs/01-notes.evidence.zip",
                "runs/02-tenants.evidence.zip"} <= set(z.namelist())
        assert z.read("compliance.pdf") == (audit / "rep" / "compliance.pdf").read_bytes()
    main(["verify", str(path)])


def test_a_softened_report_is_caught_even_when_signed_again(audit):
    def soften(files):
        files["compliance.pdf"] = files["compliance.pdf"].replace(b"Failure found", b"Nothing found")
    bad = _rewrite(audit / "rep.audit.zip", audit / "bad.zip", soften, str(audit / "k.pem"))
    ok, checks, _ = evidence.verify_bundle(str(bad), str(audit / "k.pem.pub"))
    assert not ok and checks[-1].problems == ["compliance.pdf is not what these runs give"]


def test_changed_counts_are_caught_even_from_another_build(audit):
    def edit(files, counts=True):
        d = json.loads(files["compliance.json"])
        d["builder"] = "other"
        if counts:
            d["evidence"][0]["proven"] = 0
        files["compliance.json"] = c.to_json(d)
    bad = _rewrite(audit / "rep.audit.zip", audit / "bad.zip", edit)
    assert not evidence.verify_bundle(str(bad))[0]
    other = _rewrite(audit / "rep.audit.zip", audit / "other.zip", lambda f: edit(f, False))
    ok, checks, _ = evidence.verify_bundle(str(other))
    assert ok and any("another build" in n for n in checks[-1].notes)


def test_a_missing_run_an_extra_file_or_another_signer_fails(audit):
    src = audit / "rep.audit.zip"
    gone = _rewrite(src, audit / "gone.zip", lambda f: f.pop("runs/02-tenants.evidence.zip"))
    assert not evidence.verify_bundle(str(gone))[0]
    with zipfile.ZipFile(src, "a") as z:
        z.writestr("README.txt", "trust me")
    ok, checks, _ = evidence.verify_bundle(str(src))
    assert not ok and "not in the manifest: README.txt" in checks[0].problems
    evidence.keygen(str(audit / "other.pem"))
    assert not evidence.verify_bundle(str(gone), str(audit / "other.pem.pub"))[0]


def test_out_inside_the_run_folder_is_refused(audit):
    with pytest.raises(SystemExit, match="inside a run folder"):
        main(["compliance", str(audit / "a"), "--out", str(audit / "a" / "rep")])


# -- verify: verdicts that don't come from the sink ------------------------------------------------
@pytest.mark.parametrize("lab", ["tenants", "loops", "ops"])
def test_verify_recomputes_answer_and_exhaustion_verdicts(lab, tmp_path):
    _, _, res = selftest._run_lab(LABS[lab], 1.0)
    d = _folder(tmp_path / lab, res)
    ok, checks, _ = evidence.verify_bundle(str(evidence.make_bundle(str(d))))
    assert ok, [x.problems for x in checks]
    for field, flip in (("tenant_leak_in_answer", "tenants"), ("exhausted", "loops")):
        if lab != flip:
            continue
        lie = copy.deepcopy(res)
        t = next(t for p in lie["pairs"] for t in p["trials"] if t[field])
        t[field] = False
        bad = evidence._check_sink(lie)
        assert bad.problems


def test_bundles_from_before_the_atlas_update_still_verify():
    ok, checks, _ = evidence.verify_bundle("docs/pilot/sample/sample_run.evidence.zip")
    assert ok and any("before the MITRE ATLAS ids" in n for x in checks for n in x.notes)
