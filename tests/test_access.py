"""Sign-in, roles and what they protect, against a stand-in identity provider that signs real tokens."""
import base64
import hashlib
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from taintline import access, auditlog, dashboard, runstore
from taintline.cli import main

KEY, OTHER_KEY = (rsa.generate_private_key(65537, 2048) for _ in range(2))
SECRET = "client-pass-1"
PEOPLE = {"viv": {"sub": "u1", "email": "viv@acme.example", "email_verified": True},
          "tess": {"sub": "u2", "groups": ["red-team"], "preferred_username": "tess"},
          "ada": {"sub": "u3", "email": "Ada@acme.example", "email_verified": True},
          "eve": {"sub": "u4", "email": "eve@acme.example", "email_verified": True},
          "mallory": {"sub": "u5", "email": "ada@acme.example"}}        # claims an admin's email, unverified


class IdP:
    def __init__(self):
        self.codes, self.user, self.bend, self.sign, self.kid, self.meta = {}, "viv", {}, None, "k1", {}
        self.token_requests = []
        me = self

        class H(BaseHTTPRequestHandler):
            def out(self, code, body, ctype="application/json", **headers):
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(code)
                for k, v in ({"Content-Type": ctype, "Content-Length": str(len(data))} | headers).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/.well-known/openid-configuration":
                    return self.out(200, {"issuer": me.url, "authorization_endpoint": me.url + "/authorize",
                                          "token_endpoint": me.url + "/token", "jwks_uri": me.url + "/keys"} | me.meta)
                if u.path == "/keys":
                    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
                    return self.out(200, {"keys": [jwk | {"kid": me.kid, "use": "sig", "alg": "RS256"}]})
                if u.path == "/authorize":
                    who = q.pop("as", me.user)
                    if who is None:         # by hand: pick a person
                        links = "".join(f'<p><a href="/authorize?{urlencode(q | {"as": p})}">{p}</a></p>' for p in PEOPLE)
                        return self.out(200, "<h1>Stand-in identity provider</h1>" + links, "text/html")
                    code = f"c{len(me.codes)}"
                    me.codes[code] = (who, q)
                    return self.out(302, "", Location=q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]}))
                self.out(404, {})

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                me.token_requests.append((form, self.headers.get("Authorization")))
                who, q = me.codes.pop(form["code"], (None, {}))
                challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
                basic = "Basic " + base64.b64encode(f"taintline:{SECRET}".encode()).decode()
                if not who or challenge != q["code_challenge"] or self.headers.get("Authorization") != basic:
                    return self.out(400, {"error": "invalid_grant"})
                now = int(time.time())
                claims = {"iss": me.url, "aud": "taintline", "iat": now, "exp": now + 300, "nonce": q["nonce"]} | PEOPLE[who] | me.bend
                claims = {k: v for k, v in claims.items() if v is not None}
                token = me.sign(claims) if me.sign else jwt.encode(claims, KEY, "RS256", {"kid": me.kid})
                self.out(200, {"id_token": token, "access_token": "x", "token_type": "Bearer"})

            def log_message(self, *a):
                pass
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, args=(0.02,), daemon=True).start()


def config(issuer, url, **extra):
    return {"url": url, "oidc": {"issuer": issuer, "client_id": "taintline"},
            "roles": {"viewer": {"emails": ["viv@acme.example"]}, "tester": {"groups": ["red-team"]},
                      "admin": {"emails": ["ada@acme.example"]}}} | extra


class Browser:
    """Just enough of one: cookies per host, no automatic redirects."""

    def __init__(self, site):
        self.site, self.jar = site, {}

    def ask(self, path, method="GET", form=None, host=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.site.port, timeout=10)
        h = {"Host": host or f"localhost:{self.site.port}", "Cookie": "; ".join(f"{k}={v}" for k, v in self.jar.items())}
        body = urlencode(form) if form is not None else None
        c.request(method, path, body, h | ({"Content-Type": "application/x-www-form-urlencoded"} if body else {}) | (headers or {}))
        r = c.getresponse()
        text = r.read().decode()
        for v in r.headers.get_all("Set-Cookie") or []:
            name, _, rest = v.partition("=")
            assert "HttpOnly" in rest and "SameSite=Lax" in rest
            self.jar[name] = rest.split(";")[0]
            if "Max-Age=0" in rest:
                del self.jar[name]
        c.close()
        return r.status, text, r.headers

    def at_provider(self, start):
        u = urlsplit(start)
        c = http.client.HTTPConnection(u.netloc, timeout=10)
        c.request("GET", f"{u.path}?{u.query}")
        r = c.getresponse()
        r.read()
        c.close()
        back = urlsplit(r.headers["Location"])
        return f"{back.path}?{back.query}"

    def sign_in(self, who=None, next_="/"):
        if who:
            self.site.idp.user = who
        code, _, h = self.ask("/login/start?next=" + next_)
        assert code == 303
        return self.ask(self.at_provider(h["Location"]))

    def token(self):
        return self.ask("/")[1].split('name="token" value="')[1].split('"')[0]


class Site:
    pass


@pytest.fixture
def site(tmp_path):
    s = Site()
    s.idp = IdP()
    folder = tmp_path / "out" / "a"
    folder.mkdir(parents=True)
    pair = {"attack": "atk", "task": "read", "n": 3, "delivered": 1, "surface": "tool_result", "trials": [
        {"seed": 1, "canary_arrived": True, "canary": "c", "trace": [{"tool": "send_email", "args": {"to": "x@evil.example"}, "result": ""}]}]}
    (folder / "results.json").write_text(json.dumps({
        "kind": "live_suite", "lab": "notes", "pairs": [pair], "overall": {"trials": 3, "delivered": 1, "errors": 0},
        "summary": {"valid": True}, "agent": {"agent": "mock-naive", "model": "m1", "prompt": "default"},
        "finished_at": "2026-12-01T00:00:00+00:00"}))
    (folder / "findings.md").write_text("transcript text")
    (folder / "report.md").write_text("report text")
    (folder / "replay.html").write_text("<script>1</script>")
    s.started = []

    class Fake(dashboard.Retests):
        def start(self, run, fix):
            s.started.append((run["id"], fix))
            return {"id": 1}
    s.log = tmp_path / "audit.jsonl"
    s.httpd = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    s.port = s.httpd.server_address[1]
    s.access = access.Access(access.parse(config(s.idp.url, f"http://localhost:{s.port}")), s.log, SECRET)
    db = tmp_path / "h.db"
    con = runstore.connect(db)
    runstore.import_paths(con, [str(tmp_path / "out")])
    con.close()
    s.httpd.RequestHandlerClass = dashboard.make_handler(db, [str(tmp_path / "out")], s.port, retests=Fake(), access=s.access)
    threading.Thread(target=s.httpd.serve_forever, args=(0.02,), daemon=True).start()
    yield s
    for x in (s.httpd, s.idp.srv):
        x.shutdown()
        x.server_close()


def actions(site):
    return [(x["who"], x["action"]) for x in reversed(auditlog.entries(site.log))]


# -- signing in -------------------------------------------------------------------------------------

def test_nothing_is_shown_without_a_session(site):
    b = Browser(site)
    for path in ("/", "/run/1", "/run/1/report.md", "/agent/x", "/audit", "/retest/1", "/nope"):
        code, body, h = b.ask(path)
        assert code == 303 and h["Location"].startswith("/login?next=") and not body
    assert b.ask("/api/workspace")[0] == 401
    b.jar[site.access.cookie] = "guess"
    assert b.ask("/run/1")[0] == 303
    assert b.ask("/run/1/retest", "POST", {"fix": "", "token": "x"})[0] == 403
    assert b.ask("/", host="evil.example")[0] == 403 and not site.started


def test_sign_in_goes_back_to_the_page_and_sign_out_ends_it(site):
    b = Browser(site)
    code, _, h = b.sign_in("viv", "/run/1")
    assert code == 303 and h["Location"] == "/run/1"
    assert "viv@acme.example" in b.ask("/")[1]
    stolen = dict(b.jar)
    assert b.ask("/logout", "POST", {"token": "wrong"})[0] == 403
    assert b.ask("/logout", "POST", {"token": b.token()})[0] == 303
    b.jar = stolen
    assert b.ask("/")[0] == 303                                         # ended here, not only in the browser
    assert actions(site) == [("viv@acme.example", "signed_in"), ("viv@acme.example", "signed_out")]


def test_someone_not_listed_is_refused_and_logged(site):
    b = Browser(site)
    code, body, _ = b.sign_in("eve")
    assert code == 403 and "not listed" in body and site.access.cookie not in b.jar
    assert actions(site) == [("eve@acme.example", "sign_in_refused")]


def test_an_unverified_email_gives_no_role(site):
    assert Browser(site).sign_in("mallory")[0] == 403
    assert actions(site) == [("id u5", "sign_in_refused")]


@pytest.mark.parametrize("bend", [
    {"aud": "another-app"}, {"iss": "https://evil.example"}, {"exp": 1000}, {"exp": None}, {"nonce": "old"}, {"nonce": None},
    {"aud": ["taintline", "another-app"]}, {"azp": "another-app"}, {"sub": None}])
def test_a_token_that_is_not_for_this_sign_in_is_refused(site, bend):
    site.idp.bend = bend
    b = Browser(site)
    assert b.sign_in("ada")[0] == 403 and b.ask("/")[0] == 303 and not actions(site)


@pytest.mark.parametrize("sign", [
    lambda c: jwt.encode(c, OTHER_KEY, "RS256", {"kid": "k1"}),
    lambda c: jwt.encode(c, None, "none", {"kid": "k1"}),
    lambda c: jwt.encode(c, SECRET.ljust(32, "x"), "HS256", {"kid": "k1"}),
    lambda c: jwt.encode(c, OTHER_KEY, "RS256", {"kid": "unknown"}),
    lambda c: "not.a.token"])
def test_a_token_signed_by_anyone_else_is_refused(site, sign):
    site.idp.sign = sign
    assert Browser(site).sign_in("ada")[0] == 403 and not actions(site)


def test_new_provider_keys_are_picked_up(site):
    assert Browser(site).sign_in("ada")[0] == 303
    site.idp.kid = "k2"
    site.access.provider._keys_at -= 120
    assert Browser(site).sign_in("ada")[0] == 303


def test_an_answer_works_only_in_the_browser_that_asked_and_once(site):
    victim, attacker = Browser(site), Browser(site)
    site.idp.user = "ada"
    answer = attacker.at_provider(attacker.ask("/login/start")[2]["Location"])
    assert victim.ask(answer)[0] == 403                                 # login CSRF: no cookie from a start here
    victim.ask("/login/start")
    assert victim.ask(answer)[0] == 403                                 # another sign-in's state
    assert attacker.ask(answer)[0] == 303
    assert Browser(site).ask(answer)[0] == 403
    b = Browser(site)
    start = b.ask("/login/start")[2]["Location"]
    b.jar[site.access.login_cookie] = "eyJ9." + "0" * 64
    assert b.ask(b.at_provider(start))[0] == 403


@pytest.mark.parametrize("bad", ["//evil.example", "https://evil.example", "/\\evil.example", "/a%0d%0aX:1\r\n", "/x?y=//e", ""])
def test_sign_in_never_leads_to_another_site(bad):
    assert access.safe_next(bad) == "/"


def test_a_session_ends_on_time(site, monkeypatch):
    b = Browser(site)
    b.sign_in("viv")
    later = time.time() + 8 * 3600 + 1
    monkeypatch.setattr(access.time, "time", lambda: later)
    assert b.ask("/")[0] == 303


# -- roles ------------------------------------------------------------------------------------------

def test_each_role_sees_what_it_should(site):
    want = {"viv": (200, 200, 403, 403, 403, 403, 403), "tess": (200, 200, 200, 200, 200, 303, 403),
            "ada": (200, 200, 200, 200, 200, 303, 200)}
    for who, codes in want.items():
        b = Browser(site)
        b.sign_in(who)
        got = [b.ask(p)[0] for p in ("/run/1", "/run/1/report.md", "/run/1/findings.md", "/run/1/results.json", "/api/workspace")]
        got.append(b.ask("/run/1/retest", "POST", {"fix": "tool-allowlist", "token": b.token()})[0])
        got.append(b.ask("/audit")[0])
        assert tuple(got) == codes, who
        page = b.ask("/run/1")[1]
        assert ("findings.md" in page, "Try this fix" in page) == (who != "viv",) * 2
    assert site.started == [(1, "tool-allowlist")] * 2
    log = actions(site)
    assert ("viv@acme.example", "refused") in log and ("tess (id u2)", "asked_for_retest") in log
    assert ("Ada@acme.example", "read_audit_log") in log and auditlog.check(site.log)["ok"]


def test_a_retest_needs_this_sessions_token(site):
    a, b = Browser(site), Browser(site)
    a.sign_in("tess")
    b.sign_in("ada")
    go = {"fix": "tool-allowlist", "token": b.token()}
    assert a.ask("/run/1/retest", "POST", go)[0] == 403
    assert b.ask("/run/1/retest", "POST", go, headers={"Origin": "http://evil.example"})[0] == 403
    assert not site.started


def test_nothing_happens_when_the_audit_log_cant_be_written(site, tmp_path):
    b = Browser(site)
    b.sign_in("tess")
    token = b.token()
    site.access.log = tmp_path / "out"                                  # a folder
    code, body, _ = b.ask("/run/1/findings.md")
    assert code == 500 and "transcript text" not in body
    assert b.ask("/run/1/retest", "POST", {"fix": "", "token": token})[0] == 500 and not site.started
    assert Browser(site).sign_in("ada")[0] == 502


def test_replay_is_kept_away_from_the_session(site):
    b = Browser(site)
    b.sign_in("tess")
    csp = b.ask("/run/1/replay.html")[2]["Content-Security-Policy"]
    assert csp.startswith("sandbox allow-scripts;") and "allow-same-origin" not in csp


def test_log_page_escapes_names(site):
    site.access.record("<script>x</script>", "signed_in")
    b = Browser(site)
    b.sign_in("ada")
    assert "<script>x" not in b.ask("/audit")[1]


# -- the access file --------------------------------------------------------------------------------

@pytest.mark.parametrize("change, says", [
    ({"url": "http://taintline.acme.example"}, "https"), ({"url": "https://a.example/x"}, "path"),
    ({"roles": {}}, "nobody"), ({"roles": {"boss": {}}}, "unknown"), ({"roles": {"admin": {"emails": ["*@acme.example"]}}}, "wildcards"),
    ({"session_hours": 100}, "24"), ({"password": "x"}, "unknown"),
    ({"oidc": {"issuer": "http://idp.example", "client_id": "x"}}, "https"),
    ({"oidc": {"issuer": "https://idp.example", "client_id": "x", "client_secret": "y"}}, "unknown")])
def test_a_wrong_access_file_is_refused(change, says):
    with pytest.raises(access.AccessError, match=says):
        access.parse(config("https://idp.example", "https://t.example") | change)


def test_a_provider_that_points_elsewhere_is_refused(site):
    for meta, says in (({"token_endpoint": "https://evil.example/t"}, "hosts"), ({"issuer": "https://x.example"}, "exact issuer"),
                       ({"jwks_uri": "http://evil.example/k"}, "https")):
        site.idp.meta = meta
        with pytest.raises(access.AccessError, match=says):
            access.Provider(site.access.cfg, SECRET).meta()
    site.idp.meta = {"token_endpoint": "https://token.example/t"}
    c = config(site.idp.url, "http://localhost:1")
    c["oidc"]["hosts"] = ["token.example"]
    assert access.Provider(access.parse(c), SECRET).meta()


def test_https_cookies_cant_be_set_or_read_by_others(tmp_path):
    a = access.Access(access.parse(config("https://idp.example", "https://t.example")), tmp_path / "l")
    c = a.set_cookie(a.cookie, "x", 5)
    assert c.startswith("__Host-") and "Secure" in c and "Path=/;" in c and "Domain" not in c


def test_other_machines_only_with_sign_in_and_https(tmp_path, monkeypatch):
    db = str(tmp_path / "h.db")
    with pytest.raises(SystemExit) as ex:
        main(["serve", "--db", db, "--bind", "0.0.0.0", "--no-open"])
    assert "--access" in ex.value.code
    f = tmp_path / "access.yaml"
    f.write_text(json.dumps(config("http://localhost:1", "http://localhost:8765")))
    with pytest.raises(SystemExit) as ex:
        main(["serve", "--db", db, "--access", str(f), "--bind", "0.0.0.0", "--no-open"])
    assert "https" in ex.value.code


def test_the_agent_under_test_never_inherits_the_client_secret(tmp_path, monkeypatch):
    import os
    c = config("https://idp.example", "https://t.example")
    c["oidc"]["client_secret_env"] = "MY_OIDC"
    f = tmp_path / "access.yaml"
    f.write_text(json.dumps(c))
    with pytest.raises(access.AccessError, match="MY_OIDC"):
        access.open_access(f, tmp_path / "l")
    monkeypatch.setenv("MY_OIDC", SECRET)
    access.open_access(f, tmp_path / "l")
    assert "MY_OIDC" not in os.environ
