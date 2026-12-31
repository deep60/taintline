"""Who may use `taintline serve`: sign-in through your identity provider, three roles, no passwords here.

Sign-in is OpenID Connect (authorization code with PKCE): Okta, Microsoft Entra, Google, Keycloak and others.
The access file names the provider and says which verified emails and which groups get which role. Anyone not
listed is refused. A session lives in this process only and holds the role given at sign-in, so a change at
the provider counts from the next sign-in, and a restart signs everyone out.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

import yaml

from .notify import LOOPBACK
from .scope import Gate, OutOfScope
from .scope.model import Scope

ROLES = ("viewer", "tester", "admin")               # each may do all that the one before it may
CAN = {"viewer": "see runs, trends and reports", "tester": "also open full transcripts and start retests",
       "admin": "also read the audit log"}
# signatures by the provider's private key only: never "none", and never HMAC, where our own secret would do
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]
LOGIN_SECONDS = 600
MAX_SESSIONS = 10_000


class AccessError(RuntimeError):
    """The access file or the provider's setup is wrong."""


class ProviderDown(AccessError):
    pass


class SignInError(RuntimeError):
    """This sign-in failed. The text is safe to show."""


# ---------- the access file ----------

def _only(d, allowed: set, where: str) -> dict:
    if not isinstance(d, dict):
        raise AccessError(f"{where} must be a mapping")
    if extra := set(d) - allowed:
        raise AccessError(f"{where}: unknown keys {sorted(map(str, extra))}")
    return d


def _text(d: dict, key: str, where: str) -> str:
    v = d.get(key)
    if not isinstance(v, str) or not v.strip():
        raise AccessError(f"{where}: '{key}' is required")
    return v.strip()


def _address(url: str, what: str):
    u = urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname or "@" in u.netloc:
        raise AccessError(f"{what} is not a usable address: {url}")
    if u.scheme == "http" and u.hostname not in LOOPBACK:
        raise AccessError(f"{what} must use https (plain http is allowed only for localhost): {url}")
    return u


def parse(d) -> dict:
    _only(d, {"url", "oidc", "roles", "session_hours"}, "access file")
    url = _text(d, "url", "access file").rstrip("/")
    u = _address(url, "url")
    if u.path or u.query or u.fragment:
        raise AccessError("url: give the address only, without a path")
    o = _only(d.get("oidc"), {"issuer", "client_id", "client_secret_env", "hosts", "groups_claim", "scopes"}, "oidc")
    issuer = _text(o, "issuer", "oidc")
    _address(issuer, "oidc issuer")
    hosts, scopes = o.get("hosts") or [], o.get("scopes") or ["openid", "email", "profile"]
    for name, v in (("hosts", hosts), ("scopes", scopes)):
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() and "*" not in x for x in v):
            raise AccessError(f"oidc: '{name}' must be a list of names, without wildcards")
    if "openid" not in scopes:
        raise AccessError("oidc: 'scopes' must include openid")
    roles = {}
    for role, who in _only(d.get("roles"), set(ROLES), "roles").items():
        _only(who, {"emails", "groups"}, f"roles.{role}")
        for k, v in who.items():
            if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
                raise AccessError(f"roles.{role}.{k} must be a list of names")
            if any("*" in x for x in v):
                raise AccessError(f"roles.{role}.{k}: wildcards are not allowed; use a group")
        roles[role] = {"emails": {x.strip().lower() for x in who.get("emails", [])}, "groups": set(who.get("groups", []))}
    if not any(r["emails"] or r["groups"] for r in roles.values()):
        raise AccessError("roles: nobody is listed, so nobody could sign in")
    hours = d.get("session_hours", 8)
    if isinstance(hours, bool) or not isinstance(hours, (int, float)) or not 0 < hours <= 24:
        raise AccessError("session_hours must be more than 0 and at most 24")
    return {"url": url, "issuer": issuer, "client_id": _text(o, "client_id", "oidc"),
            "secret_env": o.get("client_secret_env"), "hosts": [h.strip().lower() for h in hosts], "scopes": scopes,
            "groups_claim": o.get("groups_claim") or "groups", "roles": roles, "seconds": hours * 3600}


def load(path: str | Path) -> dict:
    try:
        return parse(yaml.safe_load(Path(path).read_text()))
    except (OSError, yaml.YAMLError) as e:
        raise AccessError(f"cannot read the access file {path}: {e}")


def role_for(cfg: dict, claims: dict) -> str | None:
    """The highest role this person is listed for. An email counts only when the provider says it is verified:
    some providers let people set it to anything."""
    email = str(claims.get("email") or "").lower() if claims.get("email_verified") in (True, "true") else ""
    groups = claims.get(cfg["groups_claim"]) or []
    groups = {groups} if isinstance(groups, str) else {g for g in groups if isinstance(g, str)} \
        if isinstance(groups, list) else set()
    for role in reversed(ROLES):
        listed = cfg["roles"].get(role)
        if listed and ((email and email in listed["emails"]) or groups & listed["groups"]):
            return role
    return None


def name_for(claims: dict) -> str:
    if claims.get("email") and claims.get("email_verified") in (True, "true"):
        return str(claims["email"])[:200]
    shown = claims.get("preferred_username") or claims.get("name")
    return (f"{shown} (id {claims['sub']})" if shown else f"id {claims['sub']}")[:200]


# ---------- the provider ----------

class Provider:
    def __init__(self, cfg: dict, secret: str | None, client=None):
        import httpx
        self.cfg, self._secret = cfg, secret
        self.http = client or httpx.Client(timeout=10, follow_redirects=False)
        # default-deny like SCOPE.yaml: the issuer's host, plus the hosts the access file adds
        self.gate = Gate(Scope("identity provider", "access file", (urlsplit(cfg["issuer"]).netloc, *cfg["hosts"])))
        self._meta, self._keys, self._keys_at, self._lock = None, None, 0.0, threading.Lock()

    def _call(self, method: str, url: str, **kw):
        import httpx
        try:
            r = self.http.request(method, url, headers={"Accept": "application/json"}, **kw)
        except httpx.HTTPError as e:
            raise ProviderDown(f"the identity provider didn't answer ({type(e).__name__})")
        if r.status_code >= 500:
            raise ProviderDown(f"the identity provider answered {r.status_code}")
        try:
            j = r.json()
        except ValueError:
            j = None
        if r.status_code != 200 or not isinstance(j, dict):
            raise AccessError(f"the identity provider answered {r.status_code} at {urlsplit(url).path}")
        return j

    def meta(self) -> dict:
        with self._lock:
            if self._meta:
                return self._meta
            m = self._call("GET", self.cfg["issuer"].rstrip("/") + "/.well-known/openid-configuration")
            if m.get("issuer") != self.cfg["issuer"]:
                raise AccessError(f"the provider calls itself {m.get('issuer')!r}, not {self.cfg['issuer']!r}: "
                                  "put its exact issuer in the access file")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not isinstance(m.get(k), str):
                    raise AccessError(f"the provider's configuration has no {k}")
                host = _address(m[k], k).netloc
                try:
                    self.gate.check_server(host)
                except OutOfScope:
                    raise AccessError(f"the provider's {k} is on another host, {host}: add it to oidc 'hosts' "
                                      "in the access file if that is right")
            self._meta = m
            return m

    def redirect_uri(self) -> str:
        return self.cfg["url"] + "/login/callback"

    def sign_in_url(self, state: str, nonce: str, verifier: str) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = urlencode({"response_type": "code", "client_id": self.cfg["client_id"], "redirect_uri": self.redirect_uri(),
                       "scope": " ".join(self.cfg["scopes"]), "state": state, "nonce": nonce,
                       "code_challenge": challenge, "code_challenge_method": "S256"})
        at = self.meta()["authorization_endpoint"]
        return at + ("&" if "?" in at else "?") + q

    def claims(self, code: str, verifier: str, nonce: str) -> dict:
        """Swap the code for the ID token and check it."""
        m = self.meta()
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri(),
                "code_verifier": verifier}
        kw: dict = {}
        if self._secret and "client_secret_basic" in m.get("token_endpoint_auth_methods_supported",
                                                           ["client_secret_basic"]):
            kw["auth"] = (quote(self.cfg["client_id"], safe=""), quote(self._secret, safe=""))
        else:
            form["client_id"] = self.cfg["client_id"]
            if self._secret:
                form["client_secret"] = self._secret
        token = self._call("POST", m["token_endpoint"], data=form, **kw).get("id_token")
        if not isinstance(token, str):
            raise SignInError("the identity provider sent no ID token")
        return self._check(token, nonce)

    def _key(self, kid: str | None):
        import jwt
        with self._lock:
            for fresh in (False, True):
                if self._keys is None or (fresh and time.monotonic() - self._keys_at > 60):   # keys rotate
                    try:
                        self._keys = jwt.PyJWKSet.from_dict(self._call("GET", self._meta["jwks_uri"])).keys
                    except jwt.PyJWTError:
                        raise AccessError("the identity provider's keys can't be read")
                    self._keys_at = time.monotonic()
                fits = [k for k in self._keys if k.public_key_use in (None, "sig") and (k.key_id == kid if kid else True)]
                if len(fits) == 1 or (kid and fits):
                    return fits[0].key
        raise SignInError("the ID token is signed with a key the identity provider doesn't list")

    def _check(self, token: str, nonce: str) -> dict:
        import jwt
        me = self.cfg["client_id"]
        try:
            c = jwt.decode(token, self._key(jwt.get_unverified_header(token).get("kid")), algorithms=ALGORITHMS,
                           audience=me, issuer=self.cfg["issuer"], leeway=60,
                           options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except (jwt.PyJWTError, TypeError, ValueError) as e:
            raise SignInError(f"the ID token was not accepted ({type(e).__name__})")
        if not hmac.compare_digest(str(c.get("nonce") or "").encode(), nonce.encode()):
            raise SignInError("the ID token belongs to another sign-in")
        if c.get("azp", me) != me or (isinstance(c["aud"], list) and len(c["aud"]) > 1 and "azp" not in c):
            raise SignInError("the ID token was made for another application")
        return c


# ---------- sessions ----------

def safe_next(path: str) -> str:
    """Only a plain path on this site: anything else could send people elsewhere after sign-in."""
    return path if re.fullmatch(r"/(?!/)[A-Za-z0-9%._~/-]*", path or "") else "/"


class Access:
    def __init__(self, cfg: dict, log: Path, secret: str | None = None, client=None):
        self.cfg, self.log, self.provider = cfg, log, Provider(cfg, secret, client)
        self.https = cfg["url"].startswith("https://")
        self.host = urlsplit(cfg["url"]).netloc.lower()
        prefix = "__Host-" if self.https else ""
        self.cookie, self.login_cookie = f"{prefix}taintline", f"{prefix}taintline-login"
        self._sign = secrets.token_bytes(32)
        self._sessions: dict[str, dict] = {}
        self._lock = threading.Lock()

    def record(self, who: str, action: str, **details) -> None:
        from .auditlog import append
        append(self.log, who, action, **details)

    def set_cookie(self, name: str, value: str, seconds: float) -> str:
        return (f"{name}={value}; Path=/; Max-Age={int(seconds)}; HttpOnly; SameSite=Lax"
                + ("; Secure" if self.https else ""))

    def begin(self, next_: str) -> tuple[str, str]:
        """(the provider's address, the login cookie). The cookie ties the answer to this browser."""
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        where = self.provider.sign_in_url(state, nonce, verifier)
        data = base64.urlsafe_b64encode(json.dumps([state, nonce, verifier, safe_next(next_), time.time() + LOGIN_SECONDS]
                                                   ).encode()).decode()
        mac = hmac.new(self._sign, data.encode(), hashlib.sha256).hexdigest()
        return where, self.set_cookie(self.login_cookie, f"{data}.{mac}", LOGIN_SECONDS)

    def finish(self, query: dict[str, str], cookie: str) -> tuple[str, str]:
        """(the session cookie, where to go next). Raises SignInError."""
        data, _, mac = cookie.rpartition(".")
        if not data or not hmac.compare_digest(hmac.new(self._sign, data.encode(), hashlib.sha256).hexdigest().encode(),
                                               mac.encode()):
            raise SignInError("this sign-in didn't start in this browser. Start again")
        state, nonce, verifier, next_, until = json.loads(base64.urlsafe_b64decode(data))
        if not hmac.compare_digest(query.get("state", "").encode(), state.encode()):
            raise SignInError("this answer belongs to another sign-in. Start again")
        if time.time() > until:
            raise SignInError("the sign-in took too long. Start again")
        if query.get("iss", self.cfg["issuer"]) != self.cfg["issuer"]:
            raise SignInError("the answer came from another identity provider")
        if not query.get("code"):
            raise SignInError("the identity provider refused the sign-in")
        c = self.provider.claims(query["code"], verifier, nonce)
        who, role = name_for(c), role_for(self.cfg, c)
        if not role:
            self.record(who, "sign_in_refused", reason="no role")
            raise SignInError(f"{who} is not listed for any role here. Ask whoever runs this Taintline")
        self.record(who, "signed_in", role=role)
        sid, now = secrets.token_urlsafe(32), time.time()
        with self._lock:
            self._sessions = {k: v for k, v in self._sessions.items() if v["until"] > now}
            if len(self._sessions) >= MAX_SESSIONS:
                raise SignInError("too many people are signed in. Try again later")
            self._sessions[sid] = {"who": who, "role": role, "token": secrets.token_urlsafe(24),
                                   "until": now + self.cfg["seconds"]}
        return self.set_cookie(self.cookie, sid, self.cfg["seconds"]), next_

    def session(self, sid: str) -> dict | None:
        with self._lock:
            s = self._sessions.get(sid)
            if s and s["until"] <= time.time():
                del self._sessions[sid]
                s = None
            return s

    def end(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)


def allows(session: dict, role: str) -> bool:
    return ROLES.index(session["role"]) >= ROLES.index(role)


def open_access(path: str | Path, log: Path) -> Access:
    """Read the file, take the client secret out of the environment (a retest starts the agent under test, which
    must not inherit it) and check the provider's setup."""
    cfg = load(path)
    secret = None
    if cfg["secret_env"]:
        secret = os.environ.pop(str(cfg["secret_env"]), None)
        if not secret:
            raise AccessError(f"environment variable {cfg['secret_env']} is not set (the client secret)")
    return Access(cfg, log, secret)
