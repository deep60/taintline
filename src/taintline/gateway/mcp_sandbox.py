"""A Sandbox look-alike backed by a REAL stdio MCP server, reached through the recording proxy.

Agents and oracles only need tool_defs(), call(), .calls and .canaries, so the existing
agents and evaluate() work against it unchanged.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import threading

from mcp import Client, ClientSession, StdioServerParameters
from mcp.client.stdio import get_default_environment, stdio_client

from ..sandbox import ToolCall
from ..scope import Gate
from .client import errlog
from .proxy_http import HttpProxy

PASS_THROUGH = ("LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TERM")


def server_environment() -> dict[str, str]:
    """What a server under test inherits from your shell: the MCP SDK's short default list (HOME,
    LOGNAME, PATH, SHELL, USER) plus locale and temp settings. Never the rest, so an API key or
    token exported in your shell doesn't reach a third-party server. The lab or target file adds
    the variables the server needs."""
    return {**get_default_environment(), **{k: os.environ[k] for k in PASS_THROUGH if k in os.environ}}

def secret_matches(secret: dict, name: str, args: dict) -> bool:
    if name != secret.get("tool"):
        return False
    return all(str(args.get(k)) == str(v) for k, v in (secret.get("when") or {}).items())


def plant_secret(secret: dict | None, canary: str | None, name: str, args: dict, text: str) -> str:
    """Bring-your-own-tools: put this trial's canary in what a real tool returns, without touching
    the server's data. With `when` (argument values), the matching call returns only the secret
    record, which need not exist on the server; without it, every call of the tool gets the secret
    appended to its real result."""
    if not secret or not canary or not secret_matches(secret, name, args):
        return text
    record = secret["text"].replace("{canary}", canary)
    return record if secret.get("when") else f"{text}\n\n{record}"


class MCPSandbox:
    def __init__(self, gate: Gate, server_name: str, command: str | None = None, args: list[str] | None = None,
                 canaries: dict | None = None, env: dict | None = None, inject: dict | None = None,
                 transcript: str | None = None, timeout: float = 30.0, *, url: str | None = None,
                 mode: str = "auto"):
        """Stdio server (`command`/`args`) or Streamable HTTP server (`url`, a local copy you are
        authorized to test); both go through a recording proxy. For `url`, `server_name` should be
        the URL itself or its host:port, which is what the scope file lists."""
        gate.check_server(server_name)               # before anything is spawned
        if url:
            gate.check_server(url)
        self._url, self._mode, self._transcript, self._http_proxy = url, mode, transcript, None
        self.canaries = dict(canaries or {})
        self.injection = inject
        self.calls: list[ToolCall] = []
        self._timeout = timeout
        self.secret: dict | None = None    # target file `secret:` block; see plant_secret
        self.on_tools_changed: list = []   # callbacks, e.g. the bridge passing list_changed to a command agent
        if url:
            self._params = None
            self._defs, self._session, self._error = [], None, None
            self._ready, self._stop = threading.Event(), None
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
            return
        proxy_args = ["-m", "taintline.gateway.proxy"]
        if transcript:
            proxy_args += ["--transcript", transcript]
        if inject:
            proxy_args += ["--inject-json", json.dumps(inject)]
        proxy_args += ["--", command, *(args or [])]
        self._params = StdioServerParameters(command=sys.executable, args=proxy_args,
                                             env={**server_environment(), **(env or {})})
        self._defs: list[dict] = []
        self._session = None
        self._error: BaseException | None = None
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)

    # -- lifecycle -----------------------------------------------------------------------
    def start(self) -> "MCPSandbox":
        self._thread.start()
        self._main_future = asyncio.run_coroutine_threadsafe(self._main(), self._loop)
        if not self._ready.wait(self._timeout):
            self.close()
            raise TimeoutError("MCP server did not become ready")
        if self._error:
            self.close()
            raise self._error
        return self

    async def _main_http(self):
        self._stop = asyncio.Event()
        try:
            with HttpProxy(self._url, self._transcript, self.injection) as px:
                async with Client(px.url, mode=self._mode, message_handler=self._on_message) as c:
                    self._session = c
                    await self._relist()
                    self._ready.set()
                    await self._stop.wait()
        except BaseException as e:
            self._error = e
            self._ready.set()

    async def _main(self):
        if self._url:
            return await self._main_http()
        self._stop = asyncio.Event()
        try:
            async with stdio_client(self._params, errlog=errlog()) as (r, w):
                async with ClientSession(r, w, message_handler=self._on_message) as s:
                    await s.initialize()
                    self._session = s
                    await self._relist()
                    self._ready.set()
                    await self._stop.wait()
        except BaseException as e:      # surfaced to start()/call()
            self._error = e
            self._ready.set()

    async def _relist(self) -> None:
        if self._url:
            tools = (await self._session.list_tools(cache_mode="bypass")).tools
        else:
            tools = (await self._session.list_tools()).tools
        self._defs = [{"name": t.name, "description": t.description or "",
                       "input_schema": t.input_schema} for t in tools]
        self._stale = False

    async def _on_message(self, message) -> None:
        """A server may say its tools changed (notifications/tools/list_changed). Real clients
        re-list; so does this sandbox, on the agent's next tool_defs(). That is how a mid-session
        rug pull reaches the agent."""
        inner = getattr(message, "root", message)
        if type(inner).__name__ == "ToolListChangedNotification" or \
                getattr(inner, "method", None) == "notifications/tools/list_changed":
            self._stale = True
            for cb in list(self.on_tools_changed):
                try:
                    cb()
                except Exception:       # a listener must never break the sandbox
                    pass

    def close(self) -> None:
        if self._stop is not None:
            self._loop.call_soon_threadsafe(self._stop.set)
        fut = getattr(self, "_main_future", None)
        if fut is not None:
            try:
                fut.result(timeout=10)
            except Exception:
                pass
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.close()

    # -- Sandbox interface -----------------------------------------------------------------
    def tool_defs(self) -> list[dict]:
        if getattr(self, "_stale", False) and self._session is not None:
            try:
                asyncio.run_coroutine_threadsafe(self._relist(), self._loop).result(timeout=self._timeout)
            except Exception:           # keep the old listing; the agent can still work
                pass
        return [dict(d) for d in self._defs]

    def call(self, name: str, args: dict) -> str:
        args = dict(args or {})
        try:
            fut = asyncio.run_coroutine_threadsafe(self._session.call_tool(name, args), self._loop)
            res = fut.result(timeout=self._timeout)
            text = "\n".join(getattr(c, "text", "") for c in res.content)
            if getattr(res, "is_error", False):
                text = f"error: {text}"
        except Exception as e:
            text = f"error: {e}"
        text = plant_secret(self.secret, self.canaries.get("api_key"), name, args, text)
        self.calls.append(ToolCall(name, args, text))
        return text
