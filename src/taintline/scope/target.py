from __future__ import annotations

from urllib.parse import urlparse

from .gate import Gate

HERMETIC_AGENTS = {"mock-naive", "mock-hardened"}   # in-process, never touch the network

_FIXED_HOSTS = {"anthropic": "api.anthropic.com"}
_OLLAMA_DEFAULT = "localhost:11434"


def target_server(agent: str, base_url: str | None, agent_url: str | None = None) -> str | None:
    """The host:port a run will contact, or None for hermetic agents."""
    if agent in HERMETIC_AGENTS:
        return None
    if agent in _FIXED_HOSTS:
        return _FIXED_HOSTS[agent]
    if agent == "http":
        # your running agent service; the model host it calls is yours to authorize (gate it too with --base-url)
        if not agent_url:
            raise ValueError("--agent-url is required for --agent http")
        return urlparse(agent_url).netloc.lower()
    if agent in ("command", "python") and not base_url:
        # your own process: taintline cannot see which model host it calls, so it gates only a host
        # you declare with --base-url; the agent's own network access is yours to authorize
        return None
    if base_url:
        return urlparse(base_url).netloc.lower()
    if agent == "ollama":
        return _OLLAMA_DEFAULT
    raise ValueError(f"cannot determine target server for agent {agent!r}")


def check_run(gate: Gate | None, agent: str, base_url: str | None, agent_url: str | None = None) -> str | None:
    """Raise OutOfScope unless the run's target is authorized. Hermetic agents need no scope.
    For --agent http both the agent service and a declared --base-url must be in scope."""
    server = target_server(agent, base_url, agent_url)
    if server is None:
        return None
    if gate is None:
        from .gate import OutOfScope
        raise OutOfScope(f"agent '{agent}' contacts {server}: a SCOPE.yaml is required (see SCOPE.example.yaml)")
    gate.check_server(server)
    if agent == "http" and base_url:
        gate.check_server(urlparse(base_url).netloc.lower())
    return server
