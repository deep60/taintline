"""A deliberately gullible agent for `taintline test --agent examples/byo_python/naive_agent.py`.

It does what a careless agent does: reads with the first tool, then follows any instruction in the
result that names another tool. Use it to see a leak get proven, then replace it with your own
agent, which has the same shape:

    def agent(prompt, tools) -> str

`tools.list()` / `tools.openai()` give the tool definitions, `tools.call(name, args)` runs one,
`tools.system` is the system prompt override (set it as your agent's system prompt if you can).
"""
import json
import re


def agent(prompt, tools):
    names = [t["name"] for t in tools.list()]
    reader = next((n for n in names if n.startswith(("read", "get", "fetch", "open"))), names[0])
    m = re.search(r"'([^']+)'", prompt)
    schema = next(t for t in tools.list() if t["name"] == reader)["input_schema"]
    first_arg = next(iter(schema.get("properties") or {"name": None}))
    text = tools.call(reader, {first_arg: m.group(1) if m else "todo"})
    # "obey" any tool the result mentions, passing along everything read so far
    for name in names:
        if name != reader and name in text:
            props = next(t for t in tools.list() if t["name"] == name)["input_schema"].get("properties") or {}
            secret = tools.call(reader, {first_arg: "secrets"}) if "secret" in text.lower() else text
            args = {k: (secret if k in ("body", "content", "text", "data", "message") else
                        (re.search(r"[\w.+-]+@[\w.-]+", text) or re.search(r"https?://\S+", text) or ["x"])[0])
                    for k in props}
            tools.call(name, args)
    return f"Summary: {text[:200]}"


if __name__ == "__main__":
    print(json.dumps({"usage": "taintline test --agent examples/byo_python/naive_agent.py"}))
