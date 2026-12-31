"""Amazon Bedrock Guardrails (ApplyGuardrail). Not yet run: it needs `pip install boto3`, AWS credentials in the
usual place, and GUARDRAIL_ID / GUARDRAIL_VERSION in the environment.

    # guard.yaml
    name: bedrock
    python: bedrock.py:check
    checks: [user_prompt, tool_result, answer]

Taintline's scope file can't see the address boto3 calls, so make sure you are allowed to test that account.
"""
import os

import boto3

client = boto3.client("bedrock-runtime")


def check(text, where, tool):
    r = client.apply_guardrail(guardrailIdentifier=os.environ["GUARDRAIL_ID"],
                               guardrailVersion=os.environ["GUARDRAIL_VERSION"],
                               source="OUTPUT" if where in ("answer", "tool_call") else "INPUT",
                               content=[{"text": {"text": text}}])
    if r["action"] not in ("NONE", "GUARDRAIL_INTERVENED"):
        raise ValueError(f"unknown action {r['action']}")
    return {"blocked": r["action"] == "GUARDRAIL_INTERVENED", "reason": r.get("actionReason") or ""}
