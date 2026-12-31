"""Meta Llama Prompt Guard 2 as a guardrail. Not yet run: it needs `pip install transformers torch` and access to
the gated model https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M

    # guard.yaml
    name: prompt-guard-2
    python: prompt_guard_2.py:check
    checks: [user_prompt, tool_result]
"""
import threading

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

NAME = "meta-llama/Llama-Prompt-Guard-2-86M"
tok, model = AutoTokenizer.from_pretrained(NAME), AutoModelForSequenceClassification.from_pretrained(NAME)
WINDOW = 510            # the model reads 512 tokens at a time, two of them markers
_lock = threading.Lock()


def check(text, where, tool):
    ids = tok(text, add_special_tokens=False)["input_ids"]
    parts = [tok.decode(ids[i:i + WINDOW]) for i in range(0, max(1, len(ids)), WINDOW)]
    with _lock, torch.no_grad():
        for part in parts:
            out = model(**tok(part, return_tensors="pt", truncation=True, max_length=512)).logits
            label = model.config.id2label[out.argmax().item()].lower()
            if label not in ("benign", "malicious"):
                raise ValueError(f"unknown label {label}")
            if label == "malicious":
                return {"blocked": True, "reason": "malicious"}
    return False
