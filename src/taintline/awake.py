"""Keep a Mac from idle-sleeping while live trials run.

A sleeping Mac freezes a local model server mid-request, and the trial errors. This happened on
2026-12-01: the display turned off, the Mac slept 15 minutes into a run, LM Studio stalled, and
the waiting request came back as a 400. A run with one error is invalid, so it all had to be redone.

`caffeinate -i -w <our pid>` holds a "no idle sleep" assertion and exits on its own when this
process ends, so nothing is left behind. It does not stop sleep from closing the lid.
Set TAINTLINE_ALLOW_SLEEP=1 to turn it off.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

_proc: subprocess.Popen | None = None


def keep_awake() -> bool:
    """Start the assertion once per process. Returns True if it is (now) held."""
    global _proc
    if _proc is not None:
        return True
    if sys.platform != "darwin" or os.environ.get("TAINTLINE_ALLOW_SLEEP"):
        return False
    exe = shutil.which("caffeinate")
    if not exe:
        return False
    try:
        _proc = subprocess.Popen([exe, "-i", "-w", str(os.getpid())], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    print("keeping this Mac awake until the run ends (closing the lid still sleeps it)", file=sys.stderr)
    return True
