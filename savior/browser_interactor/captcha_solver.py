"""CAPTCHA hand-off integration.

SAVIOR does not solve CAPTCHAs. This module forwards the challenge type to
``handler.py``, a replaceable interface whose only shipped backend is manual:
it pauses the task so a researcher can clear the challenge in the open browser,
after which the workflow resumes. No automated backend is provided.
"""

import json
import subprocess
import sys
from pathlib import Path


def _handler_path():
    base = Path(__file__).resolve()
    bundled = base.parents[1] / "handler.py"
    if bundled.exists():
        return bundled
    return base.parents[2] / "handler.py"


def hand_off(captcha_type, url=None):
    """Pause the audit and wait for a researcher to clear the challenge.

    Returns the handler's JSON result. Never attempts to solve the challenge.
    """
    handler = _handler_path()
    if not handler.exists():
        return {"success": False, "error": f"handler.py not found at: {handler}"}
    args = [sys.executable, str(handler), captcha_type]
    if url is not None:
        args.append(url)
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    payload = result.stdout.strip()
    if payload:
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return {"success": result.returncode == 0, "raw_stdout": payload}
    return {"success": result.returncode == 0, "raw_stdout": ""}


if __name__ == "__main__":
    ctype = sys.argv[1] if len(sys.argv) > 1 else "unknown"
    response = hand_off(ctype)
    print(json.dumps(response))
    sys.exit(0 if response.get("success") else 1)
