"""CAPTCHA handler: a replaceable interface with a manual-only backend.

SAVIOR does not solve CAPTCHAs. The handler is a replaceable interface: a
deployment may substitute another backend (via the ``CAPTCHA_BACKEND``
environment variable) where its institution's ethics policy allows. The
default backend pauses the audit and hands control to a researcher. No
automated CAPTCHA-solving method, service, or operational procedure is
included.
"""

import os
import sys
import json
import importlib


sys.modules.setdefault("savior.handler", sys.modules[__name__])


class CaptchaBackend:
    """Abstract CAPTCHA backend interface.

    A custom backend (e.g. an institution-approved handler) can subclass this
    and be selected via CAPTCHA_BACKEND. No automated backend is shipped.
    """

    def handle(self, captcha_type, **params):
        raise NotImplementedError


class ManualBackend(CaptchaBackend):
    """Pause the audit and wait for a researcher.

    It never solves, bypasses, or defeats the challenge. It records that a
    CAPTCHA was encountered and returns control to the human operator, who
    clears the challenge in the open browser. The audit then resumes.
    """

    def handle(self, captcha_type, **params):
        print(
            json.dumps(
                {
                    "captcha_type": captcha_type,
                    "params": params,
                    "message": "CAPTCHA detected. A researcher must complete the "
                    "challenge in the open browser window, then press Enter.",
                }
            ),
            file=sys.stderr,
        )
        print("Waiting for researcher to clear the CAPTCHA... ", end="", file=sys.stderr, flush=True)
        try:
            response = input()
        except (EOFError, KeyboardInterrupt, OSError):
            return "unconfirmed"
        return "cleared_by_researcher" if response == "" else "unconfirmed"


def get_backend():
    """Return the configured backend.

    CAPTCHA_BACKEND selects the backend:
      - "manual" (default): the shipped ManualBackend (human-in-the-loop).
      - a Python module path: imports that module and instantiates the first
        CaptchaBackend subclass it defines. No such module is shipped; this is
        the extension point a deployment may supply under its own ethics policy.
    """
    backend_name = os.environ.get("CAPTCHA_BACKEND", "manual").strip()
    if backend_name in ("", "manual"):
        return ManualBackend()
    module = importlib.import_module(backend_name)
    for attr in dir(module):
        obj = getattr(module, attr)
        if isinstance(obj, type) and issubclass(obj, CaptchaBackend) and obj is not CaptchaBackend:
            return obj()
    raise ImportError(f"No CaptchaBackend subclass found in {backend_name}")


def main():
    if len(sys.argv) < 2:
        print_usage()
        sys.exit(1)
    captcha_type = sys.argv[1].lower()
    result = get_backend().handle(captcha_type)
    confirmed = result != "unconfirmed"
    print(json.dumps({"success": confirmed, "resolution": "manual", "result": result}))
    if not confirmed:
        sys.exit(1)


def print_usage():
    print(
        """
CAPTCHA handler

Usage: python handler.py <challenge_type>

SAVIOR never solves a CAPTCHA automatically. The default handler pauses the
audit and waits for a researcher to clear the challenge in the open browser,
then resumes. A deployment may plug in its own backend via the
CAPTCHA_BACKEND environment variable.
"""
    )


if __name__ == "__main__":
    main()
