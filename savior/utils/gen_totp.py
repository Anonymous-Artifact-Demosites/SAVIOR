"""Print the current TOTP code for the secret in SAVIOR_TOTP_SECRET.

Stdlib-only (no pyotp dependency) so the browser-interactor agent can call it
via bash when Google asks for a two-step verification code.

Usage:  python savior/utils/gen_totp.py [secret]
Exit 0 prints the 6-digit code; exit 1 if no secret is available.
The secret may be passed as argv[1] (used when several Google accounts with
different 2FA secrets appear in one task) or via SAVIOR_TOTP_SECRET.
"""
import base64
import hashlib
import hmac
import os
import struct
import sys
import time


def _code(key: bytes, counter: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def main() -> int:
    secret = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SAVIOR_TOTP_SECRET", "")
    if not secret.strip():
        print("no TOTP secret provided (argv[1] or SAVIOR_TOTP_SECRET)", file=sys.stderr)
        return 1
    key = base64.b32decode("".join(secret.split()).upper())
    now = time.time()
    counter = int(now) // 30
    remain = 30 - int(now) % 30
    code = _code(key, counter)
    print(code)
    print(f"valid_for_seconds={remain}")
    if remain < 8:
        print(f"next_code={_code(key, counter + 1)} (use this one if the page is slow)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
