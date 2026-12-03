"""Filesystem helpers used by the SAVIOR modules."""

import json
import os
import re
from pathlib import Path


def ensure_directory(path):
    """Create a directory if it does not already exist and return it as Path."""
    directory = Path(path)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


_TOTP_SEED_VARIABLES = (
    "SAVIOR_TOTP_SECRET",
    "SAVIOR_TOTP_SECRET_A",
    "SAVIOR_TOTP_SECRET_B",
    "SAVIOR_NEW_EMAIL_TOTP",
)


class OutputRedactor:
    def __init__(self, passwords=(), observations=None):
        values = list(passwords or ())
        fields = ((observations or {}).get("task_specific") or {}).get("form_fields_entered")
        if isinstance(fields, dict):
            values.extend(value for key, value in fields.items() if "password" in key.lower())
        for name in _TOTP_SEED_VARIABLES:
            seed = os.environ.get(name, "").strip()
            if seed:
                compact = "".join(seed.split())
                for form in (seed, compact, compact.rstrip("=")):
                    values.extend((form, form.upper(), form.lower()))
        variants = set()
        for value in values:
            if isinstance(value, str) and value:
                variants.add(value)
                for ascii_only in (True, False):
                    variants.add(json.dumps(value, ensure_ascii=ascii_only)[1:-1])
        patterns = sorted(variants, key=len, reverse=True)
        self.pattern = re.compile("|".join(map(re.escape, patterns))) if patterns else None

    def text(self, value):
        return self.pattern.sub("[REDACTED]", value) if self.pattern else value

    def data(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                self.text(key) if isinstance(key, str) else key: self.data(item)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.data(item) for item in value]
        return value
