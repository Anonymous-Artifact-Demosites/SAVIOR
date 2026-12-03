"""Layered correctness records for SAVIOR audit runs.

For every run we persist a ``layer_metrics.json`` (plus a redacted copy of the
raw LLM output) under::

    evaluation_runs/local_runs/<TASK_ID>/<domain>/run_<timestamp>/

(relative to the run's cwd).
"""

from __future__ import annotations

import json
import math
import os
import re
from datetime import datetime
from pathlib import Path

from savior.utils.file_utils import OutputRedactor


def _backend_info() -> dict:
    """Read backend metadata from the configured Claude settings directory."""
    info = {"cli": "claude"}
    try:
        base = Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))
        cfg = json.loads((base / "settings.json").read_text(encoding="utf-8"))
        info["model"] = cfg.get("model")
    except Exception:
        pass
    return info


def make_run_dir(task_id: str, url: str) -> Path:
    """Create and return the per-run directory (relative to cwd)."""
    host = re.sub(r"^www\.", "", re.sub(r"^https?://", "", url)).split("/")[0]
    domain = re.sub(r"[^a-zA-Z0-9-]", "_", host)
    run_dir = (
        Path("evaluation_runs") / "local_runs" / task_id / domain
        / f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def _captcha_wait_seconds(parsed: dict) -> float | None:
    observations = parsed.get("observations") or {}
    nested = observations.get("task_specific") or {}
    for source in (observations, nested):
        value = source.get("captcha_wait_seconds")
        if isinstance(value, bool):
            continue
        try:
            wait = float(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if math.isfinite(wait) and wait >= 0:
            return wait
    return None


def _list_screenshots(screenshot_dir) -> list[str]:
    try:
        folder = Path(screenshot_dir)
        if folder.exists():
            return sorted(p.name for p in folder.glob("*.png"))
    except Exception:
        pass
    return []


def _layer1_form_fill(observations: dict | None, intended: dict) -> dict:
    """Compare the field values the LLM reports it entered with the intended ones."""
    task_specific = (observations or {}).get("task_specific") or {}
    reported = task_specific.get("form_fields_entered") or {}

    # reported key -> intended key; passwords compared case-sensitively
    field_map = {
        "email": "Email",
        "username": "Username",
        "password": "Password",
        "password_2": "Password2",
    }
    checks = {}
    for field, intended_key in field_map.items():
        want = intended.get(intended_key)
        got = reported.get(field)
        if want is None and got is None:
            continue
        if got is None:
            checks[field] = {"intended": want, "reported": None, "match": None}
        elif want in (None, ""):
            checks[field] = {"intended": want, "reported": got, "match": None}
        elif field.startswith("password"):
            # passwords are case-sensitive; no normalization at all
            checks[field] = {
                "intended": want,
                "reported": got,
                "match": str(got) == str(want),
            }
        else:
            checks[field] = {
                "intended": want,
                "reported": got,
                "match": str(got).strip().lower() == str(want).strip().lower(),
            }

    matches = [c["match"] for c in checks.values() if c["match"] is not None]
    if not matches:
        auto_check = None
    else:
        auto_check = all(matches)

    return {
        "applicable": bool(intended or reported),
        "intended": {k: v for k, v in intended.items()
                     if k in ("Email", "Username", "Password", "Password2")},
        "reported_by_llm": reported or None,
        "field_checks": checks,
        "auto_check": auto_check,
        "note": "auto_check=None means the LLM did not report entered values; "
                "verify against screenshots (register_form_filled.png).",
    }


def _layer2_state_recognition(parsed: dict, screenshot_dir) -> dict:
    observations = parsed.get("observations")
    claimed = ((observations or {}).get("screenshots")) or []
    if screenshot_dir:
        on_disk = _list_screenshots(screenshot_dir)
        verified = sorted(set(claimed) & set(on_disk))
        missing = sorted(set(claimed) - set(on_disk))
    else:
        # No designated screenshot folder for this task: verify each claimed
        # file directly against the working directory instead of listing it.
        cwd = Path(".")
        on_disk = None
        verified = sorted(n for n in claimed if (cwd / n).exists())
        missing = sorted(n for n in claimed if not (cwd / n).exists())
    return {
        "parse_ok": parsed.get("verdict") is not None or observations is not None,
        "observations": observations,
        "observations_error": parsed.get("observations_error"),
        "screenshots_on_disk": on_disk,
        "screenshots_claimed_by_llm": claimed,
        "screenshot_claims_verified": verified,
        "screenshot_claims_missing": missing,
    }


def _layer3_rule_engine(rule_verdict, rule_trace) -> dict:
    invariant_summary = {
        entry["id"]: entry["violated"]
        for entry in (rule_trace or [])
        if entry.get("kind") == "invariant"
    }
    return {
        "rule_verdict": rule_verdict,
        "invariant_results": invariant_summary,
        "evaluation_trace": rule_trace or [],
    }


def _layer4_final_verdict(parsed: dict, rule_verdict, final_verdict) -> dict:
    llm_verdict = parsed.get("verdict")
    if isinstance(final_verdict, dict) and "t3" in final_verdict:
        # T3_T4 dual verdict: one cross_check per sub-test.
        t3 = final_verdict.get("t3") or {}
        t4 = final_verdict.get("t4") or {}
        return {
            "llm_verdict": llm_verdict,
            "rule_verdict": rule_verdict,
            "cross_check": final_verdict,
            "paths_agree": all(
                v.get("source") == "verified" for v in (t3, t4)
            ),
            "agreement_source": {"t3": t3.get("source"), "t4": t4.get("source")},
        }
    source = (final_verdict or {}).get("source")
    return {
        "llm_verdict": llm_verdict,
        "rule_verdict": rule_verdict,
        "cross_check": final_verdict,
        "paths_agree": source == "verified",
        "agreement_source": source,
    }


def write_layer_metrics(
    run_dir: Path,
    *,
    task_id: str,
    url: str,
    start_time: str,
    end_time: str,
    claude_result: dict,
    parsed: dict,
    rule_verdict,
    rule_trace,
    final_verdict,
    intended: dict,
    secrets: list[str] | None = None,
    screenshot_dir=None,
    raw_output: str = "",
) -> Path:
    """Persist raw output (redacted) + layer_metrics.json; return metrics path."""
    run_dir = Path(run_dir)

    passwords = list(secrets or ())
    passwords.extend(value for key, value in intended.items() if "password" in key.lower())
    redactor = OutputRedactor(passwords, parsed.get("observations"))
    if raw_output:
        (run_dir / "raw_claude_output.txt").write_text(
            redactor.text(raw_output), encoding="utf-8", errors="replace"
        )

    wait = _captcha_wait_seconds(parsed)
    duration = claude_result.get("duration_seconds")
    record = {
        "task_id": task_id,
        "target_url": url,
        "start_time": start_time,
        "end_time": end_time,
        "llm_backend": _backend_info(),
        "captcha_wait_seconds": wait,
        "effective_duration_s": (
            round(duration - wait, 1)
            if duration is not None and wait is not None and wait <= duration else None
        ),
        "llm_call": {
            "attempts": claude_result.get("attempts"),
            "return_code": claude_result.get("return_code"),
            "backend": claude_result.get("backend", "official"),
            "duration_seconds": round(claude_result.get("duration_seconds", 0), 1),
            "api_duration_seconds": claude_result.get("api_duration_seconds"),
            "num_turns": claude_result.get("num_turns"),
            "usage": claude_result.get("usage"),
            "model_usage": claude_result.get("model_usage"),
            "total_cost_usd": claude_result.get("total_cost_usd"),
        },
        "layer1_form_fill": _layer1_form_fill(parsed.get("observations"), intended),
        "layer2_state_recognition": _layer2_state_recognition(parsed, screenshot_dir),
        "layer3_rule_engine": _layer3_rule_engine(rule_verdict, rule_trace),
        "layer4_final_verdict": _layer4_final_verdict(parsed, rule_verdict, final_verdict),
    }

    metrics_path = run_dir / "layer_metrics.json"
    metrics_path.write_text(
        json.dumps(redactor.data(record), ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    return metrics_path
