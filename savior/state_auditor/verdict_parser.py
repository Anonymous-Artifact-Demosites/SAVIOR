"""Structured and plain-text output parsing for SAVIOR tasks."""

from __future__ import annotations

import json
import re

from .invariants import get_task_config


def _extract_block(tag: str, raw_output: str) -> str | None:
    pattern = rf"<{tag}>\s*(.*?)\s*</{tag}>"
    match = re.search(pattern, raw_output, re.DOTALL | re.IGNORECASE)
    if not match:
        return None
    return match.group(1).strip()


def _normalize_t3t4_observations(observations: dict | None) -> dict | None:
    """Normalize flat LLM observation fields into the canonical task_specific.* schema.

    The rule engine reads ``task_specific.email_change_succeeded`` etc.; some
    backends emit the same facts as flat top-level keys (e.g. ``change_completed``,
    ``session_after_change``).  Values are only ever *mapped*, never invented:
    absent/undecodable fields are simply left out.
    """
    if not isinstance(observations, dict):
        return observations
    existing = observations.get("task_specific")
    if isinstance(existing, dict) and existing:
        return observations

    def _bool(v):
        if isinstance(v, bool):
            return v
        if v is None:
            return None
        s = str(v).strip().lower()
        if s in ("true", "yes", "1", "persisted", "required", "sent"):
            return True
        if s in ("false", "no", "0", "terminated", "invalidated",
                 "not required", "not sent", "not_required", "not_sent"):
            return False
        return None

    flat = observations
    ts: dict = {}

    found = _bool(flat.get("email_change_found"))
    if found is None and flat.get("email_change_location"):
        found = True
    if found is not None:
        ts["email_change_found"] = found

    for canon, aliases in (
        ("login_succeeded", ("login_succeeded",)),
        ("email_change_succeeded", ("email_change_succeeded", "change_completed")),
        ("old_email_verification_required", ("old_email_verification_required",)),
        ("new_email_verification_required", ("new_email_verification_required",)),
        ("session_persisted_after_change", ("session_persisted_after_change", "session_after_change")),
    ):
        for alias in aliases:
            if alias in flat:
                b = _bool(flat[alias])
                if b is not None:
                    ts[canon] = b
                    break

    if not ts:
        return observations
    merged = dict(flat)
    merged["task_specific"] = ts
    return merged


def _normalize_t7_observations(observations: dict | None) -> dict | None:
    """Normalize flat LLM observation fields into the canonical task_specific.* schema.

    The rule engine reads ``task_specific.second_registration_allowed``; some
    backends instead report ``duplicate_detected`` (inverted).  Values are
    only ever *mapped*, never invented.
    """
    if not isinstance(observations, dict):
        return observations
    existing = observations.get("task_specific")
    if isinstance(existing, dict) and existing:
        return observations

    allowed = None
    if "second_registration_allowed" in observations:
        v = observations["second_registration_allowed"]
        allowed = v if isinstance(v, bool) else None
    if allowed is None and "duplicate_detected" in observations:
        dup = observations["duplicate_detected"]
        if isinstance(dup, bool):
            allowed = not dup
    if allowed is None:
        return observations
    merged = dict(observations)
    merged["task_specific"] = {"second_registration_allowed": allowed}
    return merged


def _repair_observations_json(text: str) -> str | None:
    """Best-effort repair of common LLM JSON slips.

    Returns the repaired text, or None if nothing was changed.  Handles:
    - bare unquoted scalar values (e.g. ``"step": 6a,`` -> ``"step": "6a",``),
      without touching true/false/null/numbers;
    - trailing commas before ``}`` or ``]``.
    """
    repaired = re.sub(
        r':\s*([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z][A-Za-z0-9._-]*)(\s*[,}\]])',
        lambda m: f': "{m.group(1)}"{m.group(2)}'
        if m.group(1).lower() not in ("true", "false", "null")
        else m.group(0),
        text,
    )
    repaired = re.sub(r",(\s*[}\]])", r"\1", repaired)
    return repaired if repaired != text else None


def _parse_verdict_block(verdict_text: str | None, task_id: str = "") -> dict | None:
    if not verdict_text:
        return None

    confidence_match = re.search(r"^\s*CONFIDENCE:\s*(.+?)\s*$", verdict_text, re.MULTILINE)
    reasoning_match = re.search(r"^\s*REASONING:\s*(.+?)\s*$", verdict_text, re.MULTILINE)

    if task_id.upper() == "T3_T4":
        t3_match = re.search(r"^\s*STATUS_T3:\s*(.+?)\s*$", verdict_text, re.MULTILINE)
        t4_match = re.search(r"^\s*STATUS_T4:\s*(.+?)\s*$", verdict_text, re.MULTILINE)
        if t3_match or t4_match:
            return {
                "status": t3_match.group(1).strip() if t3_match else None,
                "status_t3": t3_match.group(1).strip() if t3_match else None,
                "status_t4": t4_match.group(1).strip() if t4_match else None,
                "confidence": confidence_match.group(1).strip() if confidence_match else None,
                "reasoning": reasoning_match.group(1).strip() if reasoning_match else None,
            }

    status_match = re.search(r"^\s*(?:STATUS|RESULT):\s*(.+?)\s*$", verdict_text, re.MULTILINE)
    if not status_match:
        # Try STATUS_T3 when the combined task identifier is unavailable.
        status_match = re.search(r"^\s*STATUS_T3:\s*(.+?)\s*$", verdict_text, re.MULTILINE)
    if not status_match:
        return None

    return {
        "status": status_match.group(1).strip(),
        "confidence": confidence_match.group(1).strip() if confidence_match else None,
        "reasoning": reasoning_match.group(1).strip() if reasoning_match else None,
    }


def _extract_legacy_status(task_id: str, raw_output: str) -> str | None:
    """Extract plain-text STATUS/RESULT using task-specific regex.

    Each task has its own output format. This dispatch table holds the
    per-task STATUS/RESULT regex patterns.
    """
    normalized = task_id.upper()

    if normalized == "T1_STEP1":
        m = re.search(r"\*{0,2}STATUS:\*{0,2}\s*(SUCCESS|SAFE|DOUBT|N/A|FAIL)", raw_output, re.IGNORECASE)
        return m.group(1).upper() if m else None

    if normalized == "T1_STEP2":
        m = re.search(r"\*{0,2}STATUS:\*{0,2}\s*(SUCCESS|SAFE|N/A|FAIL)", raw_output, re.IGNORECASE)
        return m.group(1).upper() if m else None

    if normalized == "T2":
        m = re.search(r"RESULT:\s*(T2_VULN|T2_SAFE|T2_N/A|T2_INCONCLUSIVE)", raw_output)
        return m.group(1) if m else None

    # T3_T4: strip all asterisks, match STATUS_T3/T4, longer match first
    if normalized == "T3_T4":
        cleaned = re.sub(r"\*", "", raw_output)
        t3 = None
        if re.search(r"STATUS_T3[:\s]+T3_UNCERTAIN", cleaned):
            t3 = "T3_UNCERTAIN"
        elif re.search(r"STATUS_T3[:\s]+T3_INCONCLUSIVE", cleaned):
            t3 = "T3_INCONCLUSIVE"
        elif re.search(r"STATUS_T3[:\s]+T3_SAFE", cleaned):
            t3 = "T3_SAFE"
        elif re.search(r"STATUS_T3[:\s]+T3_VULN\b", cleaned):
            t3 = "T3_VULN"
        elif re.search(r"STATUS_T3[:\s]+T3_N/A", cleaned):
            t3 = "T3_N/A"
        # Return T3 status as primary (T4 extracted separately by entry point)
        return t3

    # T5: uses RESULT:, match T5_WEAK before T5_VULN (order matters)
    if normalized == "T5":
        if re.search(r"RESULT:\s*T5_INCONCLUSIVE", raw_output):
            return "T5_INCONCLUSIVE"
        elif re.search(r"RESULT:\s*T5_WEAK", raw_output):
            return "T5_WEAK"
        elif re.search(r"RESULT:\s*T5_N/A", raw_output):
            return "T5_N/A"
        elif re.search(r"RESULT:\s*T5_SAFE", raw_output):
            return "T5_SAFE"
        elif re.search(r"RESULT:\s*T5_VULN", raw_output):
            return "T5_VULN"
        return None

    task_config = get_task_config(task_id)
    pattern = task_config.get("llm_status_pattern")
    if not pattern:
        return None
    match = re.search(pattern, raw_output)
    if not match:
        return None
    return match.group(1).strip()


def _extract_legacy_extra(task_id: str, raw_output: str) -> dict:
    """Extract task-specific extra fields from raw output."""
    normalized = task_id.upper()
    extra = {}

    if normalized == "T1_STEP2":
        m = re.search(r"\*{0,2}OAUTH_IDPS:\*{0,2}\s*(.+?)(?:\r?\n|$)", raw_output, re.IGNORECASE)
        if m:
            extra["idps"] = re.sub(r"^\*+|\*+$", "", m.group(1).strip())
        m = re.search(r"(?s)\*{0,2}ACCOUNT_INFO_START\*{0,2}(.*?)\*{0,2}ACCOUNT_INFO_END\*{0,2}", raw_output, re.IGNORECASE)
        if m:
            extra["account_info"] = m.group(1).strip()
        m = re.search(r"\*{0,2}REASON:\*{0,2}\s*(.+?)(?:\r?\n|$)", raw_output, re.IGNORECASE)
        if m:
            extra["fail_reason"] = re.sub(r"^\*+|\*+$", "", m.group(1).strip())

    elif normalized == "T2":
        for phase in ["PHASE1", "PHASE2", "PHASE3"]:
            m = re.search(rf"{phase}:\s*(.+)", raw_output)
            if m:
                extra[phase.lower()] = m.group(1).strip()

    elif normalized == "T3_T4":
        # Extract T4 status. T3 is stored in the main status field.
        cleaned = re.sub(r"\*", "", raw_output)
        if re.search(r"STATUS_T4[:\s]+T4_UNCERTAIN", cleaned):
            extra["status_t4"] = "T4_UNCERTAIN"
        elif re.search(r"STATUS_T4[:\s]+T4_INCONCLUSIVE", cleaned):
            extra["status_t4"] = "T4_INCONCLUSIVE"
        elif re.search(r"STATUS_T4[:\s]+T4_SAFE", cleaned):
            extra["status_t4"] = "T4_SAFE"
        elif re.search(r"STATUS_T4[:\s]+T4_VULN\b", cleaned):
            extra["status_t4"] = "T4_VULN"
        elif re.search(r"STATUS_T4[:\s]+T4_N/A", cleaned):
            extra["status_t4"] = "T4_N/A"

    return extra


def parse_output(task_id: str, raw_output: str) -> dict:
    """Parse Claude output into structured observations, verdict, and evidence blocks.

    For T3_T4 (dual-verdict task), the returned dict includes:
    - llm_status: explicitly None — prevents callers from accidentally
      using a partial (T3-only) value
    - llm_status_t3, llm_status_t4: the two individual statuses
    - is_dual_verdict: True — callers MUST check this flag and use
      llm_status_t3/t4 instead of llm_status when True
    """
    observations = None
    observations_error = None
    observations_valid = False
    observations_repaired = False

    observations_text = _extract_block("observations", raw_output)
    if observations_text is not None:
        try:
            observations = json.loads(observations_text)
            observations_valid = True
        except json.JSONDecodeError as exc:
            observations_error = str(exc)
            repaired_text = _repair_observations_json(observations_text)
            if repaired_text is not None:
                try:
                    observations = json.loads(repaired_text)
                    observations_valid = True
                    observations_repaired = True
                    observations_error = f"{exc} (auto-repaired)"
                except json.JSONDecodeError:
                    pass

    if task_id.upper() == "T3_T4":
        observations = _normalize_t3t4_observations(observations)
    elif task_id.upper() == "T7":
        observations = _normalize_t7_observations(observations)

    verdict_text = _extract_block("verdict", raw_output)
    verdict = _parse_verdict_block(verdict_text, task_id=task_id)

    legacy_status = _extract_legacy_status(task_id, raw_output)
    if verdict is None and legacy_status is not None:
        verdict = {
            "status": legacy_status,
            "confidence": None,
            "reasoning": None,
        }

    llm_status = verdict["status"] if verdict else legacy_status
    llm_status_t3 = verdict.get("status_t3") if verdict else None
    llm_status_t4 = verdict.get("status_t4") if verdict else None

    legacy_extra = _extract_legacy_extra(task_id, raw_output)

    if llm_status_t3 is None and legacy_status is not None and task_id.upper() == "T3_T4":
        llm_status_t3 = legacy_status
    if llm_status_t4 is None and "status_t4" in legacy_extra:
        llm_status_t4 = legacy_extra["status_t4"]

    # Flag for callers: if True, use llm_status_t3/t4 instead of llm_status
    is_dual_verdict = llm_status_t3 is not None or llm_status_t4 is not None

    # For dual-verdict tasks, llm_status is explicitly None to prevent
    # callers from accidentally using a partial (T3-only) value.
    if is_dual_verdict:
        llm_status = None

    return {
        "observations": observations,
        "observations_text": observations_text,
        "observations_valid": observations_valid,
        "observations_repaired": observations_repaired,
        "observations_error": observations_error,
        "verdict": verdict,
        "verdict_text": verdict_text,
        "evidence_text": _extract_block("evidence", raw_output),
        "legacy_status": legacy_status,
        "legacy_extra": legacy_extra,
        "llm_status": llm_status,
        "llm_status_t3": llm_status_t3,
        "llm_status_t4": llm_status_t4,
        "is_dual_verdict": is_dual_verdict,
        "raw_output": raw_output,
    }
