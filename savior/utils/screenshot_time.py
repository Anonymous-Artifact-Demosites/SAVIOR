"""Screenshot-time extraction from Claude Code session transcripts.

Given a Claude Code session ID, the helper reads the
full session transcript (all messages with UTC timestamps, tool calls paired
with their results) from::

    ~/.claude/projects/<cwd-slug>/<session_id>.jsonl

This module replays a transcript and measures how much wall time the agent
spent inside screenshot tool calls (``mcp__playwright__browser_take_screenshot``
— matched case-insensitively on any tool name containing "screenshot"), plus a
per-call timeline.  Duration of one call = timestamp(tool_result) -
timestamp(tool_use), paired by ``tool_use_id``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path


def _projects_dir() -> Path:
    return Path(os.path.expanduser("~")) / ".claude" / "projects"


def find_transcript(session_id: str, extra_roots: list | None = None) -> Path | None:
    """Locate the transcript jsonl for a session id (searches all cwds)."""
    if not session_id:
        return None
    roots = [_projects_dir()] + list(extra_roots or [])
    for root in roots:
        if not root.exists():
            continue
        for candidate in root.glob(f"*/{session_id}.jsonl"):
            return candidate
    return None


def _ts(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def screenshot_stats(session_id: str, extra_roots: list | None = None) -> dict | None:
    """Return screenshot timing for a session, or None if transcript missing.

    Result keys: count, total_seconds, calls (list of {ts, seconds, name}),
    plus navigate/network/context totals for a coarse time breakdown:
    - browser_seconds: ALL playwright tool calls (navigation, clicks, typing…)
    - screenshot_seconds: subset that took screenshots
    - other_seconds: session wall time not covered by playwright calls
      (LLM thinking + API latency dominate this)
    """
    path = find_transcript(session_id, extra_roots)
    if path is None:
        return None

    uses: dict[str, dict] = {}
    first_ts = None
    last_ts = None
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            ts = _ts(rec.get("timestamp"))
            if ts is None:
                continue
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            rtype = rec.get("type")
            content = (rec.get("message") or {}).get("content") or []
            if not isinstance(content, list):
                continue
            for c in content:
                if not isinstance(c, dict):
                    continue
                if rtype == "assistant" and c.get("type") == "tool_use":
                    uses[c.get("id")] = {
                        "name": c.get("name") or "",
                        "start": ts,
                        "end": None,
                    }
                elif rtype == "user" and c.get("type") == "tool_result":
                    u = uses.get(c.get("tool_use_id"))
                    if u is not None and u["end"] is None:
                        u["end"] = ts

    shot_calls, browser_seconds = [], 0.0
    for u in uses.values():
        if u["end"] is None:
            continue
        dur = max(0.0, u["end"] - u["start"])
        if "playwright" in u["name"]:
            browser_seconds += dur
        if "screenshot" in u["name"].lower():
            shot_calls.append({"ts": u["start"], "seconds": round(dur, 2), "name": u["name"]})

    wall = (last_ts - first_ts) if (first_ts and last_ts) else None
    shot_total = round(sum(c["seconds"] for c in shot_calls), 1)
    return {
        "count": len(shot_calls),
        "screenshot_seconds": shot_total,
        "browser_seconds": round(browser_seconds, 1),
        "session_wall_seconds": round(wall, 1) if wall else None,
        "other_seconds": round(wall - browser_seconds, 1) if wall else None,
        "calls": shot_calls,
        "transcript": str(path),
    }


if __name__ == "__main__":
    import sys

    sid = sys.argv[1] if len(sys.argv) > 1 else None
    stats = screenshot_stats(sid)
    if stats is None:
        print(f"no transcript found for session {sid!r}")
        sys.exit(1)
    print(json.dumps({k: v for k, v in stats.items() if k != "calls"}, indent=2))
    for c in stats["calls"]:
        print(f"  {c['seconds']:6.1f}s  {c['name']}")
