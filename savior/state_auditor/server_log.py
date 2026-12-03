"""Evaluate T4 and T5 from a relying party's local server audit export."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

from .auditor import cross_check


def _identifier(value):
    return isinstance(value, str) and bool(value.strip())


def _account_events(export):
    if not isinstance(export, dict) or not _identifier(export.get("account")):
        raise ValueError("Expected a JSON object with a nonempty account identifier.")
    if not isinstance(export.get("events"), list):
        raise ValueError("Expected an events array.")

    by_sequence = {}
    for event in export["events"]:
        if not isinstance(event, dict) or not _identifier(event.get("account")):
            raise ValueError("Each event must identify its account.")
        if event["account"] != export["account"]:
            continue
        sequence = event.get("seq")
        if type(sequence) is not int or sequence < 0 or not _identifier(event.get("event")):
            raise ValueError("Each in-scope event needs an event name and a nonnegative integer seq.")
        if sequence in by_sequence and by_sequence[sequence] != event:
            raise ValueError("Distinct events for one account have the same seq.")
        by_sequence[sequence] = event
    return [by_sequence[key] for key in sorted(by_sequence)]


def _session_ids(change, field):
    values = change.get(field)
    if values is None:
        return set()
    if not isinstance(values, list) or not all(_identifier(value) for value in values):
        raise ValueError(f"{field} must be an array of session references.")
    return set(values)


def _t4(events):
    changes = [row for row in events if row["event"] in ("password_reset", "identifier_changed")]
    if len(changes) != 1:
        return "INCONCLUSIVE", "The export must cover one committed credential change."

    change = changes[0]
    active = _session_ids(change, "active_sessions")
    revoked = _session_ids(change, "revoked_sessions")
    prior = active | {
        row["session"] for row in events
        if row["seq"] < change["seq"] and row["event"] == "session_started"
        and _identifier(row.get("session"))
    }
    restarted = {
        row["session"] for row in events
        if row["seq"] > change["seq"] and row["event"] == "session_started"
        and _identifier(row.get("session")) and row["session"] in prior
    }
    unidentified_access = False
    for row in events:
        if row["seq"] <= change["seq"] or row["event"] != "access_allowed":
            continue
        session = row.get("session")
        if not _identifier(session) or session in restarted:
            unidentified_access = True
        elif session in prior:
            return "VULN", "The server authorized a protected request under a pre-change session."
    if active and active <= revoked and not unidentified_access:
        return "SAFE", "The credential change revoked every session in the pre-change inventory."
    return "INCONCLUSIVE", "The record establishes neither continued access nor complete revocation."


def _t5(events):
    operations = {"idp_bound", "idp_unbound"}
    decisions = defaultdict(list)
    commits = defaultdict(list)
    covered = set()
    incomplete = False
    for row in events:
        kind = row["event"]
        request = row.get("request")
        if not _identifier(request):
            if kind in operations or kind == "reauth_decision":
                incomplete = True
            continue
        if kind == "reauth_decision":
            decisions[request].append(row)
        elif kind in operations:
            commits[request].append(row)

    for request, rows in commits.items():
        if len(rows) != 1:
            incomplete = True
            continue
        commit = rows[0]
        gate = decisions[request]
        if len(gate) != 1 or gate[0]["seq"] >= commit["seq"]:
            incomplete = True
            continue
        decision = gate[0].get("decision")
        if decision == "waived":
            return "VULN", f"The server committed {commit['event']} after waiving reauthentication for that request."
        if decision == "verified":
            covered.add(commit["event"])
        else:
            incomplete = True
    if covered == operations and not incomplete:
        return "SAFE", "Every recorded binding and unbinding commit had a verified reauthentication decision."
    return "INCONCLUSIVE", "A committed operation or its matching reauthentication decision is missing or ambiguous."


def evaluate_server_log(task, export):
    events = _account_events(export)
    if task == "T4":
        outcome, reason = _t4(events)
    elif task == "T5":
        outcome, reason = _t5(events)
    else:
        raise ValueError("Expected T4 or T5.")
    verdict = cross_check({}, {"status": f"{task}_{outcome}"}, None)
    verdict["note"] = reason
    return verdict


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score a local relying-party audit export.")
    parser.add_argument("task", choices=("T4", "T5"))
    parser.add_argument("file", type=Path, help="Local JSON export for one audit scope")
    args = parser.parse_args(argv)
    try:
        with args.file.open(encoding="utf-8-sig") as stream:
            result = evaluate_server_log(args.task, json.load(stream))
    except (OSError, ValueError) as error:
        parser.exit(2, f"Cannot evaluate server audit export: {error}\n")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
