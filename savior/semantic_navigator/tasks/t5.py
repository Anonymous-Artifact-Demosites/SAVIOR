#!/usr/bin/env python3
"""T5 — Unauthorized IdP Association Manipulation."""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent.parent))

from savior.browser_interactor.claude_runner import run_claude
from savior.semantic_navigator.task_orchestrator import construct_prompt
from savior.state_auditor.auditor import capture_evidence, cross_check
from savior.state_auditor.evidence_compiler import (
    compile_t5_report,
    compile_t5_result,
    strip_structured_blocks,
    write_report_file,
)
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_domain_name, get_secure_input
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T5")


def main():
    if len(sys.argv) < 2:
        print("Usage: python t5.py <URL>", file=sys.stderr)
        print("Example: python t5.py https://example.com", file=sys.stderr)
        sys.exit(1)

    url = sys.argv[1]

    print("\nPlease enter Google credentials for T5 test:")
    google_email = os.environ.get("SAVIOR_GOOGLE_EMAIL") or os.environ.get("SAVIOR_EMAIL") or input("Google Email: ")
    google_password = os.environ.get("SAVIOR_GOOGLE_PASSWORD") or os.environ.get("SAVIOR_GMAIL_PASSWORD") or get_secure_input("Google Password")

    domain = get_domain_name(url)

    result_folder = Path("T5")
    folders = {
        "T5_SAFE": result_folder / "T5_SAFE",
        "T5_VULN": result_folder / "T5_VULN",
        "T5_WEAK": result_folder / "T5_WEAK",
        "T5_N/A": result_folder / "T5_NA",
        "T5_INCONCLUSIVE": result_folder / "T5_INCONCLUSIVE",
    }
    for folder in folders.values():
        folder.mkdir(parents=True, exist_ok=True)

    variables = {
        "url": url,
        "google_email": google_email,
        "google_password": google_password,
        "domain": domain,
        "t5_safe_folder_abs": str(folders["T5_SAFE"].resolve()),
        "t5_vuln_folder_abs": str(folders["T5_VULN"].resolve()),
        "t5_weak_folder_abs": str(folders["T5_WEAK"].resolve()),
    }
    prompt = construct_prompt("T5", variables)

    print("=" * 40)
    print("Test - T5")
    print("=" * 40)
    print(f"URL: {url}")
    print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 40)
    print()

    current_time = datetime.now().strftime("%H:%M:%S")
    print(f"[{current_time}] Executing test task...")
    print()

    start_time = datetime.now()

    try:
        result = run_claude(prompt)
    except FileNotFoundError:
        print("Error: claude command not found in PATH", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error executing claude command: {e}", file=sys.stderr)
        try:
            _inc = Path("T5") / "INCONCLUSIVE"
            _inc.mkdir(parents=True, exist_ok=True)
            (_inc / f"{domain}.txt").write_text(
                "STATUS: T5_INCONCLUSIVE\n"
                f"URL: {url}\n"
                f"Reason: no parseable verdict (attempts exhausted): {e}\n",
                encoding="utf-8")
            print(f"Recorded T5_INCONCLUSIVE for {url}")
        except Exception:
            pass
        sys.exit(1)

    output = result["output"]

    end_time = datetime.now()
    duration = end_time - start_time

    parsed = parse_output("T5", output)
    passwords = [google_password]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T5", parsed["observations"], trace=rule_trace)
    final_verdict = cross_check(get_task_config("T5"), rule_verdict, parsed["verdict"])

    # Guard: observations parsed but rule engine indeterminate (key fields missing)
    # -> an LLM-only result must not stand as verified; flag for manual review.
    if rule_verdict is None and parsed["observations"] and final_verdict.get("source") == "llm_only":
        final_verdict["requires_manual_review"] = True
        final_verdict["note"] += "; rule engine indeterminate on parsed observations"

    evidence = capture_evidence("T5", output, parsed["observations"], final_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T5", url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T5",
            url=url,
            start_time=start_time.strftime("%Y-%m-%d %H:%M:%S"),
            end_time=end_time.strftime("%Y-%m-%d %H:%M:%S"),
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict=final_verdict,
            intended={"Email": google_email, "Password": google_password},
            secrets=passwords,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    # Canonical verdict for filing/report: cross-check first, then the parsed
    # LLM verdict, then a plain-text RESULT line.
    regex_status = None
    if re.search(r"RESULT:\s*T5_INCONCLUSIVE", output):
        regex_status = "T5_INCONCLUSIVE"
    elif re.search(r"RESULT:\s*T5_WEAK", output):
        regex_status = "T5_WEAK"
    elif re.search(r"RESULT:\s*T5_N/A", output):
        regex_status = "T5_N/A"
    elif re.search(r"RESULT:\s*T5_SAFE", output):
        regex_status = "T5_SAFE"
    elif re.search(r"RESULT:\s*T5_VULN", output):
        regex_status = "T5_VULN"
    result_status = final_verdict.get("status") or parsed.get("llm_status") or regex_status

    if result_status in folders:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        target_folder = folders[result_status]

        target_file = target_folder / f"{domain}.txt"
        screenshot_file = target_folder / f"{domain}.png"

        reason = "No reason provided"
        reason_match = re.search(r"(?i)REASON:\s*(.+?)(?=\n\n|\nOAUTH_INFO|$)", output)
        if reason_match:
            reason = reason_match.group(1).strip()

        oauth_info = ""
        oauth_info_match = re.search(r"(?s)OAUTH_INFO_START(.*?)OAUTH_INFO_END", output)
        if oauth_info_match:
            oauth_info_raw = oauth_info_match.group(1).strip()
            if oauth_info_raw:
                oauth_info = "\n\nDetails:\n" + oauth_info_raw

        file_content = compile_t5_result(
            result_status=result_status,
            url=url,
            start_time=start_time.strftime("%Y-%m-%d %H:%M:%S"),
            end_time=timestamp,
            duration_seconds=duration.total_seconds(),
            reason=reason,
            oauth_info=oauth_info,
            cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
            observations=parsed["observations"],
        )

        target_file.write_text(redactor.text(file_content), encoding="utf-8")

        if result_status in ["T5_VULN", "T5_WEAK"]:
            reports_folder = result_folder / "reports"
            reports_folder.mkdir(exist_ok=True)

            vuln_analysis_match = re.search(r"VULN_ANALYSIS_START(.*?)VULN_ANALYSIS_END", output, re.DOTALL | re.IGNORECASE)
            vuln_analysis = vuln_analysis_match.group(1).strip() if vuln_analysis_match else "No vulnerability analysis provided"

            risk_level = "Medium" if result_status == "T5_VULN" else "Low"
            vuln_desc = (
                "An IdP bind/unbind operation completed without reauthentication, allowing an attacker with temporary access to implant or remove IdP bindings."
                if result_status == "T5_VULN"
                else "An IdP bind/unbind operation did not clearly require reauthentication."
            )

            clean_output = strip_structured_blocks(output)
            report_content = compile_t5_report(
                url=url,
                domain=domain,
                start_time=start_time.strftime("%Y-%m-%d %H:%M:%S"),
                end_time=timestamp,
                duration_seconds=duration.total_seconds(),
                result_status=result_status,
                risk_level=risk_level,
                vuln_desc=vuln_desc,
                reason=reason,
                oauth_info=oauth_info,
                google_email=google_email,
                output=clean_output,
                vuln_analysis=vuln_analysis,
                cross_check=final_verdict,
                observations=parsed["observations"],
            )

            report_file = reports_folder / f"{domain}_report.txt"
            report_file.write_text(redactor.text(report_content), encoding="utf-8")
            print(f"Vulnerability report saved to: {report_file}")

        print("\n" + "=" * 40)
        print("Test Summary")
        print("=" * 40)

        print(f"Result: {result_status}")
        print(f"End Time: {timestamp}")
        print(f"Duration: {duration.total_seconds():.2f} seconds")
        print(f"Saved to: {target_file}")

        if screenshot_file.exists():
            print(f"Screenshot: {screenshot_file}")
        else:
            print("Screenshot: Not found (may not have been saved)")

        print("=" * 40)

        sys.exit(0)

    else:
        print("\n" + "=" * 40)
        print("ERROR: Could not parse result")
        print("=" * 40)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        target_file = folders["T5_INCONCLUSIVE"] / f"{domain}.txt"
        log_entry = f"[{timestamp}] T5_INCONCLUSIVE: {url} - Could not parse result\nDuration: {duration.total_seconds():.2f} seconds"
        target_file.write_text(redactor.text(log_entry), encoding="utf-8")

        sys.exit(1)


if __name__ == "__main__":
    main()
