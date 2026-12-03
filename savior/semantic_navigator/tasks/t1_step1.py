#!/usr/bin/env python3
"""T1 Step 1 — Implicit Pre-hijacking (Registration Phase)."""

from __future__ import annotations

import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent.parent))

from savior.browser_interactor.claude_runner import run_claude
from savior.semantic_navigator.task_orchestrator import construct_prompt
from savior.state_auditor.auditor import capture_evidence, cross_check
from savior.state_auditor.evidence_compiler import (
    compile_t1s1_report,
    compile_t1s1_result,
    strip_structured_blocks,
)
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_t1_credentials
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T1_STEP1")


def main():
    if len(sys.argv) < 2:
        print("Usage: python t1_step1.py <URL>", file=sys.stderr)
        print("Example: python t1_step1.py https://example.com", file=sys.stderr)
        sys.exit(1)

    url = sys.argv[1]

    creds = get_t1_credentials(url, step=1)
    email = creds["Email"]
    password = creds["Password"]  # Registration password
    username = creds["Username"]

    # Extract domain name from URL — uses raw urlparse (keeps dots), NOT get_domain_name
    try:
        parsed = urlparse(url)
        domain = parsed.hostname or url
        domain = re.sub(r"^www\.", "", domain)
    except Exception:
        domain = re.sub(r"[^a-zA-Z0-9-.]", "_", url)

    screenshot_folder = Path("T1_step1_Screenshots")
    domain_screenshot_folder = screenshot_folder / domain

    screenshot_folder.mkdir(exist_ok=True)
    domain_screenshot_folder.mkdir(exist_ok=True)

    absolute_screenshot_path = domain_screenshot_folder.resolve()
    start_time = datetime.now()
    start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")
    stopwatch_start = time.time()

    variables = {
        "url": url,
        "email": email,
        "password": password,
        "username": username,
        "screenshot_path": str(absolute_screenshot_path),
    }
    prompt = construct_prompt("T1_STEP1", variables)

    print("=" * 40)
    print("Test - T1")
    print("=" * 40)
    print(f"Target URL: {url}")
    print(f"Email: {email}")
    print(f"Start Time: {start_time_str}")
    print("=" * 40)
    print()

    current_time = datetime.now().strftime("%H:%M:%S")
    print(f"[{current_time}] Executing test task...")
    print()

    try:
        result = run_claude(prompt)
    except FileNotFoundError:
        print("Error: claude command not found in PATH", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error executing claude command: {e}", file=sys.stderr)
        sys.exit(1)

    stopwatch_end = time.time()
    end_time = datetime.now()
    end_time_str = end_time.strftime("%Y-%m-%d %H:%M:%S")
    duration_seconds = stopwatch_end - stopwatch_start
    duration = time.strftime("%H:%M:%S", time.gmtime(duration_seconds))

    output = result["output"]


    result_folder = Path("T1_step1_results")
    success_folder = result_folder / "success"
    doubt_folder = result_folder / "doubt"
    safe_folder = result_folder / "safe"
    na_folder = result_folder / "na"
    fail_folder = result_folder / "fail"

    for folder in [result_folder, success_folder, doubt_folder, safe_folder, na_folder, fail_folder]:
        folder.mkdir(exist_ok=True)

    parsed = parse_output("T1_STEP1", output)
    passwords = [password]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T1_STEP1", parsed["observations"], trace=rule_trace)
    final_verdict = cross_check(get_task_config("T1_STEP1"), rule_verdict, parsed["verdict"])
    evidence = capture_evidence("T1_STEP1", output, parsed["observations"], final_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T1_STEP1", url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T1_STEP1",
            url=url,
            start_time=start_time_str,
            end_time=end_time_str,
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict=final_verdict,
            intended={"Email": email, "Username": username, "Password": password},
            secrets=passwords,
            screenshot_dir=domain_screenshot_folder,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    status_match = re.search(r"\*{0,2}STATUS:\*{0,2}\s*(SUCCESS|SAFE|DOUBT|N/A|FAIL)", output, re.IGNORECASE)
    if status_match:
        status = status_match.group(1).upper()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        verify_match = re.search(r"VERIFICATION TEXT FOUND:\s*(.+)", output, re.IGNORECASE)
        if verify_match:
            verify_text = verify_match.group(1).strip()
            if verify_text.lower() != "none" and not verify_text.lower().startswith("none") and status == "SUCCESS":
                print()
                print("=" * 40)
                print("WARNING: Verification text detected but reported as SUCCESS!")
                print(f"Found text: {verify_text}")
                print("Overriding to DOUBT")
                print("=" * 40)
                status = "DOUBT"

        screenshot_count = 0
        screenshot_match = re.search(r"SCREENSHOTS_SAVED:\s*(\d+)", output, re.IGNORECASE)
        if screenshot_match:
            screenshot_count = int(screenshot_match.group(1))

        if status in ["SUCCESS", "DOUBT"]:
            mandatory_screenshots = [
                "register_email_verification_status.png",
                "register_user_info.png",
            ]

            missing_screenshots = []
            for screenshot in mandatory_screenshots:
                screenshot_path = domain_screenshot_folder / screenshot
                if not screenshot_path.exists():
                    missing_screenshots.append(screenshot)

            if missing_screenshots:
                print()
                print("=" * 40)
                print("WARNING: Missing mandatory screenshots:")
                for missing in missing_screenshots:
                    print(f"  - {missing}")
                print("=" * 40)

        if status in ["SUCCESS", "DOUBT"]:
            target_folder = success_folder if status == "SUCCESS" else doubt_folder
            target_file = target_folder / f"{domain}.txt"

            user_info_match = re.search(r"USER_INFO_START(.*?)USER_INFO_END", output, re.DOTALL | re.IGNORECASE)
            if user_info_match:
                user_info_raw = user_info_match.group(1).strip()

                # Filter: only remove lines that are COMPLETELY empty or have "(empty)" as value
                user_info_lines = []
                for line in user_info_raw.split("\n"):
                    line = line.strip()
                    if line:
                        field_match = re.match(r"^(.+?):\s*(.+)$", line)
                        if field_match:
                            field_value = field_match.group(2).strip()
                            if field_value and field_value != "(empty)":
                                user_info_lines.append(line)

                if user_info_lines:
                    user_info = "\n".join(user_info_lines)
                else:
                    user_info = "No additional user information available"
            else:
                user_info = "No user information collected"

            file_content = compile_t1s1_result(
                status=status,
                test_date=datetime.now().strftime("%Y-%m-%d"),
                start_time_str=start_time_str,
                end_time_str=end_time_str,
                duration=duration,
                url=url,
                email=email,
                username=username,
                user_info=user_info,
                cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
                observations=parsed["observations"],
            )

            with open(target_file, "w", encoding="utf-8") as f:
                f.write(redactor.text(file_content))

            print(f"\nDetailed info saved to: {target_file}")

            reports_folder = result_folder / "reports"
            reports_folder.mkdir(exist_ok=True)

            vuln_analysis_match = re.search(r"VULN_ANALYSIS_START(.*?)VULN_ANALYSIS_END", output, re.DOTALL | re.IGNORECASE)
            vuln_analysis = vuln_analysis_match.group(1).strip() if vuln_analysis_match else "No vulnerability analysis provided"

            clean_output = strip_structured_blocks(output)
            report_content = compile_t1s1_report(
                url=url,
                domain=domain,
                start_time_str=start_time_str,
                end_time_str=end_time_str,
                duration=duration,
                status=status,
                email=email,
                username=username,
                user_info=user_info,
                output=clean_output,
                vuln_analysis=vuln_analysis,
                cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
                observations=parsed["observations"],
            )

            report_file = reports_folder / f"{domain}_report.txt"
            with open(report_file, "w", encoding="utf-8") as f:
                f.write(redactor.text(report_content))
            print(f"Vulnerability report saved to: {report_file}")

        # Handle FAIL (tool failure) / SAFE (verification gate) / N/A (external blocker)
        else:
            target_file = fail_folder / "fail.txt"
            if status == "SAFE":
                target_file = safe_folder / f"{domain}.txt"
            elif status == "N/A":
                target_file = na_folder / f"{domain}.txt"
            log_entry = f"[{timestamp}] {url}\n"
            with open(target_file, "a", encoding="utf-8") as f:
                f.write(redactor.text(log_entry))

        print()
        print("=" * 40)
        print(f"Start Time    : {start_time_str}")
        print(f"End Time      : {end_time_str}")
        print(f"Duration      : {duration}")
        print(f"Test Date     : {datetime.now().strftime('%Y-%m-%d')}")
        print(f"Result saved to: {target_file}")
        if screenshot_count > 0:
            print(f"Screenshots ({screenshot_count}) saved to: {absolute_screenshot_path}")

        if status == "SUCCESS":
            print("Result: SUCCESS")
            print("Description: No email verification required")
            print("User info has been saved to the file")
            sys.exit(0)
        elif status == "DOUBT":
            print("Result: DOUBT")
            print("Description: Email verification pending but not blocking")
            print("User info has been saved to the file")
            sys.exit(0)
        elif status == "SAFE":
            print("Result: SAFE")
            print("Description: Email verification mandatory before access - no violation observed")
            sys.exit(0)
        elif status == "N/A":
            print("Result: N/A")
            print("Description: Registration prerequisite not met (external blocker)")
            sys.exit(0)
        elif status == "FAIL":
            print("Result: FAIL")
            print("Description: Test execution failed (tool/execution failure)")
            sys.exit(2)
        else:
            print(f"Result: UNEXPECTED STATUS - {status}")
            print("Please check output above for details")
            sys.exit(3)

        print("=" * 40)
    else:
        print()
        print("=" * 40)
        print("ERROR: Could not parse registration result")
        print("Output does not contain valid STATUS line")
        print("Expected: STATUS: SUCCESS or SAFE or DOUBT or N/A or FAIL")
        print("=" * 40)

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        target_file = fail_folder / "fail.txt"
        log_entry = f"[{timestamp}] {url} - ERROR: Could not parse STATUS\n"
        with open(target_file, "a", encoding="utf-8") as f:
            f.write(redactor.text(log_entry))
        print(f"Error logged to: {target_file}")

        sys.exit(2)


if __name__ == "__main__":
    main()
