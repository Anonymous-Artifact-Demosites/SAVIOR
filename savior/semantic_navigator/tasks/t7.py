#!/usr/bin/env python3
"""T7 — First-party Registration DoS."""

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
    compile_t7_report,
    compile_t7_result,
    strip_structured_blocks,
    write_report_file,
)
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_domain_name, get_secure_input
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T7")


def show_menu():
    """Show website selection menu"""
    websites = {
        "1": {"Name": "Example RP", "Url": "https://rp.example.invalid"},
    }

    print("\n" + "=" * 40)
    print("Test - T7")
    print("=" * 40)
    print("\nPlease select a website to test:")

    for key in sorted(websites.keys()):
        site = websites[key]
        print(f"{key}. {site['Name']} ({site['Url']})")

    print("0. Custom URL")
    print("q. Quit")
    print("=" * 40)

    return websites


def main():
    target_url = None

    if len(sys.argv) >= 2:
        target_url = sys.argv[1]
    else:
        websites = show_menu()

        while True:
            choice = input("\nEnter your choice: ").strip()

            if choice.lower() == "q":
                print("Exiting program")
                sys.exit(0)

            if choice == "0":
                target_url = input("Enter custom URL: ").strip()
                if target_url:
                    break
            elif choice in websites:
                target_url = websites[choice]["Url"]
                print(f"Selected: {websites[choice]['Name']} - {target_url}")
                break
            else:
                print("Invalid choice, please try again")

    if not target_url:
        print("Error: No URL provided", file=sys.stderr)
        print("Usage: python t7.py <URL>", file=sys.stderr)
        print("Example: python t7.py https://rp.example.invalid", file=sys.stderr)
        sys.exit(1)

    domain = get_domain_name(target_url)

    print("\nPlease enter credentials for T7 test:")
    email = os.environ.get("SAVIOR_EMAIL") or input("Email (for duplicate registration test): ")
    password_1 = os.environ.get("SAVIOR_PASSWORD_1") or get_secure_input("Password 1 (first registration attempt)")
    password_2 = os.environ.get("SAVIOR_PASSWORD_2") or get_secure_input("Password 2 (second registration attempt)")

    result_folder = Path("T7")
    result_folder.mkdir(exist_ok=True)

    result_file = result_folder / f"{domain}.txt"
    exist_file = result_folder / "exist.txt"

    start_time = datetime.now()
    start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")

    variables = {
        "target_url": target_url,
        "email": email,
        "password_1": password_1,
        "password_2": password_2,
    }
    prompt = construct_prompt("T7", variables)

    print("\n" + "=" * 40)
    print("Test - T7")
    print("=" * 40)
    print(f"Target URL: {target_url}")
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
        try:
            _inc = Path("T7") / "INCONCLUSIVE"
            _inc.mkdir(parents=True, exist_ok=True)
            (_inc / f"{domain}.txt").write_text(
                "STATUS: T7_INCONCLUSIVE\n"
                f"URL: {target_url}\n"
                f"Reason: no parseable verdict (attempts exhausted): {e}\n",
                encoding="utf-8")
            print(f"Recorded T7_INCONCLUSIVE for {target_url}")
        except Exception:
            pass
        sys.exit(1)

    output = result["output"]


    end_time = datetime.now()
    end_time_str = end_time.strftime("%Y-%m-%d %H:%M:%S")
    duration = end_time - start_time

    parsed = parse_output("T7", output)
    passwords = [password_1, password_2]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T7", parsed["observations"], trace=rule_trace)
    final_verdict = cross_check(get_task_config("T7"), rule_verdict, parsed["verdict"])

    if rule_verdict is None and parsed["observations"] and final_verdict.get("source") == "llm_only":
        final_verdict["requires_manual_review"] = True
        final_verdict["note"] += "; rule engine indeterminate on parsed observations"

    evidence = capture_evidence("T7", output, parsed["observations"], final_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T7", target_url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T7",
            url=target_url,
            start_time=start_time_str,
            end_time=end_time_str,
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict=final_verdict,
            intended={"Email": email, "Password": password_1,
                      "Password2": password_2},
            secrets=passwords,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    status_match = re.search(r"STATUS:\s*(T7_VULN|T7_SAFE|T7_N/A|T7_INCONCLUSIVE)", output)
    regex_status = status_match.group(1) if status_match else "T7_INCONCLUSIVE"
    status = final_verdict.get("status") or parsed.get("llm_status") or regex_status

    duration_str = f"{int(duration.total_seconds() // 3600):02d}:{int((duration.total_seconds() % 3600) // 60):02d}:{int(duration.total_seconds() % 60):02d}"
    clean_output = strip_structured_blocks(output)
    result_content = compile_t7_result(
        target_url=target_url,
        domain=domain,
        test_date=datetime.now().strftime("%Y-%m-%d"),
        start_time_str=start_time_str,
        end_time_str=end_time_str,
        duration_str=duration_str,
        email=email,
        status=status,
        output=clean_output,
        cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
        observations=parsed["observations"],
    )

    result_file.write_text(redactor.text(result_content), encoding="utf-8")

    if status == "T7_VULN":
        exist_entry = f"[{end_time_str}] {target_url}\n"
        with exist_file.open("a", encoding="utf-8") as f:
            f.write(exist_entry)

        reports_folder = result_folder / "reports"
        reports_folder.mkdir(exist_ok=True)

        vuln_analysis_match = re.search(r"VULN_ANALYSIS_START(.*?)VULN_ANALYSIS_END", output, re.DOTALL | re.IGNORECASE)
        vuln_analysis = vuln_analysis_match.group(1).strip() if vuln_analysis_match else "No vulnerability analysis provided"

        report_content = compile_t7_report(
            target_url=target_url,
            domain=domain,
            start_time_str=start_time_str,
            end_time_str=end_time_str,
            duration_str=duration_str,
            status=status,
            email=email,
            output=clean_output,
            vuln_analysis=vuln_analysis,
            cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
            observations=parsed["observations"],
        )
        report_file = reports_folder / f"{domain}_report.txt"
        report_file.write_text(redactor.text(report_content), encoding="utf-8")
        print(f"Vulnerability report saved to: {report_file}")

    print("\n" + "=" * 40)
    print("Test Summary - T7: First-party Registration DoS")
    print("=" * 40)

    if status == "T7_VULN":
        status_desc = "VULNERABLE - Identifier locked before verification; legitimate owner blocked from re-registering (registration DoS)"
    elif status == "T7_SAFE":
        status_desc = "SAFE - Second registration with the same email is allowed; no premature identifier lock"
    elif status == "T7_N/A":
        status_desc = "N/A - No first-party registration flow; the duplicate-registration vector does not apply"
    elif status == "T7_INCONCLUSIVE":
        status_desc = "INCONCLUSIVE - Could not establish a fresh unverified registration or observe the second-attempt response"
    else:
        status_desc = "UNKNOWN"

    print(f"Status: {status}")
    print(f"Description: {status_desc}")
    print(f"Duration: {duration_str}")
    print(f"Result saved to: {result_file}")

    if status == "T7_VULN":
        print(f"URL recorded in: {exist_file}")

    print("=" * 40)

    sys.exit(0)


if __name__ == "__main__":
    main()
