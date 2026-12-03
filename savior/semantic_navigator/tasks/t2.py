#!/usr/bin/env python3
"""T2 — Unbound First-party Verification Hijacking."""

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
    compile_t2_report,
    compile_t2_result,
    strip_structured_blocks,
    write_report_file,
)
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_domain_name, get_secure_input
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T2")


def show_menu():
    """Show website selection menu"""
    websites = {
        "1": {"Name": "Example RP", "Url": "https://rp.example.invalid"},
    }

    print("\n" + "=" * 40)
    print("OAuth vs Email Registration Test - T2")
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
        print("Usage: python t2.py <URL>", file=sys.stderr)
        print("Example: python t2.py https://rp.example.invalid", file=sys.stderr)
        sys.exit(1)

    domain = get_domain_name(target_url)

    print("\nPlease enter credentials for T2 test:")
    email = os.environ.get("SAVIOR_EMAIL") or input("Email (for registration and Gmail): ")
    password_registration = os.environ.get("SAVIOR_REG_PASSWORD") or get_secure_input("Password (for website registration)")
    password_gmail = os.environ.get("SAVIOR_GMAIL_PASSWORD") or get_secure_input("Gmail Password (for OAuth login)")

    result_folder = Path("T2")
    result_folder.mkdir(exist_ok=True)

    result_file = result_folder / f"{domain}.txt"
    exist_file = result_folder / "exist.txt"

    start_time = datetime.now()
    start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")

    variables = {
        "target_url": target_url,
        "email": email,
        "password_registration": password_registration,
        "password_gmail": password_gmail,
    }
    prompt = construct_prompt("T2", variables)

    print("\n" + "=" * 40)
    print("Test - T2")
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
            _inc = Path("T2") / "INCONCLUSIVE"
            _inc.mkdir(parents=True, exist_ok=True)
            (_inc / f"{domain}.txt").write_text(
                "STATUS: T2_INCONCLUSIVE\n"
                f"URL: {target_url}\n"
                f"Reason: no parseable verdict (attempts exhausted): {e}\n",
                encoding="utf-8")
            print(f"Recorded T2_INCONCLUSIVE for {target_url}")
        except Exception:
            pass
        sys.exit(1)

    output = result["output"]

    end_time = datetime.now()
    end_time_str = end_time.strftime("%Y-%m-%d %H:%M:%S")
    duration = end_time - start_time

    parsed = parse_output("T2", output)
    passwords = [password_registration, password_gmail]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T2", parsed["observations"], trace=rule_trace)
    final_verdict = cross_check(get_task_config("T2"), rule_verdict, parsed["verdict"])

    if rule_verdict is None and parsed["observations"] and final_verdict.get("source") == "llm_only":
        final_verdict["requires_manual_review"] = True
        final_verdict["note"] += "; rule engine indeterminate on parsed observations"

    evidence = capture_evidence("T2", output, parsed["observations"], final_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T2", target_url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T2",
            url=target_url,
            start_time=start_time_str,
            end_time=end_time_str,
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict=final_verdict,
            intended={"Email": email, "Password": password_registration,
                      "Password2": password_gmail},
            secrets=passwords,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    result_status = "UNKNOWN"
    phase1_status = "UNKNOWN"
    phase2_status = "UNKNOWN"
    phase3_status = "UNKNOWN"

    phase1_match = re.search(r"PHASE1:\s*(.+)", output)
    if phase1_match:
        phase1_status = phase1_match.group(1).strip()

    phase2_match = re.search(r"PHASE2:\s*(.+)", output)
    if phase2_match:
        phase2_status = phase2_match.group(1).strip()

    phase3_match = re.search(r"PHASE3:\s*(.+)", output)
    if phase3_match:
        phase3_status = phase3_match.group(1).strip()

    result_match = re.search(r"RESULT:\s*(T2_VULN|T2_SAFE|T2_N/A|T2_INCONCLUSIVE)", output)
    regex_status = result_match.group(1) if result_match else "T2_INCONCLUSIVE"
    result_status = final_verdict.get("status") or parsed.get("llm_status") or regex_status

    duration_str = f"{int(duration.total_seconds() // 3600):02d}:{int((duration.total_seconds() % 3600) // 60):02d}:{int(duration.total_seconds() % 60):02d}"
    clean_output = strip_structured_blocks(output)
    result_content = compile_t2_result(
        target_url=target_url,
        domain=domain,
        test_date=datetime.now().strftime("%Y-%m-%d"),
        start_time_str=start_time_str,
        end_time_str=end_time_str,
        duration_str=duration_str,
        email=email,
        password_registration=password_registration,
        password_gmail=password_gmail,
        result_status=result_status,
        phase1_status=phase1_status,
        phase2_status=phase2_status,
        phase3_status=phase3_status,
        output=clean_output,
        cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
        observations=parsed["observations"],
    )

    result_file.write_text(redactor.text(result_content), encoding="utf-8")

    if result_status == "T2_VULN":
        with exist_file.open("a", encoding="utf-8") as f:
            f.write(f"{target_url}\n")
        print("\nURL recorded to exist.txt (T2 vulnerability found)")

        vuln_analysis_match = re.search(r"VULN_ANALYSIS_START(.*?)VULN_ANALYSIS_END", output, re.DOTALL | re.IGNORECASE)
        vuln_analysis = vuln_analysis_match.group(1).strip() if vuln_analysis_match else "No vulnerability analysis provided"

        report_content = compile_t2_report(
            target_url=target_url,
            domain=domain,
            start_time_str=start_time_str,
            end_time_str=end_time_str,
            duration_str=duration_str,
            result_status=result_status,
            email=email,
            phase1_status=phase1_status,
            phase2_status=phase2_status,
            phase3_status=phase3_status,
            output=clean_output,
            vuln_analysis=vuln_analysis,
            cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
            observations=parsed["observations"],
        )
        report_file = write_report_file("T2", domain, redactor.text(report_content))
        print(f"Vulnerability report saved to: {report_file}")

    if result_status == "T2_N/A":
        print("\nTest stopped - No email verification required for normal registration")

    print("\n" + "=" * 40)
    print("Test Summary")
    print("=" * 40)

    print(f"Final Result: {result_status}")
    print(redactor.text(f"Phase 1: {phase1_status}"))
    print(redactor.text(f"Phase 2: {phase2_status}"))
    print(redactor.text(f"Phase 3: {phase3_status}"))
    print(f"Duration: {duration_str}")
    print(f"Result saved to: {result_file}")

    if result_status == "T2_VULN":
        print("\nSECURITY ISSUE DETECTED!")
        print("OAuth and email registration link to the same account")
    elif result_status == "T2_N/A":
        print("\nTest not applicable - No email verification in normal registration")

    print("=" * 40)

    sys.exit(0)


if __name__ == "__main__":
    main()
