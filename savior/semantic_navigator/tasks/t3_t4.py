#!/usr/bin/env python3
"""T3/T4 — Email Rebinding Security (T3 + T4)."""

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
    compile_t3_report,
    compile_t3t4_result,
    compile_t4_report,
    strip_structured_blocks,
    write_report_file,
)
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_domain_name, get_secure_input
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T3_T4")


def show_menu():
    """Show website selection menu"""
    websites = {
        "1": {"Name": "Example RP", "Url": "https://rp.example.invalid"},
    }

    print("\n" + "=" * 40)
    print("Email Rebinding Security Test - T3 & T4")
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
        print("Usage: python t3_t4.py <URL>", file=sys.stderr)
        print("Example: python t3_t4.py https://rp.example.invalid", file=sys.stderr)
        sys.exit(1)

    domain = get_domain_name(target_url)

    print("\nPlease enter credentials for T3_T4 test:")
    email = os.environ.get("SAVIOR_EMAIL") or input("Current Email: ")
    password = os.environ.get("SAVIOR_ACCOUNT_PASSWORD") or get_secure_input("Current Password")
    # The OLD mailbox's Gmail password is separate from the site's
    # first-party password.
    password_gmail = os.environ.get("SAVIOR_GMAIL_PASSWORD") or password
    new_email = os.environ.get("SAVIOR_NEW_EMAIL") or input("New Email (for rebinding): ")
    new_password = os.environ.get("SAVIOR_NEW_EMAIL_PASSWORD") or get_secure_input("New Email Password")

    result_folder = Path("T3_T4")
    result_folder.mkdir(exist_ok=True)

    result_file = result_folder / f"{domain}.txt"
    exist_file_t3 = result_folder / "T3_exist.txt"
    exist_file_t4 = result_folder / "T4_exist.txt"

    start_time = datetime.now()
    start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")

    variables = {
        "target_url": target_url,
        "email": email,
        "password": password,
        "password_gmail": password_gmail,
        "new_email": new_email,
        "new_password": new_password,
        "login_note": os.environ.get("SAVIOR_LOGIN_NOTE", ""),
    }
    prompt = construct_prompt("T3_T4", variables)

    new_totp = os.environ.get("SAVIOR_NEW_EMAIL_TOTP")
    if new_totp:
        prompt += (
            "\nNote: the NEW email's Google account has two-step verification. When Google asks for its "
            f"6-digit code, run: python savior/utils/gen_totp.py \"{new_totp}\" and enter the printed code.\n"
        )

    print("\n" + "=" * 40)
    print("Test - T3 & T4")
    print("=" * 40)
    print(f"Target URL: {target_url}")
    print(f"Email A: {email}")
    print(f"Email B: {new_email}")
    print(f"Start Time: {start_time_str}")
    print("=" * 40)
    print()

    current_time = datetime.now().strftime("%H:%M:%S")
    print(f"[{current_time}] Executing test task...")
    print()

    try:
        result = run_claude(prompt, timeout_seconds=1500)
    except FileNotFoundError:
        print("Error: claude command not found in PATH", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error executing claude command: {e}", file=sys.stderr)
        try:
            _inc = Path("T3_T4") / "INCONCLUSIVE"
            _inc.mkdir(parents=True, exist_ok=True)
            (_inc / f"{domain}.txt").write_text(
                "STATUS_T3: T3_INCONCLUSIVE\nSTATUS_T4: T4_INCONCLUSIVE\n"
                f"URL: {target_url}\n"
                f"Reason: no parseable verdict (attempts exhausted): {e}\n",
                encoding="utf-8")
            print(f"Recorded T3/T4_INCONCLUSIVE for {target_url}")
        except Exception:
            pass
        sys.exit(1)

    output = result["output"]


    end_time = datetime.now()
    end_time_str = end_time.strftime("%Y-%m-%d %H:%M:%S")
    duration = end_time - start_time

    parsed = parse_output("T3_T4", output)
    passwords = [password, password_gmail, new_password]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T3_T4", parsed["observations"], trace=rule_trace)
    # T3_T4 rule_verdict has status_t3/status_t4 keys; cross_check handles per-status

    # Parse results (strip asterisks, match longer first)
    status_t3 = "UNKNOWN"
    status_t4 = "UNKNOWN"

    normalized_output = re.sub(r"\*", "", output)

    if re.search(r"STATUS_T3[:\s]+T3_UNCERTAIN", normalized_output):
        status_t3 = "T3_UNCERTAIN"
    elif re.search(r"STATUS_T3[:\s]+T3_INCONCLUSIVE", normalized_output):
        status_t3 = "T3_INCONCLUSIVE"
    elif re.search(r"STATUS_T3[:\s]+T3_SAFE", normalized_output):
        status_t3 = "T3_SAFE"
    elif re.search(r"STATUS_T3[:\s]+T3_VULN\b", normalized_output):
        status_t3 = "T3_VULN"
    elif re.search(r"STATUS_T3[:\s]+T3_N/A", normalized_output):
        status_t3 = "T3_N/A"

    if re.search(r"STATUS_T4[:\s]+T4_UNCERTAIN", normalized_output):
        status_t4 = "T4_UNCERTAIN"
    elif re.search(r"STATUS_T4[:\s]+T4_INCONCLUSIVE", normalized_output):
        status_t4 = "T4_INCONCLUSIVE"
    elif re.search(r"STATUS_T4[:\s]+T4_SAFE", normalized_output):
        status_t4 = "T4_SAFE"
    elif re.search(r"STATUS_T4[:\s]+T4_VULN\b", normalized_output):
        status_t4 = "T4_VULN"
    elif re.search(r"STATUS_T4[:\s]+T4_N/A", normalized_output):
        status_t4 = "T4_N/A"

    task_config = get_task_config("T3_T4")
    t3_rule = {"status": rule_verdict["status_t3"], "reason": rule_verdict.get("reason_t3", "")} if rule_verdict and rule_verdict.get("status_t3") else None
    t4_rule = {"status": rule_verdict["status_t4"], "reason": rule_verdict.get("reason_t4", "")} if rule_verdict and rule_verdict.get("status_t4") else None
    t3_llm = {"status": status_t3, "confidence": None} if status_t3 != "UNKNOWN" else None
    t4_llm = {"status": status_t4, "confidence": None} if status_t4 != "UNKNOWN" else None

    t3_verdict = cross_check(task_config, t3_rule, t3_llm)
    t4_verdict = cross_check(task_config, t4_rule, t4_llm)

    # Guard: observations parsed but a sub-verdict's rule stayed indeterminate
    # (key fields missing) -> an LLM-only result must not stand as verified.
    for _v, _rule in ((t3_verdict, t3_rule), (t4_verdict, t4_rule)):
        if _rule is None and parsed["observations"] and _v.get("source") == "llm_only":
            _v["requires_manual_review"] = True
            _v["note"] += "; rule engine indeterminate on parsed observations"

    # Canonical filing/positive-list label = cross-check verdict (consistent
    # with the saved metrics), falling back to the parsed LLM status.
    status_t3 = t3_verdict.get("status") or status_t3
    status_t4 = t4_verdict.get("status") or status_t4
    if status_t3 == "UNKNOWN":
        status_t3 = "T3_INCONCLUSIVE"
    if status_t4 == "UNKNOWN":
        status_t4 = "T4_INCONCLUSIVE"

    evidence = capture_evidence("T3_T4", output, parsed["observations"], t3_verdict, verdict_t4=t4_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T3_T4", target_url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T3_T4",
            url=target_url,
            start_time=start_time_str,
            end_time=end_time_str,
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict={"t3": t3_verdict, "t4": t4_verdict},
            intended={"Email": email, "Password": password},
            secrets=passwords,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    duration_str = f"{int(duration.total_seconds() // 3600):02d}:{int((duration.total_seconds() % 3600) // 60):02d}:{int(duration.total_seconds() % 60):02d}"
    clean_output = strip_structured_blocks(output)
    result_content = compile_t3t4_result(
        target_url=target_url,
        domain=domain,
        test_date=datetime.now().strftime("%Y-%m-%d"),
        start_time_str=start_time_str,
        end_time_str=end_time_str,
        duration_str=duration_str,
        email=email,
        password=password,
        new_email=new_email,
        new_password=new_password,
        status_t3=status_t3,
        status_t4=status_t4,
        output=clean_output,
        observations=parsed["observations"],
    )

    result_file.write_text(redactor.text(result_content), encoding="utf-8")

    reports_folder = result_folder / "reports"
    reports_folder.mkdir(exist_ok=True)

    if status_t3 == "T3_VULN":
        exist_entry = f"[{end_time_str}] {target_url}\n"
        with exist_file_t3.open("a", encoding="utf-8") as f:
            f.write(exist_entry)

        t3_analysis_match = re.search(r"T3_VULN_ANALYSIS_START(.*?)T3_VULN_ANALYSIS_END", output, re.DOTALL | re.IGNORECASE)
        t3_analysis = t3_analysis_match.group(1).strip() if t3_analysis_match else "No vulnerability analysis provided"

        t3_report = compile_t3_report(
            target_url=target_url,
            domain=domain,
            start_time_str=start_time_str,
            end_time_str=end_time_str,
            duration_str=duration_str,
            status_t3=status_t3,
            email=email,
            new_email=new_email,
            vuln_analysis=t3_analysis,
            cross_check=t3_verdict if t3_verdict["source"] != "unavailable" else None,
            observations=parsed["observations"],
        )
        t3_report_file = reports_folder / f"T3_{domain}_report.txt"
        t3_report_file.write_text(redactor.text(t3_report), encoding="utf-8")
        print(f"T3 vulnerability report saved to: {t3_report_file}")

    if status_t4 == "T4_VULN":
        exist_entry = f"[{end_time_str}] {target_url}\n"
        with exist_file_t4.open("a", encoding="utf-8") as f:
            f.write(exist_entry)

        t4_analysis = evidence["vuln_analysis_t4"] or "No vulnerability analysis provided"

        t4_report = compile_t4_report(
            target_url=target_url,
            domain=domain,
            start_time_str=start_time_str,
            end_time_str=end_time_str,
            duration_str=duration_str,
            status_t4=status_t4,
            email=email,
            new_email=new_email,
            vuln_analysis=t4_analysis,
            cross_check=t4_verdict,
            observations=parsed["observations"],
        )
        t4_report_file = reports_folder / f"T4_{domain}_report.txt"
        t4_report_file.write_text(redactor.text(t4_report), encoding="utf-8")
        print(f"T4 vulnerability report saved to: {t4_report_file}")

    print("\n" + "=" * 40)
    print("Test Summary")
    print("=" * 40)

    print(f"T3 Status: {status_t3}")
    print(f"T4 Status: {status_t4}")
    print(f"Duration: {duration_str}")
    print(f"Result saved to: {result_file}")

    if status_t3 == "T3_VULN":
        print(f"T3 URL recorded in: {exist_file_t3}")

    if status_t4 == "T4_VULN":
        print(f"T4 URL recorded in: {exist_file_t4}")

    print("=" * 40)

    sys.exit(0)


if __name__ == "__main__":
    main()
