#!/usr/bin/env python3
"""T1 Step 2 — Implicit Pre-hijacking (OAuth Login Phase)."""

from __future__ import annotations

import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent.parent))

from savior.browser_interactor.claude_runner import run_claude
from savior.semantic_navigator.task_orchestrator import construct_prompt
from savior.state_auditor.auditor import capture_evidence, cross_check
from savior.state_auditor.evidence_compiler import compile_t1s2_result, write_result_file
from savior.state_auditor.invariants import evaluate_invariants, get_task_config
from savior.state_auditor.verdict_parser import parse_output
from savior.utils.credentials import get_domain_name, get_t1_credentials
from savior.utils.file_utils import OutputRedactor

os.environ.setdefault("SAVIOR_TASK_ID", "T1_STEP2")


def main():
    if len(sys.argv) < 2:
        print("Usage: python t1_step2.py <URL>", file=sys.stderr)
        print("Example: python t1_step2.py https://rp.example.invalid", file=sys.stderr)
        sys.exit(1)

    url = sys.argv[1]

    creds = get_t1_credentials(url, step=2)
    email = creds["Email"]
    password = creds["Password"]  # Gmail password for OAuth

    domain = get_domain_name(url)

    current_dir = Path.cwd()

    screenshot_folder = current_dir / "T1_step2_Screenshots" / domain
    result_folder = current_dir / "T1_step2_results"
    success_folder = result_folder / "success"
    safe_folder = result_folder / "safe"
    na_folder = result_folder / "na"
    fail_folder = result_folder / "fail"

    for folder in [screenshot_folder, result_folder, success_folder, safe_folder, na_folder, fail_folder]:
        folder.mkdir(parents=True, exist_ok=True)

    start_time = datetime.now()
    start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")
    stopwatch_start = time.time()

    domain_screenshot_folder = screenshot_folder.resolve()
    site_pwd = os.environ.get("SAVIOR_REG_PASSWORD", "")
    site_password_hint = (
        f"If after Google sign-in the site says this email already has an account and asks for the EXISTING SITE ACCOUNT password (e.g. to link/verify the account), use this site password: {site_pwd} — do NOT enter the Google password into site password fields."
        if site_pwd else ""
    )
    variables = {
        "url": url,
        "email": email,
        "password": password,
        "screenshot_path": str(domain_screenshot_folder),
        "site_password_hint": site_password_hint,
    }
    prompt = construct_prompt("T1_STEP2", variables)

    print("=" * 40)
    print("Test - T1")
    print("=" * 40)
    print(f"Target URL: {url}")
    print(f"Start Time: {start_time_str}")
    current_time = datetime.now().strftime("%H:%M:%S")
    print(f"[{current_time}] Executing test task...")
    print()
    print("=" * 40)
    print()

    print(f"[{current_time}] Starting OAuth login...")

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

    output = result["output"]
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Completed in {duration_seconds:.1f}s")

    parsed = parse_output("T1_STEP2", output)
    passwords = [password, site_pwd]
    redactor = OutputRedactor(passwords, parsed["observations"])
    print(redactor.text(output))
    rule_trace: list = []
    rule_verdict = evaluate_invariants("T1_STEP2", parsed["observations"], trace=rule_trace)
    final_verdict = cross_check(get_task_config("T1_STEP2"), rule_verdict, parsed["verdict"])
    evidence = capture_evidence("T1_STEP2", output, parsed["observations"], final_verdict)

    try:
        from savior.utils.run_metrics import make_run_dir, write_layer_metrics

        run_dir = make_run_dir("T1_STEP2", url)
        metrics_path = write_layer_metrics(
            run_dir,
            task_id="T1_STEP2",
            url=url,
            start_time=start_time_str,
            end_time=end_time_str,
            claude_result=result,
            parsed=parsed,
            rule_verdict=rule_verdict,
            rule_trace=rule_trace,
            final_verdict=final_verdict,
            intended={"Email": email, "Password": password},
            secrets=passwords,
            screenshot_dir=screenshot_folder,
            raw_output=output,
        )
        print(f"Layer metrics saved to: {metrics_path}")
    except Exception as metrics_err:
        print(f"WARNING: failed to write layer metrics: {metrics_err}")

    status = "UNKNOWN"
    idps = ""
    account_info = ""
    fail_reason = ""

    print("\n" + "=" * 40)
    print("Parsing results...")

    status_match = re.search(r"\*{0,2}STATUS:\*{0,2}\s*(SUCCESS|SAFE|N/A|FAIL)", output, re.IGNORECASE)
    if status_match:
        status = status_match.group(1).upper()
        print(f"STATUS: {status}")
    else:
        print("STATUS not found in output")

    idps_match = re.search(r"\*{0,2}OAUTH_IDPS:\*{0,2}\s*(.+?)(?:\r?\n|$)", output, re.IGNORECASE)
    if idps_match:
        idps = re.sub(r"^\*+|\*+$", "", idps_match.group(1).strip())
        print(redactor.text(f"OAuth IdPs: {idps}"))

    account_info_match = re.search(
        r"(?s)\*{0,2}ACCOUNT_INFO_START\*{0,2}(.*?)\*{0,2}ACCOUNT_INFO_END\*{0,2}", output, re.IGNORECASE
    )
    if account_info_match:
        account_info = account_info_match.group(1).strip()
        print("Account info found")

    fail_reason_match = re.search(r"\*{0,2}REASON:\*{0,2}\s*(.+?)(?:\r?\n|$)", output, re.IGNORECASE)
    if fail_reason_match:
        fail_reason = re.sub(r"^\*+|\*+$", "", fail_reason_match.group(1).strip())

    account_info_lines = None
    if account_info:
        lines = [line.strip() for line in account_info.split("\n") if line.strip() and re.search(r":\s*\S", line)]
        if lines:
            account_info_lines = lines
            print(f"Extracted {len(lines)} account fields")

    screenshot_files = list(screenshot_folder.glob("*.png"))
    screenshot_count = len(screenshot_files)

    if screenshot_count > 0:
        print(f"Screenshots: {screenshot_count} saved")
    else:
        print("No screenshots found")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    file_content = compile_t1s2_result(
        timestamp=timestamp,
        url=url,
        email=email,
        status=status,
        idps=idps,
        fail_reason=fail_reason,
        account_info_lines=account_info_lines,
        cross_check=final_verdict if final_verdict["source"] != "unavailable" else None,
        observations=parsed["observations"],
    )

    if status == "SUCCESS":
        target_file = success_folder / f"{domain}.txt"
    elif status == "SAFE":
        target_file = safe_folder / f"{domain}.txt"
    elif status == "N/A":
        target_file = na_folder / f"{domain}.txt"
    else:
        target_file = fail_folder / f"{domain}.txt"

    target_file.write_text(redactor.text(file_content), encoding="utf-8")

    duration_str = f"{int(duration_seconds // 3600):02d}:{int((duration_seconds % 3600) // 60):02d}:{int(duration_seconds % 60):02d}"
    print("\n" + "=" * 40)
    print(f"Start Time    : {start_time_str}")
    print(f"End Time      : {end_time_str}")
    print(f"Duration      : {duration_str}")
    print(f"Test Date     : {datetime.now().strftime('%Y-%m-%d')}")
    print(f"Result: {status}")
    print(f"Saved to: {target_file}")
    print("=" * 40)

    # SAFE/N/A are completed tests (no violation / not applicable), exit 0;
    # only genuine tool failure exits non-zero.
    exit_code = 0 if status in ("SUCCESS", "SAFE", "N/A") else (1 if status == "FAIL" else 2)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
