"""Task orchestration for the Semantic Navigator layer (§5.2.2).

Loads prompt templates, injects auditor context from invariants, and substitutes variables.
"""

from pathlib import Path
from string import Template

import os

import yaml

from savior.browser_interactor.claude_runner import run_claude


# Operational guidance appended to every task prompt by construct_prompt().
_AUTOMATION_NOTES = """

--- OPERATIONAL NOTES ---
Efficiency: keep the number of action rounds low. Batch independent page reads into one step; do NOT reload pages unnecessarily; take ONLY the screenshots this task explicitly requires -- every screenshot and page snapshot inflates the conversation context and slows down all subsequent rounds.
Google sign-in via FedCM: the account chooser is a browser-native dialog that Playwright cannot click. Do NOT click it repeatedly. Drive it over CDP instead: enable the FedCm domain (FedCm.enable) and call FedCm.selectAccount with the account index. If a Google popup tab closes unexpectedly or you hit FedCM NetworkError / ERR_CONNECTION_CLOSED, reload the site page once and restart the flow from the "Continue with Google" button.
Native HTML date inputs (birthday fields on registration forms) often reject simulated keystrokes; set them directly with Playwright fill('YYYY-MM-DD') instead of typing.
"""

_TOTP_NOTE = """
Google 2FA: {label} has two-step verification enabled. When Google asks for the 6-digit code, run `python "{script}" "{secret}"` via bash to print the current TOTP code, and enter it immediately (the script also prints how many seconds the code stays valid; if fewer than 8 seconds remain, run it again to get the next code). Use only the supplied local script. Do not use external websites. If a fresh code is rejected, regenerate once and retry; after 2 rejections, record the blocker and move on.
"""

_UNATTENDED_NOTE = """
IMPORTANT: run autonomously — do not pause to ask the operator questions or wait for a 'continue'. A researcher may clear a CAPTCHA in the open browser when one appears; do not attempt to solve it yourself and do not wait indefinitely for other interactive input. If you are blocked (e.g. a verification channel you cannot access), document the blocker in step_log/obstacles and still output all three required blocks (observations, verdict, evidence) with your best judgment of STATUS.
EVIDENCE RULE: never claim a verdict about a step you did not actually execute. If a required phase (login, OAuth flow, email verification, rebinding) could not be completed, your verdict must reflect that the test is INCOMPLETE (use the task's N/A / FAIL-with-reason convention) — do not infer safety or vulnerability from an earlier gate you happened to observe.
"""

_HUMAN_NOTE = """
In supervised mode, a researcher handles CAPTCHAs in the open browser. Do NOT attempt to solve or bypass any CAPTCHA yourself. As soon as an image CAPTCHA (reCAPTCHA/hCaptcha image grid, slider, or similar) blocks you, alert the human via bash: powershell -c "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show('A SAVIOR task needs a human to solve a CAPTCHA in the open browser window','SAVIOR')"; then keep the challenge page open and re-check every ~20 seconds for up to 5 minutes; continue once the challenge is cleared. Track the total seconds spent waiting for the human and report them as captcha_wait_seconds at the top level of observations. If still blocked after 5 minutes, record the blocker and finish per the task's FAIL/N/A convention. Do NOT end the session just because a CAPTCHA appeared — alert first.
"""

USE_COMPOSITION_MODE = True


def _prompt_path(task_id):
    """Map a task identifier to its prompt template path."""
    normalized = task_id.upper()
    mapping = {
        "T1_STEP1": "t1_step1.txt",
        "T1_STEP2": "t1_step2.txt",
        "T2": "t2.txt",
        "T3_T4": "t3_t4.txt",
        "T5": "t5.txt",
        "T6": "t6.txt",
        "T7": "t7.txt",
    }
    filename = mapping.get(normalized)
    if filename is None:
        raise NotImplementedError(f"Unsupported task identifier: {task_id}")
    return Path(__file__).resolve().parent / "prompts" / filename


def _config_path(filename):
    """Return a config path, supporting bundled and repository-root layouts."""
    base = Path(__file__).resolve()
    bundled = base.parents[1] / "configs"
    if not bundled.exists():
        bundled = base.parents[2] / "configs"
    return bundled / filename


def _load_yaml_config(filename):
    with open(_config_path(filename), "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _intent_fragments():
    library = _load_yaml_config("intent_library.yaml")
    return {intent["id"]: intent["prompt_fragment"] for intent in library.get("intents", [])}


def _normalize_placeholder_style(text):
    """Normalize braced placeholders to $var form."""
    import re as _re
    return _re.sub(r"\$\{([a-zA-Z_]\w*)\}", r"$\1", text)


def _compose_from_intents(task_id, variables):
    """Assemble a prompt from task composition and intent library configs."""
    compositions = _load_yaml_config("task_compositions.yaml")
    task = compositions["tasks"][task_id.upper()]
    fragments = compositions.get("fragments", {})
    intents = _intent_fragments()

    parts = []
    for entry in task.get("composition", []):
        if "fragment_ref" in entry:
            parts.append(fragments[entry["fragment_ref"]])
            continue

        substitute_vars = False
        if "custom_fragment" in entry:
            fragment = entry["custom_fragment"]
        elif "intent" in entry:
            fragment = intents[entry["intent"]]
            substitute_vars = True
        else:
            continue

        if substitute_vars and entry.get("vars"):
            scoped_vars = dict(variables)
            scoped_vars.update(entry["vars"])
            fragment = Template(fragment).safe_substitute(scoped_vars)

        parts.append(fragment)

    return _normalize_placeholder_style("".join(part for part in parts if part is not None))


def _build_auditor_context(task_id):
    """Build the auditor context preamble from invariant descriptions.

    The preamble tells the LLM which security properties the auditor cares about,
    so it can ensure its observations cover the relevant facts.
    """
    try:
        from savior.state_auditor.invariants import get_task_config
        config = get_task_config(task_id)
    except (NotImplementedError, KeyError):
        return ""

    invariants = config.get("invariants", [])
    if not invariants:
        return ""

    lines = [
        "[Auditor Context -- for your awareness while performing this task]",
        "The following security properties are being verified:",
    ]
    for inv in invariants:
        ref = inv.get("reference", "")
        desc = inv.get("description", "").strip().replace("\n", " ")
        lines.append(f"- {inv['id']} ({ref}): {desc}")
    lines.append("Please ensure your observations cover the facts needed to evaluate these properties.")
    return "\n".join(lines)


def construct_prompt(task_id, variables):
    """Load and substitute the prompt for a single task execution.

    Loads the template, injects auditor context from invariants.yaml, and substitutes
    $variable placeholders via string.Template.safe_substitute().
    """
    if USE_COMPOSITION_MODE:
        try:
            text = _compose_from_intents(task_id, variables)
        except (FileNotFoundError, KeyError, NotImplementedError):
            text = _load_from_template(task_id, variables)
    else:
        text = _load_from_template(task_id, variables)

    if "auditor_context" not in variables:
        variables = dict(variables)  # don't mutate caller's dict
        variables["auditor_context"] = _build_auditor_context(task_id)

    prompt = Template(text).safe_substitute(variables)

    prompt += _AUTOMATION_NOTES
    task = task_id.upper()
    _totp_pairs = []
    if task in ("T1_STEP2", "T2", "T3_T4", "T5") and os.environ.get("SAVIOR_TOTP_SECRET"):
        _totp_pairs.append(("this Google account", os.environ["SAVIOR_TOTP_SECRET"]))
    if task == "T6" and os.environ.get("SAVIOR_TOTP_SECRET_A"):
        _totp_pairs.append((f"account A ({os.environ.get('SAVIOR_EMAIL_A','')})",
                            os.environ["SAVIOR_TOTP_SECRET_A"]))
    if task == "T6" and os.environ.get("SAVIOR_TOTP_SECRET_B"):
        _totp_pairs.append((f"account B ({os.environ.get('SAVIOR_EMAIL_B','')})",
                            os.environ["SAVIOR_TOTP_SECRET_B"]))
    if task == "T3_T4" and os.environ.get("SAVIOR_NEW_EMAIL_TOTP"):
        _totp_pairs.append((f"the NEW mailbox ({os.environ.get('SAVIOR_NEW_EMAIL','')})",
                            os.environ["SAVIOR_NEW_EMAIL_TOTP"]))
    for _label, _secret in _totp_pairs:
        _script = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', '..', 'savior', 'utils', 'gen_totp.py'))
        _script = os.path.abspath(_script)
        prompt += _TOTP_NOTE.format(label=_label, secret=_secret, script=_script)
    unattended = os.environ.get("SAVIOR_UNATTENDED") == "1"
    if task_id.upper() in ("T2", "T6"):
        if unattended:
            prompt += "\nIf a CAPTCHA blocks the task, record the blocker and end this attempt immediately with the task's incomplete result. Do not wait for assistance or try to solve the challenge.\n"
        else:
            prompt += "\nIf a CAPTCHA blocks the task, pause and ask the researcher to handle it in the open browser. Continue only after the challenge is cleared. If it is still blocked after five minutes, record the blocker and finish with the task's incomplete result. Record the wait in captcha_wait_seconds. Do not solve the challenge yourself.\n"
    else:
        prompt += _UNATTENDED_NOTE if unattended else _HUMAN_NOTE

    # Warn about unresolved $placeholders (safe_substitute leaves them intact)
    import re as _re
    unresolved = _re.findall(r"\$([a-zA-Z_]\w*)", prompt)
    unresolved = [f"${name}" for name in unresolved if name not in variables]
    if unresolved:
        import warnings
        warnings.warn(f"Unresolved prompt placeholders: {', '.join(sorted(set(unresolved))[:5])}")

    return prompt


def _load_from_template(task_id, variables):
    """Load the raw prompt template for a task."""
    prompt_path = _prompt_path(task_id)
    return prompt_path.read_text(encoding="utf-8")


def execute_task(task_id, variables, timeout_seconds=1500, max_retries=3):
    """Construct a prompt, run Claude, and return both prompt and raw output."""
    prompt = construct_prompt(task_id, variables)
    result = run_claude(prompt, timeout_seconds=timeout_seconds, max_retries=max_retries)
    result["prompt"] = prompt
    return result
