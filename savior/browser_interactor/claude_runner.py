"""Claude subprocess runner for the Browser Interactor layer (§5.2).

On Windows the runner invokes the CLI through the command shell. The runner manages timeouts and retries across platforms.

- kill the whole process tree on timeout (taskkill /F /T on Windows, process
  group on POSIX);
- make timeout / retries configurable via env vars:
  SAVIOR_CLAUDE_TIMEOUT (seconds, default 1500), SAVIOR_CLAUDE_RETRIES
  (default 3 attempts total);
- treat a timeout as a failed attempt (retry if attempts remain) instead of
  leaving orphaned work running.

The CLI is invoked with --output-format json. Each attempt records wall time
and, when available, API time and token usage (input / output / cache).
Each attempt is appended as one JSON line to
``$SAVIOR_LLM_LOG`` or, by default, ``<repo>/evaluation_runs/llm_calls.jsonl``.
Task scripts may set ``SAVIOR_TASK_ID`` to tag the records.  If the JSON
envelope cannot be parsed we fall back to treating stdout as plain text, so
downstream parsing keeps working either way.
"""

from pathlib import Path
from datetime import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time

from savior.utils.file_utils import OutputRedactor


def _project_mcp_config_path() -> Path:
    """Return the MCP configuration path for this process."""
    override = os.environ.get("SAVIOR_MCP_CONFIG")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / ".mcp.json"


def _inject_project_mcp_config(command):
    """Explicitly load the repo MCP config when it exists."""
    mcp_config = _project_mcp_config_path()
    if not mcp_config.exists():
        return command

    if isinstance(command, str):
        return f'{command} --strict-mcp-config --mcp-config "{mcp_config}"'

    return [*command, "--strict-mcp-config", "--mcp-config", str(mcp_config)]


def _resolve_claude_exe():
    """Resolve a directly-executable claude binary (never a .cmd/.bat shim).

    npm global installs expose ``claude.CMD`` in the prefix directory; Windows
    cannot CreateProcess a .cmd in list form, and shell-wrapping it breaks
    timeout kills.  The real ``claude.exe`` lives inside the package.
    """
    cmd = shutil.which("claude")
    if not cmd:
        return None
    path = Path(cmd)
    if path.suffix.lower() not in (".cmd", ".bat"):
        return str(path)
    candidate = (
        path.parent / "node_modules" / "@anthropic-ai" / "claude-code" / "bin" / "claude.exe"
    )
    if candidate.exists():
        return str(candidate)
    for hit in path.parent.glob("node_modules/@anthropic-ai/claude-code/bin/claude.exe"):
        return str(hit)
    return None


def _build_command():
    """Build the Claude CLI command.

    Windows note: claude.exe launched directly in list form hangs on stdio
    (no console attached), so the command runs through a cmd-shell string and
    run_claude()'s taskkill /T tears down the whole process tree
    (cmd -> claude.exe -> npx -> MCP -> browser) on timeout.
    """
    if sys.platform == "win32":
        return _inject_project_mcp_config(
            "claude -p --dangerously-skip-permissions --output-format json"
        ), True
    claude_cmd = shutil.which("claude")
    if not claude_cmd:
        raise FileNotFoundError("claude command not found in PATH")
    return _inject_project_mcp_config(
        [claude_cmd, "-p", "--dangerously-skip-permissions", "--output-format", "json"]
    ), False


def _popen_kwargs(use_shell):
    kwargs = {}
    if not use_shell and sys.platform != "win32":
        kwargs["start_new_session"] = True  # own process group for clean kill
    return kwargs


def _llm_log_path() -> Path:
    """JSONL file that receives one record per claude CLI attempt."""
    override = os.environ.get("SAVIOR_LLM_LOG")
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "evaluation_runs" / "llm_calls.jsonl"


def _log_llm_call(record: dict, redactor: OutputRedactor) -> None:
    """Append one JSONL record per attempt (best effort, never raises)."""
    try:
        path = _llm_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(redactor.data(record), ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


def _base_log_record(attempt: int) -> dict:
    return {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "task_id": os.environ.get("SAVIOR_TASK_ID"),
        "attempt": attempt,
        "pid": os.getpid(),
    }


def _parse_json_envelope(stdout: str):
    """Parse the --output-format json envelope; return None on failure."""
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        envelope = json.loads(text)
    except ValueError:
        # Tolerate leading noise: try from the first '{' onwards.
        start = text.find("{")
        if start < 0:
            return None
        try:
            envelope = json.loads(text[start:])
        except ValueError:
            return None
    if not isinstance(envelope, dict) or "result" not in envelope:
        return None
    return envelope


def _usage_fields(envelope: dict) -> dict:
    """Flatten the token/time fields we care about from a JSON envelope."""
    usage = envelope.get("usage") or {}
    model_usage = envelope.get("modelUsage") or {}
    return {
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
        "cache_read_input_tokens": usage.get("cache_read_input_tokens"),
        "cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
        "thinking_tokens": (usage.get("output_tokens_details") or {}).get("thinking_tokens"),
        "models": sorted(model_usage.keys()) or None,
        "total_cost_usd": envelope.get("total_cost_usd"),
        "api_duration_ms": envelope.get("duration_api_ms"),
        "num_turns": envelope.get("num_turns"),
    }


def _kill_process_tree(proc):
    """Kill *proc* and all of its children (best effort)."""
    try:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=30,
            )
        else:
            import signal

            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_claude(prompt, timeout_seconds=None, max_retries=None):
    """Run Claude with retry/timeout handling and stdin prompt delivery.

    timeout_seconds: per-attempt wall-clock limit (default: env SAVIOR_CLAUDE_TIMEOUT or 1500).
    max_retries: total attempts (default: env SAVIOR_CLAUDE_RETRIES or 3).
    """
    if timeout_seconds is None:
        timeout_seconds = int(os.environ.get("SAVIOR_CLAUDE_TIMEOUT", "1500"))
    if max_retries is None:
        max_retries = int(os.environ.get("SAVIOR_CLAUDE_RETRIES", "3"))

    command, use_shell = _build_command()
    redactor = OutputRedactor()
    last_error = None

    attempt = 0
    while attempt < max_retries:
        attempt += 1
        started = time.time()
        proc = None
        record = _base_log_record(attempt)
        record["backend"] = "official"
        env = None
        try:
            proc = subprocess.Popen(
                command,
                shell=use_shell,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                **_popen_kwargs(use_shell),
            )
            try:
                stdout, stderr = proc.communicate(input=prompt, timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                _kill_process_tree(proc)
                try:
                    proc.communicate(timeout=30)
                except Exception:
                    pass
                last_error = f"claude command timed out after {timeout_seconds} seconds (attempt {attempt})"
                record.update({
                    "timed_out": True,
                    "error": last_error,
                    "wall_seconds": round(time.time() - started, 1),
                })
                _log_llm_call(record, redactor)
                if attempt < max_retries:
                    continue
                raise RuntimeError(last_error)

            envelope = _parse_json_envelope(stdout)
            if envelope is not None:
                result_text = envelope.get("result") or ""
                output = result_text
                if (stderr or "").strip():
                    output = output + "\n" + stderr
                record.update({
                    "timed_out": False,
                    "return_code": proc.returncode,
                    "is_error": envelope.get("is_error"),
                    "wall_seconds": round(time.time() - started, 1),
                    "output_format": "json",
                    **_usage_fields(envelope),
                })
            else:
                output = (stdout or "") + (stderr or "")
                record.update({
                    "timed_out": False,
                    "return_code": proc.returncode,
                    "wall_seconds": round(time.time() - started, 1),
                    "output_format": "text_fallback",
                })
            _log_llm_call(record, redactor)

            # API-level error (e.g. ECONNREFUSED mid-run): the CLI returns the
            # error text as a normal result with is_error=true.  Treat it as a
            # failed attempt so transient network outages trigger a retry.
            if envelope is not None and envelope.get("is_error") and attempt < max_retries:
                last_error = f"claude reported is_error=true (attempt {attempt})"
                continue

            if proc.returncode != 0 and not output.strip() and attempt < max_retries:
                last_error = f"claude exited {proc.returncode} with empty output"
                continue

            result = {
                "output": output,
                "return_code": proc.returncode,
                "duration_seconds": time.time() - started,
                "attempts": attempt,
                "backend": record["backend"],
            }
            if envelope is not None:
                result.update({
                    "usage": envelope.get("usage"),
                    "model_usage": envelope.get("modelUsage"),
                    "total_cost_usd": envelope.get("total_cost_usd"),
                    "num_turns": envelope.get("num_turns"),
                    "is_error": envelope.get("is_error"),
                    "session_id": envelope.get("session_id"),
                    "api_duration_seconds": (
                        round(envelope["duration_api_ms"] / 1000.0, 1)
                        if isinstance(envelope.get("duration_api_ms"), (int, float))
                        else None
                    ),
                })
            return redactor.data(result)
        except RuntimeError as exc:
            safe_message = redactor.text(str(exc))
            if safe_message != str(exc):
                raise RuntimeError(safe_message) from None
            raise
        except Exception as exc:
            last_error = redactor.text(str(exc))
            record.update({
                "error": last_error,
                "wall_seconds": round(time.time() - started, 1),
            })
            _log_llm_call(record, redactor)
            if proc is not None and proc.poll() is None:
                _kill_process_tree(proc)

        if attempt == max_retries:
            raise RuntimeError(last_error)

    raise RuntimeError(last_error or "claude command failed")
