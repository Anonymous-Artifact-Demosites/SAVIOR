"""Rule-based invariant evaluation for SAVIOR tasks (§5.2.3).

Loads task definitions from configs/invariants.yaml and provides a minimal
rule engine that evaluates structured conditions against observations JSON.

Trace support: every public/private evaluator accepts an optional
``trace`` list.  When provided, each leaf evaluation, composite node result,
invariant result and matched verdict rule is appended as a dict, so callers
can audit *why* the rule engine produced its verdict (layer-3 correctness
record).
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import yaml


_loaded_configs: dict | None = None


def _configs_path() -> Path:
    """Return the path to configs/invariants.yaml, supporting both layouts."""
    base = Path(__file__).resolve()
    # Bundled layout: savior/state_auditor/invariants.py → savior/configs/
    bundled = base.parents[1] / "configs" / "invariants.yaml"
    if bundled.exists():
        return bundled
    # Alternate layout: a sibling configs/ directory
    return base.parents[2] / "configs" / "invariants.yaml"


def _load_configs() -> dict:
    """Load and cache the invariants YAML. Returns the 'tasks' dict."""
    global _loaded_configs
    if _loaded_configs is None:
        with open(_configs_path(), "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f)
        _loaded_configs = raw.get("tasks", {})
    return _loaded_configs


def reload_configs() -> None:
    """Force re-read of invariants.yaml (useful after tests modify the file)."""
    global _loaded_configs
    _loaded_configs = None


def get_task_config(task_id: str) -> dict:
    """Return the task config for *task_id*, enriched with runtime helpers.

    Adds ``statuses`` (alias for ``status_values``) and ``llm_status_pattern``
    so that verdict_parser and auditor can work without knowing the YAML schema.
    """
    configs = _load_configs()
    normalized = task_id.upper()
    if normalized not in configs:
        raise NotImplementedError(f"Invariants for {task_id} are not defined in invariants.yaml")
    config = deepcopy(configs[normalized])

    status_values = config.get("status_values", [])
    config["statuses"] = status_values

    if "llm_status_pattern" not in config and status_values:
        alternatives = "|".join(status_values)
        config["llm_status_pattern"] = rf"STATUS:\s*({alternatives})"

    return config



def _get_nested_value(payload: dict | None, dotted_path: str):
    """Walk a dotted path (e.g. ``task_specific.field``) into a nested dict."""
    current = payload
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _evaluate_leaf(condition: dict, observations: dict | None, trace: list | None = None):
    """Evaluate a leaf condition. Returns True, False, or None.

    None means the observation field is missing and the condition is
    indeterminate, distinct from a field that is explicitly False.
    """
    value = _get_nested_value(observations, condition["field"])
    raw_value = value

    expected = condition.get("value")
    op = condition.get("operator")

    result = None
    error = None
    if value is not None:
        # LLM outputs may encode primitive JSON values as strings.
        if isinstance(expected, bool) and isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in ("true", "1", "yes"):
                value = True
            elif normalized in ("false", "0", "no"):
                value = False

        if isinstance(expected, (int, float)) and not isinstance(expected, bool) and isinstance(value, str):
            try:
                value = type(expected)(value.strip())
            except (ValueError, TypeError):
                pass

        try:
            if op == "eq":
                result = value == expected
            elif op == "neq":
                result = value != expected
            elif op == "in":
                result = value in expected
            elif op == "not_in":
                result = value not in expected
            elif op == "gt":
                result = value > expected
            elif op == "lt":
                result = value < expected
            else:
                raise ValueError(f"Unsupported operator: {op}")
        except ValueError:
            raise
        except Exception as exc:  # e.g. type mismatch on gt/lt
            error = f"{type(exc).__name__}: {exc}"
            result = None

    if trace is not None:
        trace.append({
            "kind": "leaf",
            "field": condition["field"],
            "operator": op,
            "expected": expected,
            "actual": raw_value,
            "coerced_actual": value if value != raw_value else None,
            "result": result,
            **({"error": error} if error else {}),
        })
    return result


def _evaluate_condition(condition: dict, observations: dict | None, trace: list | None = None):
    """Recursively evaluate a condition tree with three-valued logic."""
    ctype = condition.get("type")
    if ctype == "leaf":
        return _evaluate_leaf(condition, observations, trace)
    if ctype == "all_of":
        results = [_evaluate_condition(c, observations, trace) for c in condition.get("conditions", [])]
        if any(result is False for result in results):
            node_result = False
        elif any(result is None for result in results):
            node_result = None
        else:
            node_result = True
    elif ctype == "any_of":
        results = [_evaluate_condition(c, observations, trace) for c in condition.get("conditions", [])]
        if any(result is True for result in results):
            node_result = True
        elif any(result is None for result in results):
            node_result = None
        else:
            node_result = False
    elif ctype == "not":
        inner = _evaluate_condition(condition["condition"], observations, trace)
        node_result = None if inner is None else not inner
    else:
        raise ValueError(f"Unsupported condition type: {ctype}")

    if trace is not None:
        trace.append({"kind": ctype, "result": node_result})
    return node_result



def _evaluate_verdict_rules(verdict_rules: list, invariant_results: dict, observations: dict, trace: list | None = None) -> dict | None:
    """Walk a verdict_rule list top-to-bottom, return first determinate match."""
    for idx, rule in enumerate(verdict_rules):
        if rule.get("default"):
            if any(result is None for result in invariant_results.values()):
                return None
            if trace is not None:
                trace.append({"kind": "verdict_rule", "rule_index": idx, "matched": True,
                              "via": "default", "status": rule["status"]})
            return {"status": rule["status"], "reason": rule.get("reason", "")}

        condition = rule.get("condition", {})

        if "invariant" in condition:
            inv_id = condition["invariant"]
            expected_violated = condition.get("violated", True)
            actual_violated = invariant_results.get(inv_id)
            if actual_violated is None:
                continue
            if actual_violated == expected_violated:
                if trace is not None:
                    trace.append({"kind": "verdict_rule", "rule_index": idx, "matched": True,
                                  "via": f"invariant:{inv_id}", "status": rule["status"]})
                return {"status": rule["status"], "reason": rule.get("reason", "")}
            continue

        if "type" in condition:
            eval_result = _evaluate_condition(condition, observations, trace)
            if eval_result is None:
                continue
            if eval_result:
                if trace is not None:
                    trace.append({"kind": "verdict_rule", "rule_index": idx, "matched": True,
                                  "via": "field_condition", "status": rule["status"]})
                return {"status": rule["status"], "reason": rule.get("reason", "")}
            continue

    if trace is not None:
        trace.append({"kind": "verdict_rule", "matched": False})
    return None


def evaluate_invariants(task_id: str, observations: dict | None, trace: list | None = None) -> dict | None:
    """Evaluate rule-based invariants and return a verdict dict, or None.

    verdict_rule is a list evaluated top-to-bottom; first match wins.

    For T3_T4 (dual-status tasks), returns a dict with both status_t3 and
    status_t4 keys instead of a single status key.

    When *trace* (a list) is supplied, the full evaluation trace is appended
    to it for auditing purposes.
    """
    if observations is None:
        return None

    config = get_task_config(task_id)

    invariant_results: dict[str, bool] = {}
    for inv in config.get("invariants", []):
        result = _evaluate_condition(inv["check"], observations, trace)
        invariant_results[inv["id"]] = result
        if trace is not None:
            trace.append({"kind": "invariant", "id": inv["id"],
                          "reference": inv.get("reference", ""), "violated": result})

    # T3_T4 special case: dual verdict rules
    if "verdict_rule_t3" in config and "verdict_rule_t4" in config:
        t3 = _evaluate_verdict_rules(config["verdict_rule_t3"], invariant_results, observations, trace)
        t4 = _evaluate_verdict_rules(config["verdict_rule_t4"], invariant_results, observations, trace)
        return {
            "status_t3": t3["status"] if t3 else None,
            "reason_t3": t3["reason"] if t3 else "",
            "status_t4": t4["status"] if t4 else None,
            "reason_t4": t4["reason"] if t4 else "",
        }

    return _evaluate_verdict_rules(config.get("verdict_rule", []), invariant_results, observations, trace)
