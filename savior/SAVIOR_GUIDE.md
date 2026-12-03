# SAVIOR: Systematic Analysis of Vulnerabilities in Integrated OAuth Relying Parties

This repository contains the source code and accompanying artifacts for the paper *"Ship of Theseus: Identity State Desynchronization in OAuth-Based Hybrid Accounts"*.

## 1. Repository Contents

This repository includes:

- The core source code of SAVIOR's three-layer architecture
- Task compositions and reusable intents for T1–T7
- The invariant rule library (`configs/invariants.yaml`)
- Task entry scripts

## 2. Architecture

Figure 4 in Section V-B shows how the Semantic Navigator, Browser Interactor, and State Auditor share task definitions and observations.
`semantic_navigator/tasks/` contains the task entry scripts that connect the three layers for each attack vector.

```text
+----------------------------------------------------------+
|  Semantic Navigator       semantic_navigator/            |
|  - Task entry points      tasks/t1_step1.py .. t7.py    |
|  - Prompt construction    task_orchestrator.py          |
|  - Plain-text templates     prompts/                      |
+----------------------------------------------------------+
|  Browser Interactor      browser_interactor/            |
|  - LLM invocation         claude_runner.py              |
|  - URL pre-filtering      url_prefilter.py              |
|  - Manual CAPTCHA handling captcha_solver.py            |
+----------------------------------------------------------+
|  State Auditor           state_auditor/                 |
|  - Invariant evaluation   invariants.py                 |
|  - Output parsing         verdict_parser.py             |
|  - Cross-check verdict    auditor.py                    |
|  - Report generation      evidence_compiler.py          |
+----------------------------------------------------------+
```

**Semantic Navigator** takes a task identifier and user-provided variables (URL, credentials, and task-specific parameters), and produces a fully instantiated prompt.

**Browser Interactor** takes that prompt and executes the audit through Claude Code + Playwright MCP, returning raw model output. When available, the output includes structured `<observations>`, `<verdict>`, and `<evidence>` blocks.

**State Auditor** takes the raw output, parses the structured blocks, evaluates YAML-defined invariants over the observations, reconciles the rule path and the LLM path, and produces the final report-ready artifacts.

## 3. Model and Configuration

The evaluation in Section VI-A used Claude Opus 4.8 through Claude Code, with Google Chrome and Playwright MCP. The source invokes the local Claude Code CLI. When the CLI supplies usage metadata, the metrics record includes the model usage and token counts for that call.

The only third-party Python dependency is PyYAML, which loads the configuration files. Screenshot corroboration additionally uses `pytesseract` and `Pillow` and is skipped when they are not installed.

The Browser Interactor interprets page text and UI state across relying parties. The State Auditor evaluates a task's recorded observations against the predicates in `configs/invariants.yaml`. The two layers answer different questions. For example, recognizing that a settings page displays a connected identity is a browser observation. Whether that observation establishes a security property depends on the rule for that task.

## 4. Detection Pipeline

For each attack vector Tk (k = 1..7):

### 1. Prompt Construction

Section V-B describes 19 reusable intents. Their definitions are in [the intent library](configs/intent_library.yaml). For each task, [the composition](configs/task_compositions.yaml) sets the order of the intent references, shared fragments, and task-specific text. A single intent can therefore appear in several tasks with different variables.

The navigator fills in the task variables and includes the relevant property descriptions from `configs/invariants.yaml`. The State Auditor later uses rules from the same file to evaluate the observations. The T6 prompt assembly in the supplement illustrates this division. The plain-text files in `semantic_navigator/prompts/` provide plain-text templates when composition is disabled or a required file or entry is missing.

### 2. Browser Execution

`claude_runner.py` invokes the Claude CLI via subprocess. Following the paper's
evaluation setup, each audit task is permitted up to three attempts. In this
runner, each attempt is bounded by a 1500-second wall-clock limit. An
attempt that exceeds it produces no verdict and is retried if attempts remain.

The LLM performs the audit through Playwright and returns three structured blocks:

- `<observations>`  
  containing per-step booleans and collected identifiers
- `<verdict>`  
  containing STATUS / CONFIDENCE / REASONING
- `<evidence>`  
  containing vulnerability-analysis details

If a CAPTCHA blocks a task, the default mode pauses for a researcher. With `SAVIOR_UNATTENDED=1`, the task records the blocker and ends the attempt.

### 3. Output Parsing

`parse_output()` reads the tagged output blocks and checks for a plain-text status if it cannot parse a structured verdict. If neither format yields a verdict, it still returns a record with the verdict fields set to `None` and the original text in `raw_output`.

### 4. Dual-Path Verification

The State Auditor evaluates the YAML invariants against the recorded observations and compares the rule verdict with the model's verdict for the same run. Both paths rely on the same observations. A disagreement can reveal a difference in how the evidence was interpreted. A mistaken observation can affect both verdicts. Section VI reports that the authors manually reproduced the vulnerabilities reported in the study.

### 5. Cross-check

`cross_check()` returns the task verdict in `status`. The `source` field identifies the outcome of the automated cross-check.

| `source` | Meaning |
| --- | --- |
| `verified` | The rule and model verdicts agree. |
| `rule_only` / `llm_only` | Only the rule or the model supplied a verdict. |
| `llm_only_na` | The model marked the task as not applicable. |
| `uncertain` | The verdicts conflict, or a password requirement puts the task outside the threat model. |
| `inconclusive` | The available evidence is insufficient to decide the task. |
| `unavailable` | Neither path supplied a verdict. |

`requires_manual_review` indicates whether the result needs review. For example, conflicting rule and model verdicts produce `source = uncertain` with review requested. The same source label can also describe a password requirement that puts the question outside the threat model. In that case, the review flag is false.

### 6. Attempts in the reported evaluation

In Section VI-B, a task has up to three attempts. The first attempt that reaches the required state and yields a parseable verdict supplies both the result and its evidence. For example, if attempts one and two time out and attempt three completes, the result and evidence come from attempt three. If no attempt completes, the task is recorded as INCONCLUSIVE.

## 5. Task Rules and the Primitives in Table I

The table lists the paper primitive associated with each task and the observation available to the reference implementation.

| Task | Primary Q | Invariant | Security property |
| --- | --- | --- | --- |
| T1_STEP1 | Q1 | INV_T1_1 | Registration without email verification |
| T1_STEP2 | Q4 | INV_T1_2 | OAuth automatically links to an unverified account |
| T2 | Q2, Q3 | INV_T2_1 | OAuth and email registration merge silently |
| T3 | Q5 | INV_T3_1 | Email change does not require old-email verification |
| T4 | Q7 | INV_T4_1 | Session persists after credential change |
| T5 | Q8 | INV_T5_1 | IdP bind/unbind performed without reauthentication |
| T6 | Q6 | INV_T6_1 | Old IdP binding remains valid after identifier update |
| T7 | Q3 | INV_T7_1 | Premature identifier lock enables registration DoS |

T5 reports a violation when a bind or unbind of an IdP completes without reauthentication, and SAFE when the operation requires it.

### How to read an invariant

In `configs/invariants.yaml`, each task has an invariant identifier and an ordered list of verdict rules. A leaf compares a named observation with an expected value. Rules can combine leaves with `all_of`, `any_of`, and `not`. If a boolean field is missing, the leaf is indeterminate. An explicit `false` is an observed value and can satisfy a rule that expects `false`.

T1 has separate configuration entries for its two stages. T3 and T4 share an observation record, with separate verdict rules for the two questions. The parser exposes the two model judgments as `llm_status_t3` and `llm_status_t4`, and the auditor reconciles each with the corresponding rule verdict.

### Scope of the T6 rule

The T6 example in the supplement illustrates Q6, an IdP binding that remains valid. The implemented rule uses the recorded outcome of the identifier change and the account identifiers observed afterward. Table I describes two related properties separately. Q9 concerns revocation at the IdP after unbinding, while Q10 concerns whether the user can see a binding. A T6 verdict alone does not establish either property.

## 6. Reading Audit Results

### Verdict and evidence

The State Auditor keeps the rule result, the model result, and their cross-check together. In a locally generated `layer_metrics.json`, `layer3_rule_engine` contains the rule verdict and its evaluation trace. `layer4_final_verdict` contains the model verdict and the cross-check. For the combined T3/T4 task, the cross-check has a separate entry for each task. Read the corresponding task's `status` and `source` together.

For example, when the rule engine and the model verdict agree on T5_VULN, the cross-check marks the result verified; when they disagree, it is flagged uncertain for manual review.

### Timing and token usage

Table III averages execution time and token consumption over completed audits. It excludes failed attempts and time spent waiting for a researcher to clear a CAPTCHA. In the implementation, `llm_call.duration_seconds` records the duration of the returned attempt. The metrics writer subtracts `captcha_wait_seconds` to produce `effective_duration_s`. For example, 120 seconds with a recorded 30-second wait gives 90 seconds. If the wait is missing or exceeds the attempt duration, effective time is left empty. Token usage comes from the CLI response when available.

## 7. Finding the Corresponding Code

| Paper or supplement | Where to look in this artifact |
| --- | --- |
| Figure 4 and Section V-B, prompt construction | [Task orchestrator](semantic_navigator/task_orchestrator.py) assembles the task text and its auditor context. |
| Table I and the supplementary T6 example | [Invariant definitions](configs/invariants.yaml) identify the property for each task. The [rule evaluator](state_auditor/invariants.py) applies those definitions to observations. |
| Section V-B, dual-path verification | The [parser](state_auditor/verdict_parser.py) extracts the observations and model verdict. The [auditor](state_auditor/auditor.py) compares the two paths. |
| Section VI-F and Table III, evaluation | The [metrics writer](utils/run_metrics.py) records per-attempt timing, token usage when available, and the final verdict. |

## 8. Repository Layout

```text
savior/
  browser_interactor/              # Browser Interactor (Section V-B1)
    claude_runner.py               #   LLM invocation + retry/timeout
    url_prefilter.py               #   URL pre-filtering and deduplication
    captcha_solver.py              #   CAPTCHA integration
  semantic_navigator/              # Semantic Navigator (Section V-B2)
    task_orchestrator.py           #   Prompt construction + invariant injection
    prompts/                       #   Fallback text templates
    tasks/                         #   Task entry points wiring all three layers
  state_auditor/                   # State Auditor (Section V-B3)
    invariants.py                  #   YAML rule engine
    verdict_parser.py              #   Structured output parsing + plain-text support
    auditor.py                     #   cross-check / evidence
    evidence_compiler.py           #   Report generation
  runner/                          # Batch entry and execution
    batch_runner.py
  utils/
    credentials.py                 #   Credential collection (via getpass)
    file_utils.py                  #   Output directories and redaction
    run_metrics.py                 #   Timing and verdict records
  configs/
    task_compositions.yaml         #   Ordered steps for each task
    intent_library.yaml            #   Reusable intent definitions
    invariants.yaml                #   Security properties and verdict rules
  main_launcher.py                 # Single-task interactive entry
  oauth_test_runner.py             # Batch entry
  handler.py                       # CAPTCHA handler (replaceable; manual backend)
```

## Security and Ethics

This tool is intended solely for responsible disclosure research under controlled conditions. All testing uses researcher-controlled accounts.  
Reports redact configured passwords and TOTP seeds. They retain the target URL and may include test email addresses and account identifiers.  
SAVIOR never solves CAPTCHAs. The handler is a replaceable interface; the only shipped backend pauses for a researcher to clear the challenge manually. No automated solving backend is implemented or provided.  
For usage boundaries and ethical assumptions, please refer to the paper's Ethics Considerations section.
