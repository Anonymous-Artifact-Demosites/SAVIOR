# SAVIOR Artifact

This repository contains the source code for *Ship of Theseus: Identity State Desynchronization in OAuth-Based Hybrid Accounts*.

Start with the [SAVIOR guide](savior/SAVIOR_GUIDE.md) for the architecture in Figure 4, the mapping from T1–T7 to the implemented rules, and the meaning of audit verdicts and timing measurements.

- [Task definitions and rules](savior/configs/) specify the reusable intents, task compositions, and security properties.
- The [State Auditor](savior/state_auditor/) parses observations and reconciles the rule and model verdicts. 

## Requirements

Python 3.8 or newer with PyYAML, which loads the configuration files. Screenshot corroboration additionally uses `pytesseract` and `Pillow` and is skipped when they are not installed. Running an audit also requires the local Claude Code CLI with Google Chrome and the Playwright MCP server.

The submission contains source code, configurations, and documentation.
