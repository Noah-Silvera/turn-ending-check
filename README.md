# turn-ending-check

Stop hook that checks how an AI session ends its turn: a question must be an explicit ask, a pending approval nonce must not be buried, finished work must say so.

Unattended sessions go wrong at the last message: a question asked in the middle of prose, an approval code nobody sees, a "done" with work still pending. This hook reads the final message and blocks the stop with a specific fix when the ending is one of the known bad shapes.

The structural checks (header, options, nonce and question shape) need no model. An optional judge step uses an OpenAI-compatible chat endpoint (`TURN_CHECK_LLM_URL`, key in `LITELLM_API_KEY` or `~/.rule-toolkit/judge.env`); without it only the structural checks run.

Config: `RULE_TOOLKIT_STATE_DIR` (verdict log under `turn-ending/`), `TURN_CHECK_LLM_URL`.

## Install

```
/plugin marketplace add Noah-Silvera/turn-ending-check
/plugin install turn-ending-check@turn-ending-check
```

Part of the rule-enforcement toolkit for Claude Code (fail closed, block and never rewrite, ratchet baselines, report a bypass instead of using it). MIT licensed.
