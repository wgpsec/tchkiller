#!/usr/bin/env python3
"""
PreToolUse hook: block TodoWrite/TodoRead calls.

These tools waste API calls. Agents should use evidence_save/evidence_list
instead.

Register in .claude/settings.json:
  "PreToolUse": [{"matcher": "TodoWrite|TodoRead", "command": "python3 hooks/block_todowrite.py"}]

Exit codes:
  1 — block the tool call
  0 — allow (non-matching tools)
"""

import json
import sys


def main():
    try:
        raw = sys.stdin.read()
    except Exception:
        sys.exit(0)

    if not raw.strip():
        sys.exit(0)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        sys.exit(0)

    tool_name = data.get("tool_name", "")

    if tool_name in ("TodoWrite", "TodoRead"):
        result = {
            "decision": "block",
            "reason": (
                f"{tool_name} is DISABLED. "
                f"Use evidence_save() to record findings and evidence_list() to review them."
            ),
        }
        json.dump(result, sys.stdout)
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
