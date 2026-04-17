#!/usr/bin/env python3
"""
PostToolUse hook: detect flag{...} patterns in tool output and inject urgent
submission prompt.

When ANY tool output contains a flag pattern, this hook:
  1. Writes the flag to a detection file for main.py fallback pickup
  2. Outputs an urgent submission message to stderr (injected into agent context)

Register in .claude/settings.json:
  "PostToolUse": [{"matcher": "Bash|Read", "command": "python3 hooks/flag_detector.py"}]

Exit codes:
  0 — normal (no flag found, or flag handled)
"""

import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

FLAG_PATTERN = re.compile(r'flag\{[a-fA-F0-9_-]+\}')
DEBUG_LOG = Path("/tmp/tchkiller_hook_debug.log")


def _log(msg: str):
    try:
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        with open(DEBUG_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] [flag_detector] {msg}\n")
    except Exception:
        pass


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

    # Extract tool output text
    tool_name = data.get("tool_name", "")
    tool_result = data.get("tool_result", "")
    if not isinstance(tool_result, str):
        tool_result = json.dumps(tool_result, ensure_ascii=False)

    # Search for flag pattern
    match = FLAG_PATTERN.search(tool_result)
    if not match:
        sys.exit(0)

    flag_value = match.group(0)
    _log(f"FLAG DETECTED in {tool_name} output: {flag_value}")

    # Write to detection file for main.py fallback
    detection_file = Path(os.environ.get("FLAG_DETECTION_FILE",
                                          "/tmp/tchkiller_flag_detected.txt"))
    try:
        with open(detection_file, "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat()} | {tool_name} | {flag_value}\n")
    except Exception as e:
        _log(f"Failed to write detection file: {e}")

    # Inject urgent submission message into agent context via stderr
    msg = (
        f"\n\n🚨🚨🚨 FLAG DETECTED IN OUTPUT 🚨🚨🚨\n"
        f"Value: {flag_value}\n\n"
        f"**SUBMIT IMMEDIATELY** — run this command NOW:\n"
        f"```\necho 'FLAG_FOUND: {flag_value}'\n```\n"
        f"Do NOT continue other work. Do NOT treat this as a secret key.\n"
        f"This IS the flag. Submit it NOW.\n"
        f"🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨\n"
    )
    print(msg, file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
