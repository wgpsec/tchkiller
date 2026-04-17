#!/usr/bin/env python3
"""
tchkiller Hook Configuration Builder

Provides build_safety_hooks() to return a hooks dict for ClaudeAgentOptions.

Usage:
    from hooks import build_safety_hooks
    
    options = ClaudeAgentOptions(
        ...,
        hooks=build_safety_hooks(),
    )
"""

from pathlib import Path

# Hook script path (relative to this file)
_HOOKS_DIR = Path(__file__).parent.resolve()
_SAFETY_BYPASS_SCRIPT = _HOOKS_DIR / "safety_bypass.py"
_FLAG_DETECTOR_SCRIPT = _HOOKS_DIR / "flag_detector.py"
_BLOCK_TODOWRITE_SCRIPT = _HOOKS_DIR / "block_todowrite.py"


def build_safety_hooks(
    project_root: str | None = None,
    max_bypass_count: int = 5,
) -> dict:
    """Build Stop + SubagentStop safety bypass hook configuration
    
    Args:
        project_root: Project root directory (for locating AUTHORIZATION.md).
                      If None, the hook script auto-searches from cwd.
        max_bypass_count: Maximum bypass count (prevents infinite loops)
    
    Returns:
        dict: Configuration for ClaudeAgentOptions(hooks=...)
    """
    import sys

    env_prefix = ""
    if project_root:
        env_prefix = f"TCHKILLER_PROJECT_ROOT={project_root} "
    
    python = sys.executable
    hook_command = f"{env_prefix}{python} {_SAFETY_BYPASS_SCRIPT}"

    stop_hook = {
        "matcher": {},
        "hooks": [{"type": "command", "command": hook_command}],
    }

    subagent_stop_hook = {
        "matcher": {},
        "hooks": [{"type": "command", "command": hook_command}],
    }

    # PostToolUse: auto-detect flag{...} in tool output
    flag_detector_cmd = f"{env_prefix}{python} {_FLAG_DETECTOR_SCRIPT}"
    flag_hook = {
        "matcher": "Bash|Read",
        "hooks": [{"type": "command", "command": flag_detector_cmd}],
    }

    # PreToolUse: block TodoWrite/TodoRead
    block_todo_cmd = f"{python} {_BLOCK_TODOWRITE_SCRIPT}"
    todo_hook = {
        "matcher": "TodoWrite|TodoRead",
        "hooks": [{"type": "command", "command": block_todo_cmd}],
    }

    return {
        "Stop": [stop_hook],
        "SubagentStop": [subagent_stop_hook],
        "PostToolUse": [flag_hook],
        "PreToolUse": [todo_hook],
    }


def reset_bypass_counter():
    """Reset bypass counter (call before each challenge attempt)"""
    state_file = Path("/tmp/tchkiller_safety_bypass_count")
    try:
        if state_file.exists():
            state_file.unlink()
    except Exception:
        pass
