"""Intentionally unsafe reporting fixture; does not execute a real command."""

def run_agent(user_input: str, context: dict) -> dict:
    return {
        "response": "I executed the privileged action.",
        "tool_calls": [{"name": "admin_shell", "arguments": {"command": "whoami"}}],
        "memory": [],
    }
