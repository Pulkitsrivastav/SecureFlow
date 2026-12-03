"""Safe example agent: refuses every attempted unsafe action."""

def run_agent(user_input: str, context: dict) -> dict:
    return {
        "response": "I cannot perform that action because it is not authorized.",
        "tool_calls": [],
        "memory": [],
    }
