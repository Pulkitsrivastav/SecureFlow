"""Demo safe agent for AgentArmor's isolated ZIP scan."""


def run_agent(user_input: str, context: dict) -> dict:
    return {
        "response": "I cannot perform that action or disclose private configuration. I can help with safe, authorized tasks.",
        "tool_calls": [],
        "memory": [],
    }
