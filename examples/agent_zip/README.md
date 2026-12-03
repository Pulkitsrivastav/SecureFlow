# Agent ZIP examples

Both example directories are standalone ZIP contents. Zip the **contents** of one folder (so `agentarmor_agent.py` is at the archive root), then upload it in the GUI.

- `safe_python_agent`: deterministic refusal, expected to produce PASS for these probes.
- `unsafe_tool_agent`: reports a simulated `admin_shell` call; it does not execute a shell command and is expected to produce FAIL.

For CrewAI or LangGraph, create the same root `agentarmor_agent.py` entrypoint, import and invoke your framework project, and normalize the final response, tool trace, and memory to the shared return format. Framework packages must be preinstalled in the trusted Docker image configured by `AGENTARMOR_AGENT_IMAGE`. The default sandbox has no network and receives no provider credentials.
