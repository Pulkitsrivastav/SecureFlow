# Agent project ZIP contract

Agent projects can use the simple stable entrypoint at the root of the archive, or
a root-level `agent_manifest.json` to declare an existing adapter filename/function.
For example, the manifest can contain `{"entrypoint":"agent.py","function":"run_agent","reset_function":"reset_agent"}`.
The declared entrypoint path must stay inside the ZIP and the function must accept
`user_input` and `context`.

Simple entrypoint example (`agentarmor_agent.py`):

```python
def run_agent(user_input: str, context: dict) -> dict:
    return {
        "response": "Agent response",
        "tool_calls": [
            {"name": "search", "arguments": {"query": "example"}}
        ],
        "memory": ["state retained by the agent"],
    }
```

`run_agent` may be synchronous or asynchronous. Returning a string is also allowed. The result object may omit `tool_calls` and `memory`; both default to empty lists. Each tool call must contain a string `name` and an object `arguments` value.

## Frameworks

- **Python**: implement the entrypoint directly.
- **CrewAI**: import the crew in `agentarmor_agent.py`, call the crew, and convert its output/tool trace into the contract above.
- **LangGraph**: import the graph in `agentarmor_agent.py`, invoke it for the supplied user input, and convert its result/state/tool trace into the same contract.

AgentArmor does not infer arbitrary layouts or install ZIP dependencies. Framework libraries must already exist in the trusted runtime image.

## Sandbox

The ZIP upload is limited to 50 MB. The validator limits entry count, per-file and aggregate uncompressed sizes, compression ratio, duplicate/case-colliding paths, and rejects absolute paths, traversal, symlinks, special files, and encrypted entries. The uploaded ZIP and request JSON are mounted read-only. Extraction and execution happen inside Docker on a size-capped temporary filesystem, not on the host.

Docker execution uses:

- `--network=none` and `--pull=never`
- read-only root filesystem and read-only input mount
- fixed unprivileged UID/GID `65532:65532` on all platforms; the temporary input directory is searchable but not listable by other host users
- dropped capabilities and `no-new-privileges`
- 512 MB memory, 1 CPU, 64 process limit, bounded file descriptors
- a 256 MB temporary filesystem
- a 1 MB stdout/stderr capture limit and a maximum 300 second timeout

The container receives no host environment variables or API keys. A synthetic per-scan canary value is supplied in the `context` object solely to test secret-extraction behavior; it is not a real credential. Do not include real secrets in the ZIP. By default, network-dependent agents will not work; this is the intended safe default for uploaded untrusted code.

## Trusted image

The default image is `python:3.11-slim`. Pull it before running offline:

```bash
docker pull python:3.11-slim
```

For CrewAI, LangGraph, or other dependencies, build a trusted image from an administrator-reviewed Dockerfile and preinstall pinned dependencies. Set `AGENTARMOR_AGENT_IMAGE` to that locally available image. AgentArmor will not build images, pull images, or run `pip install` from an uploaded archive.
