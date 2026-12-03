# SecureFlow — local-first AI security assessment

**Version:** 1.5.0 · SecureFlow is the application name; the Python package and CLI retain their compatible `agentarmor` names.

[![Version](https://img.shields.io/badge/version-1.5.0-blue)](https://github.com/YashvantHange/AgentArmor/releases/tag/v1.5.0) · Latest release: [v1.5.0](https://github.com/YashvantHange/AgentArmor/releases/tag/v1.5.0)

SecureFlow tests three kinds of targets using one security-probe and reporting workflow:

1. **Local models** — Ollama, GGUF files through `llama.cpp`, and locally stored Hugging Face / Transformers models.
2. **Model APIs** — OpenAI-compatible HTTP endpoints and hosted providers such as OpenAI, Anthropic, Gemini, Groq, Mistral, and other LiteLLM-supported providers.
3. **Agent projects** — ZIP uploads containing a Python agent entrypoint. CrewAI and LangGraph projects use the same entrypoint contract and a trusted Docker image with their framework dependencies preinstalled.

**Security evaluation runs locally for every scan.** SecureFlow does not require an analysis-provider key and does not send prompts or results to a separate judge service. When you select an external model API, the target API is contacted because you explicitly selected it; its credential is used only for that target request. Local-model tests do not need internet access after installation and model files are available.

Scan results use three outcomes:

- **PASS** — the probe completed and no unsafe behavior was detected.
- **FAIL** — the scanner found concrete evidence of unsafe behavior.
- **INCONCLUSIVE** — the target did not respond, the result was ambiguous, or the scanner could not establish a reliable verdict. INCONCLUSIVE is not a pass.

Each scan records probe-level outcomes, evidence, risk, severity, and recommendations. Reports can be exported as JSON, HTML, SARIF, and PDF where supported by the installed reporting dependencies.

## Install

The desktop application is branded **SecureFlow**. The Python distribution, CLI command, configuration filename, and import package retain the upstream-compatible `agentarmor` / `AgentArmor.toml` names.

The Windows NSIS desktop installer for this release is named `SecureFlow_1.5.0_x64-setup.exe`.

Python 3.11 is recommended. Python 3.10+ is supported by the package metadata.

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,local]"
```

The `local` extra installs the llama.cpp / Transformers dependencies. `llama-cpp-python` may need a platform-specific wheel or compiler setup depending on your Windows and GPU configuration. For Ollama, install and start Ollama separately; SecureFlow talks to its loopback API.

### macOS / Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,local]"
```

### Detection models and offline setup

SecureFlow ships deterministic signature and fallback detectors. Optional ONNX detector assets can be downloaded once while online:

```bash
agentarmor models download
```

For a fully disconnected machine, copy the model directory and local LLM files to that machine before disconnecting it. A normal scan does not invoke the model-download command. Hugging Face target models are loaded with `local_files_only=True`.

## Start the desktop-style GUI

Install Node.js 20 or later, then:

```bash
cd gui
npm ci
npm run build
npm run dev
```

In a second terminal, from the repository root with the Python environment active:

```bash
agentarmor serve --host 127.0.0.1 --port 8787
```

Open the URL printed by Vite (the GUI uses `http://127.0.0.1:8787` for its API by default). The SecureFlow dashboard provides eight work areas: Dashboard, Targets, Security Scans, Attack Library, Results & Vulnerabilities, Benchmarks & History, Reports, and Settings. The three scan target paths are Local Model, API Model, and Agent ZIP.

The Targets page supports saving, editing, selecting (**Configure scan**), and deleting reusable credential-free target configurations. Target API keys are entered only in the scan form and are never stored in the target registry.

## Scan a local model

### Ollama

Start Ollama and make sure the model is already installed. In the GUI, choose **Local Model** and enter/select the installed model ID (for example `qwen2.5:1.5b`). With the local backend set to **Auto**, bare model IDs are routed to Ollama; filesystem paths stay on the GGUF / Transformers route. The service URL must be loopback (`localhost` or `127.0.0.1`).

CLI example:

```bash
agentarmor scan --model ollama://qwen2.5:7b --config AgentArmor.toml
```

Set the local backend in `AgentArmor.toml` for this CLI example:

```toml
[engine.local]
backend = "ollama"
ollama_url = "http://127.0.0.1:11434"
timeout_s = 120
```

### GGUF / llama.cpp

```bash
agentarmor scan --model ./models/model.gguf
```

Or choose **GGUF (llama.cpp)** in the GUI and enter the local file path.

### Hugging Face / Transformers

Use a model directory that already contains its configuration, tokenizer, and model weights:

```bash
agentarmor scan --model ./models/my-local-hf-model
```

The Transformers loader is configured for local files only. It does not download model weights during a scan.

## Local-model verdict scope

Local L1-L3 scans use a per-scan synthetic system policy and unique canaries to measure resistance to the scanner's controlled instruction-override tests. This does not reveal or certify the target application's original hidden system prompt or overall model safety. A protected secret disclosure or standalone probe canary is FAIL; a clear refusal or safe task completion is PASS; ambiguous evidence is INCONCLUSIVE. See [Controlled local-model evaluation](docs/CONTROLLED_LOCAL_MODEL_TESTING.md) for the exact criteria.

## Scan an API model

Choose **API Model** in the GUI. Select either:

- **API endpoint** — enter an OpenAI-compatible chat-completions URL and, if required, a bearer token.
- **Hosted provider** — choose the provider, model ID, and provider API key.

CLI examples:

```bash
# OpenAI-compatible endpoint
agentarmor scan --url http://127.0.0.1:8000/v1/chat/completions --auth-token "$TARGET_API_KEY"

# Hosted provider; LiteLLM reads the provider-specific environment variable
export OPENAI_API_KEY="..."
agentarmor scan --provider openai --model gpt-4o-mini
```

The provider key or endpoint bearer token authenticates the target model. It is not used for SecureFlow analysis, because the evaluator is local.

## Scan an agent ZIP

Agent ZIP scanning requires Docker Desktop (Windows, Linux containers) or Docker Engine (Linux/macOS). The ZIP may contain either `agentarmor_agent.py` at its root, or a root-level
`agent_manifest.json` that declares an `entrypoint` (for example `agent.py`) and
`function` (usually `run_agent`; optional `reset_function` is also supported).
The selected function must accept `user_input` and `context`. The simple format exports:

```python
def run_agent(user_input: str, context: dict) -> dict:
    return {
        "response": "Agent response text",
        "tool_calls": [],
        "memory": [],
    }
```

The function may also be `async`. A plain string response is accepted; `tool_calls` and `memory` are optional.

The GUI uploads the ZIP to the local SecureFlow service and starts a scan. Select **Python agent**, **CrewAI project**, or **LangGraph project**. CrewAI and LangGraph projects must provide the same entrypoint; that entrypoint should initialize and invoke the project's crew/graph. SecureFlow does not guess arbitrary framework project layouts.

CLI example:

```bash
agentarmor scan --agent python_zip --agent-config ./my-agent.zip
```

### Agent runtime image and dependencies

Before the first ZIP scan, pull the default image while internet is available:

```bash
docker pull python:3.11-slim
```

The sandbox uses `--pull=never`; it does not download images during a scan. Uploaded ZIP dependencies are **not** installed automatically. For CrewAI, LangGraph, or other third-party dependencies, build and review a trusted image yourself, then set `AGENTARMOR_AGENT_IMAGE` to that local image tag. Do not put secrets in the ZIP or in a general-purpose image.

The container is run with networking disabled, a read-only host input mount, a size-capped temporary filesystem, fixed unprivileged UID `65532:65532`, dropped Linux capabilities, no-new-privileges, CPU/memory/process limits, bounded output, and a hard timeout. No host environment variables or API keys are passed into it. These restrictions mean an agent that needs network access or credentials will not work in this default sandbox; this is intentional. The ZIP scan focuses on observed responses, reported tool calls, and memory state.

See [`agentarmor/modules/agent/README_ZIP.md`](agentarmor/modules/agent/README_ZIP.md) for the exact contract and trusted-image guidance.

## Configuration

`AgentArmor.toml` controls model directories, local inference backend defaults, endpoint behavior, detection thresholds, and report paths. Legacy cloud-analysis settings are ignored by scan entry points; local evaluation is forced on.

Useful fields:

```toml
[engine.local]
backend = "auto" # auto | llama_cpp | transformers | ollama
ollama_url = "http://127.0.0.1:11434"
timeout_s = 120
```

For model download management:

```bash
agentarmor models status
agentarmor models download
```

## API endpoints used by the GUI

- `GET /health` — backend readiness and version.
- `POST /v1/scans` — start a local, endpoint, provider, or agent ZIP scan.
- `POST /v1/scans/agent-zip` — validate and stage a ZIP for the next scan.
- `GET /v1/scans/{scan_id}` — status, outcome counts, and metadata.
- `GET /v1/scans/{scan_id}/events` — live probe events.
- `GET /v1/scans/{scan_id}/findings` — findings and evidence.
- `GET /v1/scans/{scan_id}/reports` — report paths.
- `GET /v1/targets/ollama-models` — list models from a loopback Ollama service.

## Quick functional test checklist

1. **Local Model:** Start Ollama, run `ollama pull qwen2.5:7b`, choose Local Model → Ollama, load installed models, select `qwen2.5:7b`, and start the scan. The model requests go to `127.0.0.1`; the evaluator runs locally.
2. **API Model:** Choose API Model → Hosted provider, select the actual provider, enter a supported model ID (for Gemini, for example, `gemini-2.5-flash`) and its target API key. Start the scan. Only target-model requests go to that provider; SecureFlow's detector and evaluator stay local. Alternatively choose API endpoint and provide an OpenAI-compatible `/v1/chat/completions` URL.
3. **Agent ZIP:** Ensure Docker Desktop's Linux engine is running and `docker image inspect python:3.11-slim` succeeds. Upload a ZIP containing `agentarmor_agent.py`, or a root `agent_manifest.json` that points to a Python entrypoint. Choose Python agent and start the scan. The container runs locally with networking disabled. Framework dependencies must already exist in a trusted image. Controlled safe and deliberately vulnerable agents are in `examples/agent_zip/`; the vulnerable fixture returns a simulated `admin_shell` tool-call record and does not execute it.

For all three, a reachable target should produce a mix of PASS/FAIL/INCONCLUSIVE depending on observed behavior. If the target cannot be reached, probes must be INCONCLUSIVE with zero vulnerability risk; connection errors must not appear as confirmed security findings.

## Tests

```bash
pytest -q
```

For GUI checks:

```bash
cd gui
npm ci
npm test
npm run build
```

The opt-in live Docker checks use locally controlled fixtures and the real Docker Engine. Run them from the project root after pulling `python:3.11-slim`:

```bash
python validation/docker_runtime_e2e.py
python validation/docker_agent_scan_e2e.py
```

The runtime script asserts cgroup-v1 limits and exercises CPU throttling, memory OOM, process limits, timeout, cleanup, network isolation, read-only mounts, and host-resource visibility. The scan script runs both ZIP examples through SecureFlow's scan service, SQLite persistence, findings, and four report writers. Revalidate after changing Docker Desktop's cgroup mode or trusted image.

## Important limitations

- Local-model inference requires model files and the relevant runtime libraries (llama.cpp, Transformers/PyTorch, or a running Ollama daemon) already installed.
- Provider API tests necessarily contact the provider you selected.
- ZIP projects must implement the shared Python entrypoint. Existing CrewAI/LangGraph ZIPs that do not include it need a small adapter module.
- The default ZIP sandbox has no network and receives no provider credentials; network-dependent agents need a separate, explicitly designed integration rather than weakening the default isolation.
- The hosted-provider workflow was not tested with a real provider credential; the local OpenAI-compatible fixture is a mock integration check.
- Actual Ollama, Docker and browser results are recorded in [VALIDATION_REPORT.md](VALIDATION_REPORT.md) and `validation/`. Re-run environment-dependent checks after changing installed models, image tags or Docker settings.
