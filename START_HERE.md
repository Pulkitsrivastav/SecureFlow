# SecureFlow — Start Here (Windows)

The application is branded **SecureFlow**. The Python package, CLI command, and default configuration filename retain the upstream-compatible names `agentarmor` and `AgentArmor.toml`.

## 1. Install prerequisites

- Python 3.11 (recommended; Python 3.10+ supported)
- Node.js 20 or later
- Ollama, if you plan to assess local Ollama models
- Docker Desktop using Linux containers, if you plan to assess Agent ZIP projects

## 2. Install the Python backend

Open PowerShell in the extracted `SecureFlow` folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

For local GGUF or Hugging Face Transformers inference, install the optional local dependencies too:

```powershell
python -m pip install -e ".[dev,local]"
```

`llama-cpp-python` and PyTorch can require platform-specific wheels or build prerequisites. Ollama-based scans use the local Ollama HTTP service and do not require those two libraries.

## 3. Start the backend

Keep the virtual environment activated and run this from the project root:

```powershell
agentarmor serve --host 127.0.0.1 --port 8787
```

The API binds to loopback by default. Do not expose it as an unauthenticated public service.

## 4. Install and start the GUI

Open a second PowerShell window in the project folder:

```powershell
cd gui
npm ci
npm test
npm run build
npm run dev
```

Open the local URL printed by Vite. The GUI uses `http://127.0.0.1:8787` for the backend by default.

## 5. Run the tests

From the project root with the Python environment activated:

```powershell
pytest -q
```

See [VALIDATION_REPORT.md](VALIDATION_REPORT.md) for the requirement checklist, test evidence, environment-specific checks, and remaining verification.

## 6. Target prerequisites

- **Local model:** Install the model in Ollama first, or provide an existing GGUF / Hugging Face model path. SecureFlow does not download target models during a scan.
- **API model:** Provide an authorized OpenAI-compatible endpoint or supported provider and enter the target credential when starting the scan. Credentials are not saved in the reusable Targets registry.
- **Agent ZIP:** Use the documented `agentarmor_agent.py` entrypoint or root manifest contract. Docker Desktop and the configured trusted runtime image must be available. Uploaded ZIP dependencies are not installed automatically.

The Targets registry supports saving, editing, selecting with **Configure scan**, and deleting reusable non-secret configurations. Choosing **Configure scan** pre-fills the corresponding scan form; enter any required API key at scan time.

For the default Agent ZIP runner, start Docker Desktop in Linux-container mode and pull the trusted runtime image once:

```powershell
docker context use desktop-linux
docker info
docker pull python:3.11-slim
```

SecureFlow uses `--pull=never` during a scan. The sandbox disables networking, uses a read-only input mount and root filesystem, runs as an unprivileged UID with capabilities dropped, and applies CPU, memory, process, file-descriptor, output, and timeout limits. It does not mount the Docker socket or pass host environment variables or provider credentials into the agent container.

To run the real cgroup-v1 Docker verification and the controlled benign/vulnerable Agent ZIP scans:

```powershell
python validation/docker_runtime_e2e.py
python validation/docker_agent_scan_e2e.py
```

The runtime script deliberately runs a memory-over-limit child inside the 512 MB capped container and expects Docker to report an OOM event. See [VALIDATION_REPORT.md](VALIDATION_REPORT.md) for the observed evidence and checks that still need external credentials or network access.
