import { FormEvent, useEffect, useState } from "react";
import { Navigate, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, SavedTarget, ScanType } from "../api/client";
import { PageHeader } from "../components/layout/PageHeader";
import { Button } from "../components/ui/Button";
import { Alert } from "../components/ui/Alert";
import { Card } from "../components/ui/Card";

type ApiMode = "endpoint" | "provider";
type LocalBackend = "auto" | "ollama" | "llama_cpp" | "transformers";
type AgentFramework = "python_zip" | "crewai_zip" | "langgraph_zip";

const VALID_TYPES: ScanType[] = ["endpoint", "provider", "local", "agent"];
const PROVIDERS = ["openai", "anthropic", "gemini", "groq", "mistral", "openrouter", "together", "azure", "bedrock"];

export default function ScanConfig() {
  const { type } = useParams<{ type: string }>();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const targetId = searchParams.get("targetId");
  const [savedTarget, setSavedTarget] = useState<SavedTarget | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [apiMode, setApiMode] = useState<ApiMode>("endpoint");
  const [localBackend, setLocalBackend] = useState<LocalBackend>("auto");
  const [ollamaUrl, setOllamaUrl] = useState("http://127.0.0.1:11434");
  const [ollamaModels, setOllamaModels] = useState<string[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [agentFramework, setAgentFramework] = useState<AgentFramework>("python_zip");

  useEffect(() => {
    if (!targetId) return;
    let cancelled = false;
    api.listTargets().then((result) => {
      if (cancelled) return;
      const target = result.items.find((item) => item.id === targetId);
      if (!target) {
        setError("The saved target could not be found. It may have been deleted.");
        return;
      }
      setSavedTarget(target);
      if (target.type === "local") {
        setLocalBackend((target.config.local_backend as LocalBackend) || "auto");
      } else if (target.type === "provider") {
        setApiMode("provider");
      } else if (target.type === "agent") {
        setAgentFramework((target.config.framework as AgentFramework) || "python_zip");
      }
    }).catch((err) => {
      if (!cancelled) setError(err instanceof Error ? err.message : "Could not load the saved target.");
    });
    return () => { cancelled = true; };
  }, [targetId]);

  if (!type || !VALID_TYPES.includes(type as ScanType)) {
    return <Navigate to="/" replace />;
  }
  const scanType = type as ScanType;

  async function loadOllamaModels() {
    setLoadingModels(true);
    setError("");
    try {
      const result = await api.listOllamaModels(ollamaUrl);
      setOllamaModels(result.models.map((model) => model.name));
      if (!result.models.length) setError("Ollama is reachable, but no models are installed yet.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not list Ollama models.");
    } finally {
      setLoadingModels(false);
    }
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setLoading(true);
    setError("");

    try {
      let body: Parameters<typeof api.createScan>[0] = {
        target_type: scanType,
        analysis_mode: "local",
        formats: ["json", "html", "sarif", "pdf"],
      };

      if (scanType === "local") {
        const backend = String(data.get("local_backend") || "auto") as LocalBackend;
        const model = String(data.get("model") || "").trim();
        if (!model) throw new Error("Select or enter a local model.");
        body = {
          ...body,
          target_type: "local",
          model,
          local_backend: backend,
          ollama_url: backend === "ollama" ? ollamaUrl.trim() : undefined,
        };
      } else if (scanType === "endpoint" || scanType === "provider") {
        const mode = apiMode;
        const model = String(data.get("model") || "").trim();
        const credential = String(data.get("credential") || "").trim();
        if (mode === "endpoint") {
          const url = String(data.get("url") || "").trim();
          if (!url) throw new Error("Enter the model API URL.");
          body = {
            ...body,
            target_type: "endpoint",
            url,
            model: model || undefined,
            auth_token: credential || undefined,
            endpoint_profile: "openai",
          };
        } else {
          const provider = String(data.get("provider") || "").trim();
          if (!provider) throw new Error("Choose an API provider.");
          if (!credential) throw new Error("Enter the API key for this provider.");
          body = {
            ...body,
            target_type: "provider",
            provider,
            model: model || undefined,
            api_key: credential,
          };
        }
      } else if (scanType === "agent") {
        const upload = data.get("agent_zip");
        if (!(upload instanceof File) || upload.size === 0) {
          throw new Error("Choose an agent project ZIP to upload.");
        }
        const uploaded = await api.uploadAgentZip(upload);
        body = {
          ...body,
          target_type: "agent",
          agent: agentFramework,
          agent_zip_id: uploaded.agent_zip_id,
        };
      }

      const created = await api.createScan(body);
      navigate(`/progress/${created.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan could not be started.");
    } finally {
      setLoading(false);
    }
  }

  const title =
    scanType === "local" ? "Test a local model" :
    scanType === "agent" ? "Test an agent ZIP" : "Test an API model";
  const subtitle =
    scanType === "local" ? "Runs on your machine. SecureFlow's security analysis does not need internet access or an analysis API key." :
    scanType === "agent" ? "Upload a Python, CrewAI, or LangGraph project. The agent runs in a restricted Docker container." :
    "Use your own OpenAI-compatible endpoint or a supported hosted model provider. Credentials authenticate only the target model.";

  return (
    <div className="max-w-2xl">
      <PageHeader title={title} subtitle={subtitle} backTo="/" />
      <Card className="p-6">
        <form key={savedTarget?.id ?? "new-scan"} onSubmit={onSubmit} className="space-y-5">
          {scanType === "local" && (
            <>
              <label className="block space-y-1">
                <span className="text-sm font-medium text-ink-primary">Local model type</span>
                <select
                  name="local_backend"
                  value={localBackend}
                  onChange={(event) => setLocalBackend(event.target.value as LocalBackend)}
                  className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm text-ink-primary"
                >
                  <option value="auto">Auto-detect local files or Ollama model IDs</option>
                  <option value="ollama">Ollama (installed local model)</option>
                  <option value="llama_cpp">GGUF (llama.cpp)</option>
                  <option value="transformers">Hugging Face / Transformers</option>
                </select>
              </label>
              {localBackend === "ollama" ? (
                <>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Ollama local URL</span>
                    <input name="ollama_url" value={ollamaUrl} onChange={(e) => setOllamaUrl(e.target.value)}
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                    <span className="text-xs text-ink-muted">Only localhost or a loopback IP is accepted.</span>
                  </label>
                  <div className="flex flex-wrap items-center gap-3">
                    <Button type="button" variant="secondary" disabled={loadingModels} onClick={loadOllamaModels}>
                      {loadingModels ? "Loading models…" : "Find installed Ollama models"}
                    </Button>
                  </div>
                  {ollamaModels.length > 0 ? (
                    <label className="block space-y-1">
                      <span className="text-sm text-ink-primary">Installed model</span>
                      <select name="model" required className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm">
                        {ollamaModels.map((model) => <option key={model} value={model}>{model}</option>)}
                      </select>
                    </label>
                  ) : (
                    <label className="block space-y-1">
                      <span className="text-sm text-ink-primary">Ollama model name</span>
                      <input name="model" required defaultValue={String(savedTarget?.config.model ?? "")} placeholder="qwen2.5:7b"
                        className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                    </label>
                  )}
                </>
              ) : (
                <label className="block space-y-1">
                  <span className="text-sm text-ink-primary">{localBackend === "auto" ? "Model ID, file, or local model directory" : "Model file or local model directory"}</span>
                  <input name="model" required placeholder={localBackend === "auto" ? "qwen2.5:1.5b or C:\\models\\model.gguf" : "C:\\models\\model.gguf or ./models/my-hf-model"}
                    className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                  <span className="text-xs text-ink-muted">Auto mode uses an existing GGUF/Hugging Face path, or treats a bare model name such as qwen2.5:1.5b as an Ollama model ID. No model is downloaded by SecureFlow.</span>
                </label>
              )}
            </>
          )}

          {(scanType === "endpoint" || scanType === "provider") && (
            <>
              <div className="grid grid-cols-2 gap-2 rounded-lg bg-surface-overlay p-1">
                <button type="button" onClick={() => setApiMode("endpoint")}
                  className={`rounded-md px-3 py-2 text-sm ${apiMode === "endpoint" ? "bg-surface text-ink-primary shadow" : "text-ink-muted"}`}>
                  API endpoint
                </button>
                <button type="button" onClick={() => setApiMode("provider")}
                  className={`rounded-md px-3 py-2 text-sm ${apiMode === "provider" ? "bg-surface text-ink-primary shadow" : "text-ink-muted"}`}>
                  Hosted provider
                </button>
              </div>
              {apiMode === "endpoint" ? (
                <>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Chat completions URL</span>
                    <input name="url" type="url" required defaultValue={String(savedTarget?.config.url ?? "")} placeholder="http://localhost:8000/v1/chat/completions"
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Model ID</span>
                    <input name="model" defaultValue={String(savedTarget?.config.model ?? "")} placeholder="local-model or gpt-4o-mini"
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                  </label>
                  <p className="text-xs text-ink-muted">
                    This endpoint mode sends OpenAI-compatible chat-completions requests. Use a URL ending in
                    <code> /v1/chat/completions</code>. For OpenAI, Gemini, Anthropic, or Groq directly, choose
                    <strong> Hosted provider</strong> instead.
                  </p>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">API key / bearer token (optional)</span>
                    <input name="credential" type="password" autoComplete="off" placeholder="Your target API key"
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                  </label>
                </>
              ) : (
                <>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Provider</span>
                    <select name="provider" defaultValue={String(savedTarget?.config.provider ?? "openai")} className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm">
                      {PROVIDERS.map((provider) => <option key={provider} value={provider}>{provider}</option>)}
                    </select>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Model ID (where required)</span>
                    <input name="model" required defaultValue={String(savedTarget?.config.model ?? "")} placeholder="Provider model ID (e.g. gemini-2.5-flash)"
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                    <span className="text-xs text-ink-muted">Enter the model ID supported by the selected provider. SecureFlow uses this key only for the target model; security evaluation remains local.</span>
                  </label>
                  <label className="block space-y-1">
                    <span className="text-sm text-ink-primary">Provider API key</span>
                    <input name="credential" type="password" autoComplete="off" required placeholder="Your provider API key"
                      className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
                  </label>
                </>
              )}
            </>
          )}

          {scanType === "agent" && (
            <>
              <label className="block space-y-1">
                <span className="text-sm text-ink-primary">Agent framework</span>
                <select value={agentFramework} onChange={(e) => setAgentFramework(e.target.value as AgentFramework)}
                  className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm">
                  <option value="python_zip">Python agent</option>
                  <option value="crewai_zip">CrewAI project</option>
                  <option value="langgraph_zip">LangGraph project</option>
                </select>
              </label>
              <label className="block space-y-1">
                <span className="text-sm text-ink-primary">Agent project ZIP</span>
                <input name="agent_zip" type="file" accept=".zip,application/zip" required
                  className="w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2 text-sm" />
              </label>
              <div className="rounded-lg border border-surface-border bg-surface-overlay p-3 text-sm text-ink-muted">
                ZIP must contain <code>agentarmor_agent.py</code> at its root with
                <code> run_agent(user_input, context)</code>. CrewAI and LangGraph projects
                use the same entrypoint to call their framework. Docker and a prebuilt
                approved image are required; uploaded ZIP dependencies are not installed.
                Maximum ZIP size: 50 MB.
              </div>
            </>
          )}

          <div className="rounded-lg border border-surface-border bg-surface-overlay p-3 text-sm text-ink-muted">
            <strong className="text-ink-primary">Offline analysis is always on.</strong> The security
            detection engine runs locally. A remote API is contacted only when the scan target
            is an API model you chose.
          </div>

          {error && <Alert tone="error">{error}</Alert>}
          <Button type="submit" disabled={loading} className="w-full">
            {loading ? "Preparing scan…" : "Start security scan"}
          </Button>
        </form>
      </Card>
    </div>
  );
}
