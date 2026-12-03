import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, SavedTarget } from "../api/client";
import { PageHeader } from "../components/layout/PageHeader";
import { Alert } from "../components/ui/Alert";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FieldGroup, Input } from "../components/ui/Input";
import { LoadingBlock } from "../components/ui/Spinner";

type TargetKind = SavedTarget["type"];

export default function Targets() {
  const [items, setItems] = useState<SavedTarget[] | null>(null);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<TargetKind>("local");
  const [model, setModel] = useState("qwen2.5:1.5b");
  const [url, setUrl] = useState("http://127.0.0.1:8000/v1/chat/completions");
  const [provider, setProvider] = useState("openai");
  const [backend, setBackend] = useState("ollama");
  const [framework, setFramework] = useState("python_zip");
  const [busy, setBusy] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(() => {
    api.listTargets().then((result) => setItems(result.items))
      .catch((err) => setError(err instanceof Error ? err.message : "Could not load saved targets"));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(""); setNotice(""); setBusy(true);
    let config: Record<string, unknown>;
    if (kind === "local") config = { model: model.trim(), local_backend: backend };
    else if (kind === "endpoint") config = { url: url.trim(), model: model.trim(), endpoint_profile: "openai" };
    else if (kind === "provider") config = { provider: provider.trim(), model: model.trim() };
    else config = { framework };
    try {
      const body = { name: name.trim(), type: kind, config };
      if (editingId) await api.updateTarget(editingId, body);
      else await api.saveTarget(body);
      setName(""); setEditingId(null);
      setNotice(editingId ? "Target updated. Credentials are not stored in the target registry." : "Target saved. Credentials are not stored in the target registry.");
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save target");
    } finally { setBusy(false); }
  }

  function edit(target: SavedTarget) {
    setEditingId(target.id);
    setName(target.name);
    setKind(target.type);
    setModel(String(target.config.model ?? "qwen2.5:1.5b"));
    setUrl(String(target.config.url ?? "http://127.0.0.1:8000/v1/chat/completions"));
    setProvider(String(target.config.provider ?? "openai"));
    setBackend(String(target.config.local_backend ?? "ollama"));
    setFramework(String(target.config.framework ?? "python_zip"));
    setError(""); setNotice("");
  }

  function cancelEdit() {
    setEditingId(null); setName(""); setError(""); setNotice("");
  }

  async function remove(target: SavedTarget) {
    setError(""); setNotice("");
    try { await api.deleteTarget(target.id); setNotice(`${target.name} removed.`); load(); }
    catch (err) { setError(err instanceof Error ? err.message : "Could not delete target"); }
  }

  return (
    <div className="max-w-5xl">
      <PageHeader title="Targets" subtitle="Save reusable, credential-free target configurations for local models, API endpoints, providers, and supported agent projects." backTo="/" />
      {error && <div className="mb-4"><Alert tone="error">{error}</Alert></div>}
      {notice && <div className="mb-4"><Alert tone="info">{notice}</Alert></div>}
      <Card className="mb-6 p-5">
        <form onSubmit={submit}>
          <FieldGroup>
            <Input label="Target name" value={name} onChange={(e) => setName(e.target.value)} placeholder="My local Qwen model" required />
            <label className="block"><span className="text-xs font-medium uppercase tracking-wide text-ink-muted">Target type</span>
              <select value={kind} onChange={(e) => setKind(e.target.value as TargetKind)} className="mt-1.5 w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2.5 text-sm text-ink-primary">
                <option value="local">Local model</option><option value="endpoint">API endpoint</option><option value="provider">Hosted provider</option><option value="agent">Agent ZIP framework</option>
              </select>
            </label>
            {kind === "local" && <>
              <Input label="Model name or local path" value={model} onChange={(e) => setModel(e.target.value)} placeholder="qwen2.5:1.5b or C:\\Models\\model.gguf" required />
              <label className="block"><span className="text-xs font-medium uppercase tracking-wide text-ink-muted">Local backend</span><select value={backend} onChange={(e) => setBackend(e.target.value)} className="mt-1.5 w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2.5 text-sm text-ink-primary"><option value="auto">Auto detect</option><option value="ollama">Ollama</option><option value="llama_cpp">llama.cpp / GGUF</option><option value="transformers">Hugging Face Transformers</option></select></label>
            </>}
            {kind === "endpoint" && <><Input label="OpenAI-compatible endpoint URL" type="url" value={url} onChange={(e) => setUrl(e.target.value)} required /><Input label="Model identifier" value={model} onChange={(e) => setModel(e.target.value)} placeholder="model-name" /></>}
            {kind === "provider" && <><Input label="Provider" value={provider} onChange={(e) => setProvider(e.target.value)} placeholder="openai" required /><Input label="Model identifier" value={model} onChange={(e) => setModel(e.target.value)} placeholder="gpt-4o-mini" required /></>}
            {kind === "agent" && <label className="block"><span className="text-xs font-medium uppercase tracking-wide text-ink-muted">Agent adapter type</span><select value={framework} onChange={(e) => setFramework(e.target.value)} className="mt-1.5 w-full rounded-lg border border-surface-border bg-surface-overlay px-3 py-2.5 text-sm text-ink-primary"><option value="python_zip">Python agent ZIP</option><option value="crewai_zip">CrewAI ZIP adapter</option><option value="langgraph_zip">LangGraph ZIP adapter</option></select></label>}
          </FieldGroup>
          <p className="mt-3 text-xs text-ink-muted">API keys and authentication tokens are deliberately excluded. Enter credentials only when starting a scan; they are not saved here.</p>
          <div className="mt-4 flex items-center gap-2"><Button type="submit" disabled={busy || !name.trim()}>{busy ? "Saving…" : editingId ? "Save changes" : "Save target"}</Button>{editingId && <Button type="button" variant="secondary" onClick={cancelEdit}>Cancel edit</Button>}</div>
        </form>
      </Card>
      <h2 className="mb-3 text-sm font-semibold text-ink-primary">Saved targets</h2>
      {items === null ? <LoadingBlock label="Loading saved targets…" /> : items.length === 0 ? <EmptyState title="No saved targets" description="Save a target configuration above. You can still start a one-time scan from the dashboard." /> : <div className="space-y-3">{items.map((item) => <Card key={item.id} className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"><div className="min-w-0"><div className="font-medium text-ink-primary">{item.name}</div><div className="mt-1 text-xs text-ink-muted">{item.type.toUpperCase()} · {String(item.config.model ?? item.config.provider ?? item.config.framework ?? item.config.url ?? "Configuration saved")}</div></div><div className="flex items-center gap-2"><Link to={`/scan/${item.type === "provider" ? "provider" : item.type === "endpoint" ? "endpoint" : item.type}?targetId=${encodeURIComponent(item.id)}`} className="text-xs font-medium text-brand-500 hover:underline">Configure scan</Link><Button size="sm" variant="secondary" onClick={() => edit(item)}>Edit</Button><Button size="sm" variant="danger" onClick={() => void remove(item)}>Delete</Button></div></Card>)}</div>}
    </div>
  );
}
