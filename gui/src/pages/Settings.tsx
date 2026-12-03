import { useEffect, useState } from "react";
import { api, Settings } from "../api/client";
import { PageHeader } from "../components/layout/PageHeader";
import { Input } from "../components/ui/Input";
import { Card } from "../components/ui/Card";
import { Alert } from "../components/ui/Alert";
import { LoadingBlock } from "../components/ui/Spinner";
import { useTheme } from "../hooks/useTheme";

export default function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api.getSettings().then(setSettings)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load settings"));
  }, []);

  async function save(updates: Partial<Settings>) {
    try {
      const next = await api.updateSettings(updates);
      setSettings(next);
      setSaved(true);
      window.setTimeout(() => setSaved(false), 2000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings");
    }
  }

  if (!settings) {
    return <div className="max-w-xl"><PageHeader title="Settings" backTo="/" />
      {error ? <Alert tone="error">{error}</Alert> : <LoadingBlock label="Loading settings…" />}</div>;
  }

  return (
    <div className="max-w-xl">
      <PageHeader title="Settings" subtitle="Configure local model and report storage." backTo="/" />
      {error && <div className="mb-4"><Alert tone="error">{error}</Alert></div>}
      {saved && <div className="mb-4"><Alert tone="info">Settings saved.</Alert></div>}
      <Card className="divide-y divide-surface-border">
        <div className="p-5">
          <div className="text-sm font-medium text-ink-primary">Appearance</div>
          <div className="mt-3 flex gap-2">
            <button type="button" onClick={() => setTheme("light")}
              className={`rounded-lg border px-4 py-2 text-sm ${theme === "light" ? "border-brand-500 bg-brand-500/10" : "border-surface-border"}`}>Light</button>
            <button type="button" onClick={() => setTheme("dark")}
              className={`rounded-lg border px-4 py-2 text-sm ${theme === "dark" ? "border-brand-500 bg-brand-500/10" : "border-surface-border"}`}>Dark</button>
          </div>
        </div>
        <div className="p-5 space-y-4">
          <Input label="Local detector model directory" key={`model-${settings.model_dir}`}
            defaultValue={settings.model_dir}
            onBlur={(event) => { if (event.target.value !== settings.model_dir) save({ model_dir: event.target.value }); }} />
          <Input label="Report output directory" key={`out-${settings.output_dir}`}
            defaultValue={settings.output_dir}
            onBlur={(event) => { if (event.target.value !== settings.output_dir) save({ output_dir: event.target.value }); }} />
        </div>
      </Card>
    </div>
  );
}
