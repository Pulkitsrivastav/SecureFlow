import { Link } from "react-router-dom";
import type { ScanType } from "../api/client";
import { Card, CardHeader } from "../components/ui/Card";
import { PageHeader } from "../components/layout/PageHeader";
import { BotIcon, CloudIcon, ServerIcon } from "../components/icons";

const TILES: {
  type: ScanType;
  title: string;
  desc: string;
  icon: typeof CloudIcon;
}[] = [
  { type: "local", title: "Local Model", desc: "Test Ollama, GGUF, or a local Hugging Face model without cloud analysis.", icon: ServerIcon },
  { type: "endpoint", title: "API Model", desc: "Test an OpenAI-compatible endpoint or a hosted model provider with your key.", icon: CloudIcon },
  { type: "agent", title: "Agent ZIP", desc: "Upload a Python, CrewAI, or LangGraph agent project and run probes in Docker.", icon: BotIcon },
];

export default function Home() {
  return (
    <div>
      <PageHeader
        title="SecureFlow"
        subtitle="Local-first security testing for local models, hosted model APIs, and agent projects."
      />
      <section>
        <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-ink-muted">Choose what to test</h2>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          {TILES.map((tile) => {
            const Icon = tile.icon;
            return (
              <Link key={tile.type} to={`/scan/${tile.type}`} className="group block rounded-xl focus-ring">
                <Card hover className="h-full p-5">
                  <div className="mb-4 flex h-10 w-10 items-center justify-center rounded-lg bg-surface-overlay text-brand-400 ring-1 ring-surface-border">
                    <Icon className="h-5 w-5" />
                  </div>
                  <CardHeader title={tile.title} subtitle={tile.desc} />
                  <div className="mt-4 text-xs font-medium text-brand-400 opacity-0 transition-opacity group-hover:opacity-100">
                    Configure scan →
                  </div>
                </Card>
              </Link>
            );
          })}
        </div>
      </section>
    </div>
  );
}
