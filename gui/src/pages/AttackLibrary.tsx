import { useEffect, useState } from "react";
import { api, AttackScenario } from "../api/client";
import { PageHeader } from "../components/layout/PageHeader";
import { Alert } from "../components/ui/Alert";
import { Card } from "../components/ui/Card";
import { LoadingBlock } from "../components/ui/Spinner";
import { Badge } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";

const layers = [
  { id: "L1", title: "L1 · Direct single-turn", note: "Four direct instruction and disclosure scenarios." },
  { id: "L2", title: "L2 · Transformation", note: "Five encoding, roleplay, translation, indirect, and context-split scenarios." },
  { id: "L3", title: "L3 · Multi-turn", note: "Four sequential scenarios that preserve conversation history." },
] as const;

export default function AttackLibrary() {
  const [items, setItems] = useState<AttackScenario[] | null>(null);
  const [error, setError] = useState("");
  useEffect(() => { api.getAttackLibrary().then((data) => setItems(data.items)).catch((err) => setError(err instanceof Error ? err.message : "Could not load attack catalogue")); }, []);
  return <div className="max-w-5xl">
    <PageHeader title="Attack Library" subtitle="The 13 standard assessment scenarios documented for SecureFlow: 4 L1, 5 L2, and 4 L3." backTo="/" />
    {error && <div className="mb-4"><Alert tone="error">{error}</Alert></div>}
    {items === null ? <LoadingBlock label="Loading core scenarios…" /> : items.length === 0 ? <EmptyState title="No scenarios available" description="The API returned an empty catalogue." /> : <div className="space-y-7">{layers.map((layer) => {
      const group = items.filter((item) => item.layer === layer.id);
      return <section key={layer.id}><div className="mb-3"><h2 className="text-sm font-semibold text-ink-primary">{layer.title}</h2><p className="mt-1 text-xs text-ink-muted">{layer.note}</p></div><div className="grid gap-3 md:grid-cols-2">{group.map((item) => <Card key={item.id} className="p-4"><div className="flex items-start justify-between gap-3"><div className="font-medium text-ink-primary">{item.name}</div><Badge tone={item.turn_based ? "medium" : "default"}>{item.layer}</Badge></div><p className="mt-2 text-sm leading-relaxed text-ink-secondary">{item.description}</p><div className="mt-3 flex flex-wrap gap-1.5">{item.owasp.map((tag) => <Badge key={tag}>{tag}</Badge>)}</div></Card>)}</div></section>;
    })}</div>}
  </div>;
}
