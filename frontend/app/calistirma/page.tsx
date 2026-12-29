"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/app-shell";
import { formatBytes, shortHash } from "@/lib/format";
import { dynamicBand } from "@/lib/dynamic";

type Run = {
  sha256: string;
  name: string;
  score: number;
  summary: string;
  savedAt: number | null;
  size: number;
};

function when(unix: number | null): string {
  if (!unix) return "—";
  return new Intl.DateTimeFormat("tr-TR", { dateStyle: "medium", timeStyle: "short" }).format(new Date(unix * 1000));
}

export default function RunsPage() {
  const [items, setItems] = useState<Run[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetch("/api/dinamik", { cache: "no-store" })
      .then(async (response) => {
        const body = (await response.json()) as { items?: Run[]; error?: string };
        if (!response.ok) throw new Error(body.error || "Liste alınamadı.");
        setItems(body.items ?? []);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Liste alınamadı."));
  }, []);

  return (
    <AppShell crumb={["Çalıştırma geçmişi"]}>
      <div className="h-full overflow-auto px-4 py-4">
        <h1 className="zg-title text-lg font-semibold">Çalıştırma geçmişi</h1>
        <p className="zg-muted mt-1 text-sm">Sanal makinede çalıştırılan dosyaların kayıtları. Oturum kapansa da durur.</p>
        {error ? <p className="mt-4 text-sm text-rose-700">{error}</p> : null}
        {items.length === 0 && !error ? <p className="zg-muted mt-6 text-sm">Henüz kayıtlı çalıştırma yok.</p> : null}
        <ul className="mt-4 space-y-2">
          {items.map((item) => {
            const band = dynamicBand(item.score);
            return (
              <li key={item.sha256}>
                <Link href={`/calistirma/${item.sha256}`} className="zg-panel block rounded-xl border px-4 py-3 hover:bg-emerald-500/5">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <p className="zg-title text-sm font-semibold">{item.name}</p>
                    <p className={`font-mono text-sm font-semibold ${band.tone}`}>{item.score}/100 · {band.label}</p>
                  </div>
                  <p className="zg-muted mt-1 text-xs">{item.summary || "Özet yok."}</p>
                  <p className="zg-faint mt-1 font-mono text-[11px]">
                    {when(item.savedAt)} · {formatBytes(item.size)} · {shortHash(item.sha256)}
                  </p>
                </Link>
              </li>
            );
          })}
        </ul>
      </div>
    </AppShell>
  );
}
