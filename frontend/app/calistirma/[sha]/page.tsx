"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Download } from "lucide-react";
import { AppShell } from "@/components/app-shell";
import { DynamicResults } from "@/components/dynamic-results";
import type { DynReport } from "@/lib/dynamic";
import { downloadDynamicReport } from "@/lib/dynamic-report";

export default function RunDetailPage() {
  const params = useParams<{ sha: string }>();
  const sha = String(params.sha || "").toLowerCase();
  const [report, setReport] = useState<DynReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!/^[a-f0-9]{64}$/.test(sha)) {
      setError("Geçersiz özet.");
      return;
    }
    void fetch(`/api/dinamik/${sha}`, { cache: "no-store" })
      .then(async (response) => {
        const body = (await response.json()) as DynReport & { error?: string };
        if (!response.ok) throw new Error(body.error || "Rapor yok.");
        setReport(body);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Rapor okunamadı."));
  }, [sha]);

  return (
    <AppShell crumb={["Çalıştırma geçmişi", report?.job.name || "Rapor"]}>
      <div className="h-full overflow-auto px-4 py-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <Link href="/calistirma" className="zg-accent text-xs font-semibold">
            Listeye dön
          </Link>
          {report ? (
            <button
              type="button"
              onClick={() => downloadDynamicReport(report)}
              className="zg-btn inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-xs font-semibold"
            >
              <Download className="h-3.5 w-3.5" />
              Raporu indir
            </button>
          ) : null}
        </div>
        {error ? <p className="text-sm text-rose-700">{error}</p> : null}
        {!report && !error ? <p className="zg-muted text-sm">Rapor okunuyor…</p> : null}
        {report ? (
          <DynamicResults
            report={report}
            started={report.job.started}
            shotUrl={(n) => `/api/dinamik/${sha}/shot/${n}`}
          />
        ) : null}
      </div>
    </AppShell>
  );
}
