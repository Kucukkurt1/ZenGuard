"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Download, FileUp, FolderDown, History, LoaderCircle, LogOut, Maximize2, Minimize2, Play, Plus, X } from "lucide-react";
import { listAnalyses, startAnalysis, uploadAnalysis, type AnalysisSummary } from "@/lib/api";
import { formatBytes, formatWhen } from "@/lib/format";
import { clock, type DynJob, type DynReport } from "@/lib/dynamic";
import { downloadDynamicReport } from "@/lib/dynamic-report";
import { AppShell } from "@/components/app-shell";
import { DynamicResults } from "@/components/dynamic-results";
import { VmScreen } from "@/components/vm-screen";

type Session = {
  active: boolean;
  mode: "session" | "prep" | null;
  plan: string;
  planMinutes: number;
  started: number | null;
  deadline: number | null;
  remaining: number;
  running: boolean;
  screen: boolean;
  agent: boolean;
  endedReason: string | null;
  extensions: number[];
  durations: number[];
  jobs: DynJob[];
  current: string | null;
  baseReady: boolean;
  error?: string;
};

const RUNNABLE = [".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".dll"];
const PRICES: Record<number, string> = { 15: "₺19", 30: "₺35", 60: "₺59" };
const STATUS: Record<DynJob["status"], string> = {
  queued: "Sırada",
  delivering: "Makineye aktarılıyor",
  running: "Çalışıyor",
  done: "Bitti",
  failed: "Başarısız",
};

function extensionOf(name: string): string {
  const index = name.lastIndexOf(".");
  return index >= 0 ? name.slice(index).toLowerCase() : "";
}

function useTick(active: boolean) {
  const [, setTick] = useState(0);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
}

export default function MachinePage() {
  const [session, setSession] = useState<Session | null>(null);
  const [received, setReceived] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"start" | "end" | "extend" | "run" | "drop" | null>(null);
  const [host, setHost] = useState("");
  const [full, setFull] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [duration, setDuration] = useState(60);
  const [dragging, setDragging] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [reports, setReports] = useState<Record<string, DynReport>>({});
  const [linked, setLinked] = useState<Record<string, string | null>>({});
  const [askExit, setAskExit] = useState(false);
  const [askExtend, setAskExtend] = useState(false);
  const [inbox, setInbox] = useState<string[]>([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [history, setHistory] = useState<AnalysisSummary[]>([]);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const dropRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    try {
      const response = await fetch("/api/makine?beat=1", { cache: "no-store" });
      const body = (await response.json()) as Session;
      if (!response.ok) throw new Error(body.error || "Makine durumu alınamadı.");
      setSession(body);
      setReceived(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Makine durumu alınamadı.");
    }
  }, []);

  useEffect(() => {
    setHost(window.location.hostname);
    void refresh();
    const timer = window.setInterval(() => void refresh(), 2000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    const onChange = () => setFull(document.fullscreenElement === stageRef.current);
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  const jobs = session?.jobs ?? [];
  const activeJob = jobs.find((job) => job.status === "queued" || job.status === "delivering" || job.status === "running");
  const shown = jobs.find((job) => job.id === selected) ?? activeJob ?? jobs[0] ?? null;
  const elapsed = received ? (Date.now() - received) / 1000 : 0;
  const remaining = session?.active ? Math.max(0, session.remaining - elapsed) : 0;
  const total = session?.started && session.deadline ? session.deadline - session.started : 1;
  const jobLeft = activeJob?.remaining != null ? Math.max(0, activeJob.remaining - elapsed) : null;
  useTick(Boolean(session?.active));

  const reportsRef = useRef(reports);
  reportsRef.current = reports;
  const shownId = shown?.id;
  const shownStatus = shown?.status;

  useEffect(() => {
    if (!shownId || !shownStatus || shownStatus === "queued" || shownStatus === "delivering") return;
    const finished = shownStatus === "done" || shownStatus === "failed";
    if (finished && reportsRef.current[shownId]?.job.status === shownStatus) return;
    let cancelled = false;
    const pull = async () => {
      const response = await fetch(`/api/makine/analiz/${shownId}`, { cache: "no-store" }).catch(() => null);
      if (!response?.ok || cancelled) return;
      const report = (await response.json()) as DynReport;
      setReports((current) => ({ ...current, [shownId]: report }));
    };
    void pull();
    if (finished) return;
    const timer = window.setInterval(() => void pull(), 3000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [shownId, shownStatus]);

  const looked = useRef(new Set<string>());
  useEffect(() => {
    if (!shown || shown.status !== "done" || shown.id in linked || looked.current.has(shown.id)) return;
    const { id, sha256 } = shown;
    looked.current.add(id);
    void listAnalyses({ sha256, limit: 1 })
      .then((list) => setLinked((current) => ({ ...current, [id]: current[id] ?? list.items[0]?.id ?? null })))
      .catch(() => undefined);
  }, [shown, linked]);

  useEffect(() => {
    if (!session?.active) {
      setReports({});
      setSelected(null);
    }
  }, [session?.active]);

  async function act(action: "start" | "end" | "extend", minutes?: number) {
    setBusy(action);
    setError(null);
    try {
      const response = await fetch("/api/makine", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, minutes }),
      });
      const body = (await response.json()) as Session;
      if (!response.ok) throw new Error(body.error || "İşlem yapılamadı.");
      setSession(body);
      setReceived(Date.now());
      if (action === "end" && document.fullscreenElement) await document.exitFullscreen();
    } catch (err) {
      setError(err instanceof Error ? err.message : "İşlem yapılamadı.");
    } finally {
      setBusy(null);
      setAskExit(false);
      setAskExtend(false);
    }
  }

  function choose(next: File | undefined) {
    if (!next) return;
    if (!RUNNABLE.includes(extensionOf(next.name))) {
      setError(`Bu tür makinede çalıştırılamaz. Desteklenenler: ${RUNNABLE.join(" ")}`);
      return;
    }
    if (next.size > 50 * 1024 * 1024) {
      setError("Dosya 50 MiB sınırını aşıyor.");
      return;
    }
    setError(null);
    setFile(next);
  }

  async function run() {
    if (!file) return;
    setBusy("run");
    setError(null);
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("duration", String(duration));
      const response = await fetch("/api/makine/analiz", { method: "POST", body: form });
      const body = (await response.json()) as DynJob & { error?: string };
      if (!response.ok) throw new Error(body.error || "Dosya gönderilemedi.");
      setSelected(body.id);
      const sent = file;
      setFile(null);
      void refresh();
      void uploadAnalysis(sent, false)
        .then(async (created) => {
          if (created.status === "queued") await startAnalysis(created.id);
          setLinked((current) => ({ ...current, [body.id]: created.id }));
        })
        .catch(() => undefined);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dosya gönderilemedi.");
    } finally {
      setBusy(null);
    }
  }

  async function place(next: File) {
    if (next.size > 50 * 1024 * 1024) {
      setError("Dosya 50 MiB sınırını aşıyor.");
      return;
    }
    setBusy("drop");
    setError(null);
    try {
      const form = new FormData();
      form.append("file", next);
      const response = await fetch("/api/makine/dosya", { method: "POST", body: form });
      const body = (await response.json()) as { name?: string; error?: string };
      if (!response.ok) throw new Error(body.error || "Dosya bırakılamadı.");
      setInbox((current) => [body.name || next.name, ...current].slice(0, 6));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dosya bırakılamadı.");
    } finally {
      setBusy(null);
    }
  }

  async function openHistory() {
    setHistoryOpen(true);
    setHistoryError(null);
    try {
      setHistory((await listAnalyses({ limit: 20 })).items);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : "Geçmiş okunamadı.");
    }
  }

  async function fromHistory(id: string, action: "place" | "run") {
    setBusy("drop");
    setError(null);
    try {
      const response = await fetch("/api/makine/dosya", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ analysisId: id, action: action === "run" ? "run" : "place", duration }),
      });
      const body = (await response.json()) as DynJob & { name?: string; path?: string; error?: string };
      if (!response.ok) throw new Error(body.error || "Dosya alınamadı.");
      if (action === "run" && body.id) {
        setSelected(body.id);
        setLinked((current) => ({ ...current, [body.id]: id }));
        void refresh();
      } else if (body.name) {
        setInbox((current) => [body.name!, ...current].slice(0, 6));
      }
      setHistoryOpen(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dosya alınamadı.");
    } finally {
      setBusy(null);
    }
  }

  async function toggleFull() {
    if (document.fullscreenElement) {
      await document.exitFullscreen();
      return;
    }
    await stageRef.current?.requestFullscreen();
    const keyboard = (navigator as Navigator & { keyboard?: { lock?: (keys: string[]) => Promise<void> } }).keyboard;
    await keyboard?.lock?.(["Escape"]).catch(() => undefined);
  }

  const active = Boolean(session?.active);
  const ready = active && Boolean(session?.agent);
  const low = active && remaining < 300;
  const critical = active && remaining < 60;
  const report = shown ? reports[shown.id] : undefined;
  const live = report ? report.counts : null;
  const phase = !session
    ? "Bağlanıyor"
    : !active
      ? "Kapalı"
      : !session.running
        ? "Yeniden açılıyor"
        : !session.agent
          ? "Windows açılıyor"
          : activeJob
            ? "Analiz sürüyor"
            : "Hazır";
  const runBlock = !active
    ? "Önce oturumu başlatın."
    : !session?.agent
      ? "Windows açılınca izleme ajanı bağlanır. Genelde 40 saniye sürer."
      : activeJob
        ? "Bir analiz sürüyor. Bitince yenisini başlatabilirsiniz."
      : !file
        ? "Çalıştırılacak dosyayı seçin."
        : null;
  const dropBlock = !active
    ? "Önce oturumu başlatın."
    : !session?.agent
      ? "Windows açılınca dosya bırakılabilir."
      : activeJob || busy === "drop"
        ? "Aktarım bitince yenisi bırakılabilir."
        : null;

  return (
    <AppShell crumb={["Sanal makine"]}>
      <div className="h-full overflow-auto">
        <div className="mx-auto flex max-w-[1480px] flex-col gap-4 p-4">
          {session?.endedReason && !active ? (
            <div className="zg-line flex items-center justify-between gap-3 rounded-lg border bg-amber-500/10 px-4 py-2.5">
              <p className="text-xs font-medium text-amber-800">{session.endedReason} Disk, ekran görüntüleri ve ağ kaydı silindi.</p>
            </div>
          ) : null}
          {error ? (
            <div className="flex items-start justify-between gap-3 rounded-lg border border-rose-300/60 bg-rose-500/10 px-4 py-2.5">
              <p className="text-xs font-medium text-rose-700">{error}</p>
              <button type="button" onClick={() => setError(null)} className="text-rose-700/70 hover:text-rose-700">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : null}

          <section className="zg-panel flex flex-wrap items-center gap-x-6 gap-y-3 rounded-xl border px-4 py-3">
            <div className="flex min-w-0 items-center gap-3">
              <span className="relative flex h-2.5 w-2.5">
                {ready ? <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-50" /> : null}
                <span
                  className={`relative inline-flex h-2.5 w-2.5 rounded-full ${
                    ready ? "bg-emerald-500" : active ? "bg-amber-400" : "bg-slate-300"
                  }`}
                />
              </span>
              <div className="min-w-0">
                <p className="zg-title text-sm font-semibold leading-tight">Windows 11 · izole makine</p>
                <p className="zg-muted text-xs">{phase}</p>
              </div>
            </div>

            <dl className="hidden items-center gap-5 text-xs md:flex">
              <div>
                <dt className="zg-faint text-[10px] font-semibold uppercase tracking-wider">Üyelik</dt>
                <dd className="zg-title font-medium">
                  {session?.plan === "pro" ? "Pro" : "Premium"} · {session?.planMinutes ?? 30} dk
                </dd>
              </div>
              <div>
                <dt className="zg-faint text-[10px] font-semibold uppercase tracking-wider">Ağ</dt>
                <dd className="zg-title font-medium">Sahte internet</dd>
              </div>
              <div>
                <dt className="zg-faint text-[10px] font-semibold uppercase tracking-wider">İzleme</dt>
                <dd className="zg-title font-medium">Sysmon + ajan</dd>
              </div>
            </dl>

            <div className="ml-auto flex items-center gap-4">
              {active ? (
                <div className="min-w-[120px]">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="zg-faint text-[10px] font-semibold uppercase tracking-wider">Kalan</span>
                    <span
                      className={`font-mono text-lg font-semibold tabular-nums ${
                        critical ? "text-rose-600" : low ? "text-amber-600" : "zg-title"
                      }`}
                    >
                      {clock(remaining)}
                    </span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-emerald-900/10">
                    <div
                      className={`h-full rounded-full transition-[width] duration-1000 ${
                        critical ? "bg-rose-500" : low ? "bg-amber-500" : "bg-emerald-500"
                      }`}
                      style={{ width: `${Math.min(100, (remaining / total) * 100)}%` }}
                    />
                  </div>
                </div>
              ) : null}
              <div className="flex gap-2">
                {active ? (
                  <>
                    <button
                      type="button"
                      onClick={() => setAskExtend(true)}
                      className="zg-line zg-title inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs font-semibold hover:bg-emerald-500/10"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Süre uzat
                    </button>
                    <button
                      type="button"
                      onClick={() => void toggleFull()}
                      className="zg-line zg-title inline-flex h-8 items-center gap-1.5 rounded-md border px-3 text-xs font-semibold hover:bg-emerald-500/10"
                    >
                      <Maximize2 className="h-3.5 w-3.5" />
                      Tam ekran
                    </button>
                    <button
                      type="button"
                      onClick={() => setAskExit(true)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-md bg-rose-600 px-3 text-xs font-semibold text-white hover:bg-rose-700"
                    >
                      <LogOut className="h-3.5 w-3.5" />
                      Çıkış
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={busy === "start" || !session?.baseReady}
                    onClick={() => void act("start")}
                    className="zg-btn inline-flex h-8 items-center gap-1.5 rounded-md px-4 text-xs font-semibold"
                  >
                    {busy === "start" ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                    Oturumu başlat
                  </button>
                )}
              </div>
            </div>
          </section>

          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
            <div className="flex min-w-0 flex-col gap-4">
            <div
              ref={stageRef}
              className={`vm-stage group relative overflow-hidden bg-black ${active ? "cursor-none" : ""} ${
                full ? "" : "aspect-video w-full rounded-xl ring-1 ring-black/10"
              }`}
            >
              {host && active ? <VmScreen host={host} active={Boolean(session?.screen)} /> : null}

              {active && !session?.agent ? (
                <div className="pointer-events-none absolute left-3 top-3 rounded-md bg-black/70 px-2.5 py-1.5 font-mono text-[11px] text-amber-200">
                  izleme ajanı bekleniyor…
                </div>
              ) : null}
              {activeJob && !full ? (
                <div className="pointer-events-none absolute right-3 top-3 flex items-center gap-2 rounded-md bg-black/70 px-2.5 py-1.5 font-mono text-[11px] text-emerald-100">
                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-rose-500" />
                  kayıt · {activeJob.name} · {jobLeft !== null ? clock(jobLeft) : STATUS[activeJob.status]}
                </div>
              ) : null}

              {full ? (
                <div className="group/bar absolute inset-x-0 top-0 z-10 flex h-2 justify-center">
                  <div className="pointer-events-none flex h-fit -translate-y-full items-center gap-4 rounded-b-lg bg-black/80 px-4 py-2 text-xs text-white opacity-0 shadow-lg transition group-hover/bar:pointer-events-auto group-hover/bar:translate-y-0 group-hover/bar:opacity-100">
                    <span className="font-mono tabular-nums">{clock(remaining)}</span>
                    {activeJob ? (
                      <span className="font-mono text-emerald-200">
                        {activeJob.name} · {jobLeft !== null ? clock(jobLeft) : STATUS[activeJob.status]}
                      </span>
                    ) : null}
                    <button
                      type="button"
                      onClick={() => void toggleFull()}
                      className="inline-flex cursor-pointer items-center gap-1 rounded bg-white/10 px-2 py-1 font-semibold hover:bg-white/20"
                    >
                      <Minimize2 className="h-3.5 w-3.5" />
                      Küçült
                    </button>
                  </div>
                </div>
              ) : null}

              {!active ? (
                <div className="absolute inset-0 flex flex-col justify-between bg-[#06100e] p-6 text-emerald-50 sm:p-10">
                  <div className="font-mono text-[11px] text-emerald-200/50">zenguard://sandbox/windows-11</div>
                  <div className="max-w-md">
                    <h2 className="text-xl font-semibold tracking-tight">Makine kapalı</h2>
                    <p className="mt-2 text-sm leading-relaxed text-emerald-100/70">
                      Her oturum temiz bir Windows kopyasından açılır. Dosyayı içeride çalıştırırsınız; süreçler, ağ istekleri,
                      dosya ve kayıt defteri değişiklikleri kaydedilir.
                    </p>
                    <ul className="mt-5 space-y-1.5 font-mono text-[11px] text-emerald-100/60">
                      <li>— internet ve yerel ağ yok, istekler sahte sunucuya düşer</li>
                      <li>— süre üyeliğe göre: premium 30 dk, pro 60 dk</li>
                      <li>— çıkışta disk, görüntüler ve ağ kaydı silinir</li>
                    </ul>
                    <button
                      type="button"
                      disabled={busy === "start" || !session?.baseReady}
                      onClick={() => void act("start")}
                      className="mt-6 inline-flex h-9 items-center gap-2 rounded-md bg-emerald-500 px-4 text-sm font-semibold text-emerald-950 hover:bg-emerald-400 disabled:opacity-50"
                    >
                      {busy === "start" ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                      Oturumu başlat
                    </button>
                    {session && !session.baseReady ? (
                      <p className="mt-2 text-xs text-amber-300">Windows disk imajı bu bilgisayarda yok.</p>
                    ) : null}
                  </div>
                  <div />
                </div>
              ) : null}
            </div>

          <section className="zg-panel rounded-xl border p-4">
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="zg-title text-sm font-semibold">Analiz sonuçları</h2>
              <div className="flex flex-wrap gap-1.5">
                {jobs.map((job) => (
                  <button
                    key={job.id}
                    type="button"
                    onClick={() => setSelected(job.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium ${
                      shown?.id === job.id ? "border-emerald-500 bg-emerald-500/10 zg-title" : "zg-line zg-muted"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        job.status === "done"
                          ? "bg-emerald-500"
                          : job.status === "failed"
                            ? "bg-rose-500"
                            : "animate-pulse bg-amber-500"
                      }`}
                    />
                    {job.name}
                  </button>
                ))}
              </div>
              {shown ? (
                <div className="ml-auto flex flex-wrap gap-2">
                  {shown.status === "done" && report ? (
                    <button
                      type="button"
                      onClick={() => downloadDynamicReport(report)}
                      className="zg-btn inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-xs font-semibold"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Raporu indir
                    </button>
                  ) : null}
                  {shown.status === "done" ? (
                    <a
                      href={`/api/makine/analiz/${shown.id}/pcap`}
                      className="zg-line zg-title inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-[11px] font-semibold hover:bg-emerald-500/10"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Paket kaydı
                    </a>
                  ) : null}
                  {linked[shown.id] ? (
                    <Link
                      href={`/analyses/${linked[shown.id]}`}
                      target="_blank"
                      className="zg-line zg-title inline-flex h-7 items-center rounded-md border px-2.5 text-[11px] font-semibold hover:bg-emerald-500/10"
                    >
                      Rapora git
                    </Link>
                  ) : null}
                </div>
              ) : null}
            </div>

            <div className="mt-3">
              {!shown ? (
                <p className="zg-muted py-8 text-center text-xs">
                  {active ? "Bir dosya çalıştırdığınızda sonuçlar burada belirir." : "Oturum açık değil."}
                </p>
              ) : shown.status === "failed" ? (
                <p className="py-6 text-center text-xs text-rose-700">{shown.error || "Analiz tamamlanamadı."}</p>
              ) : !report ? (
                <p className="zg-muted py-8 text-center text-xs">
                  {shown.status === "delivering" ? "Dosya makineye aktarılıyor…" : "Kayıtlar okunuyor…"}
                </p>
              ) : (
                <DynamicResults
                  report={report}
                  started={shown.started}
                  shotUrl={(n) => `/api/makine/analiz/${shown.id}/shot/${n}`}
                />
              )}
            </div>
          </section>

            </div>

            <aside className="flex flex-col gap-4">
              <section className="zg-panel rounded-xl border p-4">
                <h2 className="zg-title text-sm font-semibold">Dosya çalıştır</h2>
                <input
                  ref={inputRef}
                  type="file"
                  className="hidden"
                  onChange={(event) => {
                    choose(event.target.files?.[0]);
                    event.target.value = "";
                  }}
                />
                <button
                  type="button"
                  onClick={() => inputRef.current?.click()}
                  onDragOver={(event) => {
                    event.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(event) => {
                    event.preventDefault();
                    setDragging(false);
                    choose(event.dataTransfer.files?.[0]);
                  }}
                  className={`mt-3 flex w-full items-center gap-3 rounded-lg border border-dashed px-3 py-3 text-left transition-colors ${
                    dragging ? "border-emerald-500 bg-emerald-500/10" : "zg-line hover:bg-emerald-500/5"
                  }`}
                >
                  <FileUp className="zg-accent h-4 w-4 shrink-0" />
                  {file ? (
                    <span className="min-w-0">
                      <span className="zg-title block truncate text-xs font-semibold">{file.name}</span>
                      <span className="zg-faint font-mono text-[10px]">{formatBytes(file.size)}</span>
                    </span>
                  ) : (
                    <span className="zg-muted text-xs">Dosyayı sürükleyin ya da seçin</span>
                  )}
                </button>

                <p className="zg-faint mt-4 text-[10px] font-semibold uppercase tracking-wider">İzleme süresi</p>
                <div className="zg-line mt-1.5 grid grid-cols-3 rounded-lg border p-0.5">
                  {(session?.durations ?? [60, 180, 300]).map((value) => (
                    <button
                      key={value}
                      type="button"
                      onClick={() => setDuration(value)}
                      className={`rounded-md py-1.5 text-xs font-semibold ${
                        duration === value ? "bg-emerald-600 text-white" : "zg-muted hover:bg-emerald-500/10"
                      }`}
                    >
                      {value / 60} dk
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  disabled={Boolean(runBlock) || busy === "run"}
                  onClick={() => void run()}
                  className="zg-btn mt-4 inline-flex h-9 w-full items-center justify-center gap-2 rounded-md text-xs font-semibold"
                >
                  {busy === "run" ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  Makinede çalıştır
                </button>
                {runBlock ? <p className="zg-muted mt-2 text-[11px] leading-relaxed">{runBlock}</p> : null}
              </section>

              <section className="zg-panel rounded-xl border p-4">
                <h2 className="zg-title text-sm font-semibold">Makineye bırak</h2>
                <p className="zg-muted mt-1 text-[11px] leading-relaxed">
                  Dosya çalışmaz. Masaüstündeki ZenGuard klasörüne konur. Aktarım ağdan geçmez; sanal CD ile gider.
                </p>
                <input
                  ref={dropRef}
                  type="file"
                  className="hidden"
                  onChange={(event) => {
                    const next = event.target.files?.[0];
                    event.target.value = "";
                    if (next) void place(next);
                  }}
                />
                <button
                  type="button"
                  disabled={Boolean(dropBlock)}
                  onClick={() => dropRef.current?.click()}
                  className="zg-line zg-title mt-3 inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md border text-xs font-semibold hover:bg-emerald-500/10 disabled:opacity-40"
                >
                  {busy === "drop" ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <FolderDown className="h-3.5 w-3.5" />}
                  Yeni dosya bırak
                </button>
                <button
                  type="button"
                  disabled={Boolean(dropBlock)}
                  onClick={() => void openHistory()}
                  className="zg-line zg-title mt-2 inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md border text-xs font-semibold hover:bg-emerald-500/10 disabled:opacity-40"
                >
                  <History className="h-3.5 w-3.5" />
                  Analiz geçmişinden
                </button>
                {dropBlock && busy !== "drop" ? <p className="zg-muted mt-2 text-[11px] leading-relaxed">{dropBlock}</p> : null}
                {inbox.length > 0 ? (
                  <ul className="mt-3 space-y-1">
                    {inbox.map((name, index) => (
                      <li key={`${name}-${index}`} className="zg-title truncate font-mono text-[11px]">
                        {name}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </section>

              <section className="zg-panel rounded-xl border p-4">
                <div className="flex items-baseline justify-between gap-2">
                  <h2 className="zg-title text-sm font-semibold">Canlı izleme</h2>
                  {activeJob ? (
                    <span className="font-mono text-xs font-semibold tabular-nums text-rose-600">
                      {jobLeft !== null ? clock(jobLeft) : STATUS[activeJob.status]}
                    </span>
                  ) : null}
                </div>
                {activeJob ? (
                  <>
                    <p className="zg-muted mt-1 truncate text-xs">
                      {activeJob.name} · {STATUS[activeJob.status]}
                    </p>
                    <div className="mt-2 h-1 overflow-hidden rounded-full bg-emerald-900/10">
                      <div
                        className="h-full rounded-full bg-rose-500 transition-[width] duration-1000"
                        style={{
                          width: `${jobLeft !== null ? Math.min(100, 100 - (jobLeft / activeJob.duration) * 100) : 2}%`,
                        }}
                      />
                    </div>
                  </>
                ) : (
                  <p className="zg-muted mt-1 text-xs">Çalışan analiz yok.</p>
                )}
                <dl className="mt-4 grid grid-cols-3 gap-px overflow-hidden rounded-lg bg-emerald-900/10">
                  {[
                    ["Süreç", live?.processes],
                    ["Bağlantı", live?.network],
                    ["DNS", live?.dns],
                    ["HTTP", live?.http],
                    ["Dosya", live?.files],
                    ["Kayıt", live?.registry],
                  ].map(([label, value]) => (
                    <div key={label as string} className="zg-panel px-3 py-2">
                      <dt className="zg-faint text-[10px] font-semibold">{label as string}</dt>
                      <dd className="zg-title font-mono text-base font-semibold tabular-nums">{(value as number | undefined) ?? "—"}</dd>
                    </div>
                  ))}
                </dl>
              </section>

              <section className="zg-panel rounded-xl border p-4 text-xs">
                <h2 className="zg-title text-sm font-semibold">Ağ düzeni</h2>
                <dl className="mt-2 space-y-1.5">
                  {[
                    ["İnternet", "Kapalı"],
                    ["Yerel ağ", "Erişilemez"],
                    ["DNS", "Her ad sahte sunucuya"],
                    ["Paket kaydı", "pcap, analiz başına"],
                    ["Dosya aktarımı", "Sanal CD, ağ yok"],
                  ].map(([label, value]) => (
                    <div key={label} className="flex justify-between gap-3">
                      <dt className="zg-muted shrink-0">{label}</dt>
                      <dd className="zg-title text-right font-mono text-[11px]">{value}</dd>
                    </div>
                  ))}
                </dl>
                <p className="zg-muted mt-3">Sahte sunucunun dinlediği portlar</p>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {[21, 25, 80, 443, 587, 1337, 3389, 4444, 5555, 6667, 8080, 8443].map((port) => (
                    <span key={port} className="zg-line zg-title rounded border px-1.5 py-0.5 font-mono text-[10px]">
                      {port}
                    </span>
                  ))}
                </div>
              </section>
            </aside>
          </div>

        </div>
      </div>

      {historyOpen ? (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-4" onClick={() => setHistoryOpen(false)}>
          <div
            className="zg-panel flex max-h-[70vh] w-full max-w-lg flex-col rounded-xl border p-5"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="flex items-center justify-between gap-3">
              <h3 className="zg-title text-base font-semibold">Analiz geçmişi</h3>
              <button type="button" onClick={() => setHistoryOpen(false)} className="zg-muted">
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="zg-muted mt-1 text-xs">Bırakmak dosyayı masaüstüne koyar. Çalıştırmak izlemeyi başlatır.</p>
            {historyError ? <p className="mt-3 text-xs text-rose-700">{historyError}</p> : null}
            <ul className="mt-3 min-h-0 flex-1 space-y-2 overflow-auto">
              {history.length === 0 && !historyError ? <li className="zg-muted py-6 text-center text-xs">Kayıt yok.</li> : null}
              {history.map((item) => (
                <li key={item.id} className="zg-line flex items-center gap-3 rounded-lg border px-3 py-2">
                  <div className="min-w-0 flex-1">
                    <p className="zg-title truncate text-xs font-semibold">{item.original_filename}</p>
                    <p className="zg-faint font-mono text-[10px]">
                      {formatBytes(item.size_bytes)} · {formatWhen(item.created_at)}
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={busy === "drop"}
                    onClick={() => void fromHistory(item.id, "place")}
                    className="zg-line zg-title h-7 shrink-0 rounded-md border px-2 text-[11px] font-semibold disabled:opacity-40"
                  >
                    Bırak
                  </button>
                  <button
                    type="button"
                    disabled={busy === "drop" || !RUNNABLE.includes(extensionOf(item.original_filename))}
                    onClick={() => void fromHistory(item.id, "run")}
                    className="zg-btn h-7 shrink-0 rounded-md px-2 text-[11px] font-semibold disabled:opacity-40"
                  >
                    Çalıştır
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}

      {askExtend && session ? (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-4" onClick={() => setAskExtend(false)}>
          <div className="zg-panel w-full max-w-sm rounded-xl border p-5" onClick={(event) => event.stopPropagation()}>
            <h3 className="zg-title text-base font-semibold">Süre uzat</h3>
            <p className="zg-muted mt-1 text-xs">Kalan süre {clock(remaining)}. Eklenen süre hemen geçerli olur.</p>
            <div className="mt-4 grid grid-cols-3 gap-2">
              {session.extensions.map((minutes) => (
                <button
                  key={minutes}
                  type="button"
                  disabled={busy === "extend"}
                  onClick={() => void act("extend", minutes)}
                  className="zg-line rounded-lg border px-2 py-3 text-center hover:border-emerald-500 hover:bg-emerald-500/10"
                >
                  <span className="zg-title block font-mono text-lg font-semibold">+{minutes}</span>
                  <span className="zg-faint block text-[10px]">dakika</span>
                  <span className="zg-accent mt-1 block text-xs font-semibold">{PRICES[minutes] ?? ""}</span>
                </button>
              ))}
            </div>
            <p className="zg-faint mt-3 text-[11px] leading-relaxed">
              Ödeme altyapısı henüz bağlı değil. Bu sürümde seçilen süre ücretsiz eklenir.
            </p>
          </div>
        </div>
      ) : null}

      {askExit ? (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/40 p-4" onClick={() => setAskExit(false)}>
          <div className="zg-panel w-full max-w-sm rounded-xl border p-5" onClick={(event) => event.stopPropagation()}>
            <h3 className="zg-title text-base font-semibold">Makineyi kapat ve sil</h3>
            <p className="zg-muted mt-2 text-xs leading-relaxed">
              Windows kapanır; geçici disk, ekran görüntüleri ve ağ kaydı silinir. Geri alınamaz. Biten analizlerin özeti rapor
              sayfasında kalır.
            </p>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setAskExit(false)}
                className="zg-line zg-title h-8 rounded-md border px-3 text-xs font-semibold"
              >
                Vazgeç
              </button>
              <button
                type="button"
                disabled={busy === "end"}
                onClick={() => void act("end")}
                className="inline-flex h-8 items-center gap-1.5 rounded-md bg-rose-600 px-3 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-60"
              >
                {busy === "end" ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <LogOut className="h-3.5 w-3.5" />}
                Kapat ve sil
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </AppShell>
  );
}
