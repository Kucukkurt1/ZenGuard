"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Copy } from "lucide-react";
import {
  dynamicBand,
  MITRE,
  MITRE_TACTIC,
  rel,
  type DynConnection,
  type DynFlow,
  type DynProcess,
  type DynReport,
} from "@/lib/dynamic";

const TABS = [
  ["genel", "Genel"],
  ["surec", "Süreçler"],
  ["ag", "Ağ"],
  ["dns", "DNS"],
  ["http", "HTTP"],
  ["dosya", "Dosya"],
  ["kayit", "Kayıt defteri"],
  ["zaman", "Zaman çizelgesi"],
  ["goruntu", "Görüntüler"],
] as const;

type TabKey = (typeof TABS)[number][0];

const KIND_DOT: Record<string, string> = {
  process: "bg-emerald-500",
  network: "bg-sky-500",
  dns: "bg-violet-500",
  http: "bg-amber-500",
  file: "bg-slate-400",
  registry: "bg-rose-500",
};

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="zg-muted px-1 py-6 text-center text-xs">{children}</p>;
}

function Table({ head, children }: { head: string[]; children: React.ReactNode }) {
  return (
    <div className="zg-line overflow-x-auto rounded-lg border">
      <table className="w-full min-w-[640px] border-collapse text-left text-xs">
        <thead className="zg-thead">
          <tr>
            {head.map((label) => (
              <th key={label} className="whitespace-nowrap px-3 py-2 text-[11px] font-semibold">
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

function Td({ children, mono, wrap }: { children: React.ReactNode; mono?: boolean; wrap?: boolean }) {
  return (
    <td
      className={`zg-title px-3 py-1.5 align-top ${mono ? "font-mono text-[11px]" : ""} ${
        wrap ? "max-w-[420px] break-all" : "whitespace-nowrap"
      }`}
    >
      {children}
    </td>
  );
}

function Pill({ tone, children }: { tone: "red" | "amber" | "green" | "sky" | "slate"; children: React.ReactNode }) {
  const map = {
    red: "bg-rose-500/10 text-rose-600",
    amber: "bg-amber-500/15 text-amber-800",
    green: "bg-emerald-500/15 text-emerald-700",
    sky: "bg-sky-500/10 text-sky-700",
    slate: "bg-slate-500/10 text-slate-600",
  };
  return <span className={`inline-block rounded px-1.5 py-0.5 text-[10px] font-semibold ${map[tone]}`}>{children}</span>;
}

function copy(text: string) {
  void navigator.clipboard?.writeText(text);
}

function processDepths(processes: DynProcess[]): Map<number, number> {
  const byPid = new Map(processes.map((node) => [node.pid, node]));
  const depth = new Map<number, number>();
  const walk = (pid: number, guard: number): number => {
    if (depth.has(pid)) return depth.get(pid)!;
    const node = byPid.get(pid);
    const parent = node?.ppid ? byPid.get(node.ppid) : undefined;
    const value = parent && guard < 12 ? walk(parent.pid, guard + 1) + 1 : 0;
    depth.set(pid, value);
    return value;
  };
  processes.forEach((node) => walk(node.pid, 0));
  return depth;
}

function processForest(processes: DynProcess[]): { roots: DynProcess[]; children: Map<number, DynProcess[]> } {
  const byPid = new Map(processes.map((node) => [node.pid, node]));
  const children = new Map<number, DynProcess[]>();
  const roots: DynProcess[] = [];
  for (const node of processes) {
    if (node.ppid && byPid.has(node.ppid) && node.ppid !== node.pid) {
      children.set(node.ppid, [...(children.get(node.ppid) ?? []), node]);
    } else {
      roots.push(node);
    }
  }
  for (const list of children.values()) list.sort((a, b) => a.t - b.t);
  roots.sort((a, b) => a.t - b.t);
  return { roots, children };
}

function ProcessBranch({
  node,
  children,
}: {
  node: DynProcess;
  children: Map<number, DynProcess[]>;
}) {
  const kids = children.get(node.pid) ?? [];
  return (
    <li className="relative">
      <div className="zg-panel inline-flex min-w-[180px] max-w-full flex-col rounded-lg border px-3 py-2">
        <span className="zg-title text-xs font-semibold">{node.name}</span>
        <span className="zg-faint font-mono text-[10px]">PID {node.pid}</span>
      </div>
      {kids.length > 0 ? (
        <ul className="ml-4 mt-2 space-y-2 border-l border-emerald-500/40 pl-4">
          {kids.map((child) => (
            <ProcessBranch key={child.pid} node={child} children={children} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function MitreMatrix({ behaviors }: { behaviors: DynReport["behaviors"] }) {
  const tactics = ["Çalıştırma", "Kalıcılık", "Savunmadan kaçınma", "Komuta kontrol", "Etki"];
  const fired = new Map<string, Array<{ code: string; title: string }>>();
  for (const item of behaviors) {
    const tactic = MITRE_TACTIC[item.key];
    const code = item.mitre || MITRE[item.key]?.[0];
    const title = item.mitreTitle || MITRE[item.key]?.[1] || item.title;
    if (!tactic || !code) continue;
    const current = fired.get(tactic) ?? [];
    if (current.some((item) => item.code === code)) continue;
    fired.set(tactic, [...current, { code, title }]);
  }
  return (
    <section className="mt-5">
      <h3 className="zg-title text-sm font-semibold">MITRE ATT&CK</h3>
      <div className="mt-3 grid gap-2 md:grid-cols-5">
        {tactics.map((tactic) => {
          const items = fired.get(tactic) ?? [];
          return (
            <div key={tactic} className={`rounded-lg border p-2 ${items.length ? "border-rose-500/40 bg-rose-500/10" : "zg-line"}`}>
              <p className="zg-faint text-[10px] font-semibold uppercase tracking-wider">{tactic}</p>
              {items.length === 0 ? (
                <p className="zg-muted mt-2 text-[11px]">İz yok</p>
              ) : (
                <ul className="mt-2 space-y-1.5">
                  {items.map((item) => (
                    <li key={item.code + item.title}>
                      <p className="font-mono text-[11px] font-semibold text-rose-600">{item.code}</p>
                      <p className="zg-muted text-[10px] leading-snug">{item.title}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

function ProcessTree({ processes }: { processes: DynProcess[] }) {
  const forest = useMemo(() => processForest(processes), [processes]);
  if (forest.roots.length === 0) return null;
  return (
    <div className="zg-line mb-4 overflow-x-auto rounded-lg border p-3">
      <p className="zg-title mb-2 text-xs font-semibold">Süreç ağacı</p>
      <ul className="space-y-3">
        {forest.roots.map((node) => (
          <ProcessBranch key={node.pid} node={node} children={forest.children} />
        ))}
      </ul>
    </div>
  );
}

function orderedTree(processes: DynProcess[]): DynProcess[] {
  const children = new Map<number, DynProcess[]>();
  const pids = new Set(processes.map((node) => node.pid));
  const roots: DynProcess[] = [];
  for (const node of processes) {
    if (node.ppid && pids.has(node.ppid)) {
      children.set(node.ppid, [...(children.get(node.ppid) ?? []), node]);
    } else {
      roots.push(node);
    }
  }
  const out: DynProcess[] = [];
  const visit = (node: DynProcess) => {
    out.push(node);
    (children.get(node.pid) ?? []).sort((a, b) => a.t - b.t).forEach(visit);
  };
  roots.sort((a, b) => a.t - b.t).forEach(visit);
  return out;
}

function useScoreMotion(target: number) {
  const [shown, setShown] = useState(0);
  const shownRef = useRef(0);
  useEffect(() => {
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduce || shownRef.current === target) {
      shownRef.current = target;
      setShown(target);
      return;
    }
    const from = shownRef.current;
    const start = performance.now();
    const duration = 900;
    let frame = 0;
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - (1 - t) ** 3;
      const value = Math.round(from + (target - from) * eased);
      shownRef.current = value;
      setShown(value);
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target]);
  return shown;
}

function connectionState(row: DynConnection, flows: DynFlow[]): { text: string; tone: "red" | "amber" | "green" | "sky" | "slate" } {
  if (row.fake) return row.dport === 53 || row.dport === "53" ? { text: "Sahte DNS", tone: "sky" } : { text: "Sahte sunucu", tone: "sky" };
  const flow = flows.find((item) => item.dst === row.dst && String(item.dport) === String(row.dport));
  if (flow) return { text: flow.state, tone: flow.state === "Engellendi" ? "red" : "amber" };
  return { text: "Dışarı çıkamadı", tone: "red" };
}

export function DynamicResults({
  report,
  shotUrl,
  started,
}: {
  report: DynReport;
  shotUrl?: (n: number) => string;
  started?: number | null;
}) {
  const [tab, setTab] = useState<TabKey>("genel");
  const [zoom, setZoom] = useState<number | null>(null);
  const tree = useMemo(() => orderedTree(report.processes), [report.processes]);
  const depths = useMemo(() => processDepths(report.processes), [report.processes]);
  const t0 = started ?? report.job.started ?? report.job.created;
  const at = (t: number) => rel(t - t0);
  const external = report.flows.filter((flow) => flow.external);
  const shownScore = useScoreMotion(report.score);
  const band = dynamicBand(shownScore);
  const counts: Record<TabKey, number | null> = {
    genel: null,
    surec: report.processes.length,
    ag: report.network.length + external.length,
    dns: report.dns.length,
    http: report.http.length + report.services.length,
    dosya: report.files.length,
    kayit: report.registry.length,
    zaman: report.timeline.length,
    goruntu: report.shots?.length ?? 0,
  };
  const tabs = TABS.filter(([key]) => key !== "goruntu" || shotUrl);

  return (
    <div>
      <div className={`mb-4 rounded-xl border px-4 py-3 ${band.tone === "text-rose-600" ? "border-rose-500/40 bg-rose-500/10" : band.tone === "text-amber-600" ? "border-amber-500/40 bg-amber-500/10" : "zg-line"}`}>
        <div className="flex items-end justify-between gap-4">
          <div>
            <p className="zg-faint text-[10px] font-semibold uppercase tracking-wider">Çalıştırma skoru</p>
            <div className="mt-1 flex items-baseline gap-2">
              <span className={`font-mono text-5xl font-bold leading-none tabular-nums ${band.tone}`}>{shownScore}</span>
              <span className="zg-faint font-mono text-sm">/100</span>
            </div>
          </div>
          <p className={`text-right text-sm font-semibold ${band.tone}`}>{band.label}</p>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-black/10">
          <div
            className={`h-full rounded-full transition-[width] duration-700 ease-out ${band.tone === "text-rose-600" ? "bg-rose-500" : band.tone === "text-amber-600" ? "bg-amber-500" : "bg-sky-500"}`}
            style={{ width: `${Math.max(shownScore, 2)}%` }}
          />
        </div>
        <p className="zg-title mt-2 text-xs leading-relaxed">{report.summary || "Bu puan yalnız bu çalıştırmada görülen işlere göre."}</p>
      </div>
      <div className="zg-line -mx-1 flex gap-0.5 overflow-x-auto border-b px-1">
        {tabs.map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`relative shrink-0 px-3 py-2 text-xs font-semibold ${
              tab === key ? "zg-title" : "zg-muted hover:opacity-80"
            }`}
          >
            {label}
            {counts[key] !== null ? (
              <span className="zg-faint ml-1.5 font-mono text-[10px] font-normal">{counts[key]}</span>
            ) : null}
            {tab === key ? <span className="absolute inset-x-2 -bottom-px h-0.5 rounded bg-emerald-500" /> : null}
          </button>
        ))}
      </div>

      <div className="pt-4">
        {tab === "genel" ? (
          <>
          <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <section>
              <h3 className="zg-title text-sm font-semibold">Puan dağılımı</h3>
              {report.behaviors.length === 0 ? (
                <p className="zg-title mt-4 text-sm">Kayda değer iz yok.</p>
              ) : (
                <ul className="mt-3 space-y-2.5">
                  {report.behaviors.map((item) => {
                    const code = item.mitre || MITRE[item.key]?.[0];
                    const technique = item.mitreTitle || MITRE[item.key]?.[1];
                    return (
                    <li key={item.key}>
                      <div className="flex items-baseline justify-between gap-3">
                        <p className="zg-title text-xs font-semibold">
                          {item.title}
                          {code ? (
                            <span className="zg-faint ml-2 font-mono text-[10px] font-normal" title={technique}>
                              {code}
                            </span>
                          ) : null}
                        </p>
                        <span className="shrink-0 font-mono text-[11px] font-semibold text-rose-600">+{item.points}</span>
                      </div>
                      <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-emerald-900/10">
                        <div className="h-full rounded-full bg-rose-500" style={{ width: `${Math.min(100, (item.points / 48) * 100)}%` }} />
                      </div>
                      <p className="zg-muted mt-1 break-all font-mono text-[11px]">{item.detail}</p>
                    </li>
                    );
                  })}
                </ul>
              )}
              <h3 className="zg-title mt-5 text-sm font-semibold">Ne kadar iz var</h3>
              <ul className="mt-3 space-y-1.5">
                {[
                  ["Süreç", report.counts.processes],
                  ["DNS", report.counts.dns],
                  ["HTTP", report.counts.http],
                  ["Bağlantı", report.counts.network],
                  ["Dosya", report.counts.files],
                  ["Kayıt", report.counts.registry],
                ].map(([label, value]) => {
                  const n = Number(value) || 0;
                  const top = Math.max(report.counts.processes, report.counts.dns, report.counts.http, report.counts.network, report.counts.files, report.counts.registry, 1);
                  return (
                    <li key={label as string} className="grid grid-cols-[4.5rem_1fr_1.5rem] items-center gap-2">
                      <span className="zg-muted text-[11px]">{label as string}</span>
                      <span className="h-2 overflow-hidden rounded-full bg-emerald-900/10">
                        <span className="block h-full rounded-full bg-emerald-500" style={{ width: `${Math.max(4, (n / top) * 100)}%` }} />
                      </span>
                      <span className="zg-title text-right font-mono text-[11px]">{n}</span>
                    </li>
                  );
                })}
              </ul>
            </section>
            <section className="space-y-4">
              <h3 className="zg-title text-sm font-semibold">Yakalanan adresler</h3>
              {[
                ["Alan adları", report.iocs.domains],
                ["IP adresleri", report.iocs.ips],
                ["URL'ler", report.iocs.urls],
              ].map(([label, list]) => (
                <div key={label as string}>
                  <p className="zg-faint text-[11px] font-semibold">{label as string}</p>
                  {(list as string[]).length === 0 ? (
                    <p className="zg-muted text-xs">—</p>
                  ) : (
                    <ul className="mt-1 space-y-0.5">
                      {(list as string[]).map((value) => (
                        <li key={value} className="group flex items-center gap-2">
                          <span className="zg-title break-all font-mono text-[11px]">{value}</span>
                          <button
                            type="button"
                            title="Kopyala"
                            onClick={() => copy(value)}
                            className="zg-faint opacity-0 group-hover:opacity-100"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
              <div>
                <p className="zg-faint text-[11px] font-semibold">SHA-256</p>
                <ul className="mt-1 space-y-1">
                  {report.iocs.hashes
                    .filter((row, index, all) => all.findIndex((item) => item.sha256 === row.sha256) === index)
                    .map((row) => (
                      <li key={row.sha256} className="group">
                        <p className="zg-muted text-[11px]">
                          {row.name} <span className="zg-faint">· {row.kind}</span>
                        </p>
                        <div className="flex items-center gap-2">
                          <span className="zg-hash break-all font-mono text-[11px]">{row.sha256}</span>
                          <button
                            type="button"
                            title="Kopyala"
                            onClick={() => copy(row.sha256)}
                            className="zg-faint opacity-0 group-hover:opacity-100"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </div>
                      </li>
                    ))}
                </ul>
              </div>
            </section>
          </div>
          <MitreMatrix behaviors={report.behaviors} />
          </>
        ) : null}

        {tab === "surec" ? (
          tree.length === 0 ? (
            <Empty>Süreç kaydı yok.</Empty>
          ) : (
            <>
            <ProcessTree processes={report.processes} />
            <Table head={["Başlangıç", "PID", "Süreç", "Komut satırı", "Bitiş"]}>
              {tree.map((node) => (
                <tr key={node.pid} className="zg-row border-t">
                  <Td mono>{at(node.t)}</Td>
                  <Td mono>{node.pid}</Td>
                  <Td>
                    <span style={{ paddingLeft: (depths.get(node.pid) ?? 0) * 14 }} className="font-semibold">
                      {(depths.get(node.pid) ?? 0) > 0 ? <span className="zg-faint mr-1">└</span> : null}
                      {node.name}
                    </span>
                  </Td>
                  <Td mono wrap>
                    {node.cmd}
                  </Td>
                  <Td mono>{node.end ? at(node.end) : "—"}</Td>
                </tr>
              ))}
            </Table>
            </>
          )
        ) : null}

        {tab === "ag" ? (
          <div className="space-y-5">
            <section>
              <h3 className="zg-title mb-1 text-sm font-semibold">Bağlantı denemeleri</h3>
              <p className="zg-muted mb-2 text-xs">İnternet kapalı. İsimler sahte sunucuya gider. Düz IP kesilir.</p>
              {report.network.length === 0 ? (
                <Empty>Bağlantı yok.</Empty>
              ) : (
                <Table head={["Zaman", "Süreç", "Protokol", "Kaynak", "Hedef", "Ad", "Sonuç", "Adet"]}>
                  {report.network.map((row, index) => {
                    const state = connectionState(row, report.flows);
                    return (
                      <tr key={`${row.t}-${index}`} className="zg-row border-t">
                        <Td mono>{at(row.t)}</Td>
                        <Td>
                          {row.image} <span className="zg-faint font-mono text-[10px]">{row.pid}</span>
                        </Td>
                        <Td mono>{row.proto}</Td>
                        <Td mono>
                          {row.src}:{row.sport}
                        </Td>
                        <Td mono>
                          {row.dst}:{row.dport}
                        </Td>
                        <Td mono>{row.host || "—"}</Td>
                        <Td>
                          <Pill tone={state.tone}>{state.text}</Pill>
                        </Td>
                        <Td mono>{row.count}</Td>
                      </tr>
                    );
                  })}
                </Table>
              )}
            </section>
            <section>
              <h3 className="zg-title mb-1 text-sm font-semibold">Kablodaki trafik</h3>
              <p className="zg-muted mb-2 text-xs">Ağ kaydı. Dışarı giden denemeler burada.</p>
              {external.length === 0 ? (
                <Empty>Dışarı paket gitmedi.</Empty>
              ) : (
                <Table head={["Zaman", "Protokol", "Kaynak", "Hedef", "Paket (giden/gelen)", "Durum"]}>
                  {external.map((flow, index) => (
                    <tr key={`${flow.t}-${index}`} className="zg-row border-t">
                      <Td mono>{at(flow.t)}</Td>
                      <Td mono>{flow.proto}</Td>
                      <Td mono>
                        {flow.src}:{flow.sport}
                      </Td>
                      <Td mono>
                        {flow.dst}:{flow.dport}
                      </Td>
                      <Td mono>
                        {flow.out}/{flow.in}
                      </Td>
                      <Td>
                        <Pill tone={flow.state === "Engellendi" ? "red" : "amber"}>{flow.state}</Pill>
                      </Td>
                    </tr>
                  ))}
                </Table>
              )}
            </section>
            <section>
              <h3 className="zg-title mb-2 text-sm font-semibold">Açık portlar</h3>
              {report.ports.length === 0 ? (
                <Empty>Açık port yok.</Empty>
              ) : (
                <Table head={["Protokol", "Yerel", "Uzak", "Durum", "PID"]}>
                  {report.ports.map((row, index) => (
                    <tr key={index} className="zg-row border-t">
                      <Td mono>{row.proto}</Td>
                      <Td mono>
                        {row.local}:{row.lport}
                      </Td>
                      <Td mono>{row.remote ? `${row.remote}:${row.rport}` : "—"}</Td>
                      <Td>
                        <Pill tone={row.state.toLowerCase() === "listen" ? "amber" : "slate"}>{row.state}</Pill>
                      </Td>
                      <Td mono>{row.pid}</Td>
                    </tr>
                  ))}
                </Table>
              )}
            </section>
          </div>
        ) : null}

        {tab === "dns" ? (
          report.dns.length === 0 ? (
            <Empty>DNS sorgusu yok.</Empty>
          ) : (
            <Table head={["Zaman", "Alan adı", "Süreç", "Verilen yanıt"]}>
              {report.dns.map((row, index) => (
                <tr key={`${row.name}-${index}`} className="zg-row border-t">
                  <Td mono>{at(row.t)}</Td>
                  <Td mono>{row.name}</Td>
                  <Td>{row.image}</Td>
                  <Td mono>{row.served || row.answer || "—"}</Td>
                </tr>
              ))}
            </Table>
          )
        ) : null}

        {tab === "http" ? (
          <div className="space-y-5">
            {report.http.length === 0 ? (
              <Empty>HTTP isteği yok.</Empty>
            ) : (
              <Table head={["Zaman", "Yöntem", "Adres", "Port", "User-Agent", "Süreç"]}>
                {report.http.map((row, index) => (
                  <tr key={index} className="zg-row border-t">
                    <Td mono>{at(row.t)}</Td>
                    <Td>
                      <Pill tone="amber">{row.method}</Pill>
                    </Td>
                    <Td mono wrap>
                      {row.host}
                      {row.path}
                    </Td>
                    <Td mono>{row.port}</Td>
                    <Td mono wrap>
                      {row.ua || "—"}
                    </Td>
                    <Td>{row.image}</Td>
                  </tr>
                ))}
              </Table>
            )}
            {report.services.length > 0 ? (
              <section>
                <h3 className="zg-title mb-2 text-sm font-semibold">TLS ve diğer istekler</h3>
                <Table head={["Zaman", "Tür", "Port", "SNI / içerik", "Bayt", "Süreç"]}>
                  {report.services.map((row, index) => (
                    <tr key={index} className="zg-row border-t">
                      <Td mono>{at(row.t)}</Td>
                      <Td>
                        <Pill tone={row.kind === "tls" ? "sky" : "slate"}>{row.kind.toUpperCase()}</Pill>
                      </Td>
                      <Td mono>{row.port}</Td>
                      <Td mono wrap>
                        {row.sni || row.preview || "—"}
                      </Td>
                      <Td mono>{row.bytes}</Td>
                      <Td>{row.image}</Td>
                    </tr>
                  ))}
                </Table>
              </section>
            ) : null}
          </div>
        ) : null}

        {tab === "dosya" ? (
          <div className="space-y-5">
          {(report.drops?.length ?? 0) > 0 ? (
            <section>
              <h3 className="zg-title mb-1 text-sm font-semibold">Bırakılan dosya taraması</h3>
              <p className="zg-muted mb-2 text-xs">Çalışan dosyanın diske yazdığı örnekler ClamAV ve YARA ile ayrıca tarandı.</p>
              <Table head={["Dosya", "Boyut", "ClamAV", "YARA", "SHA-256"]}>
                {report.drops!.map((drop, index) => (
                  <tr key={index} className="zg-row border-t">
                    <Td wrap>{drop.path || "—"}</Td>
                    <Td mono>{drop.size ?? "—"}</Td>
                    <Td>
                      {drop.scan?.error
                        ? drop.scan.error
                        : drop.scan?.signature || drop.scan?.classification || (drop.scan ? "Temiz" : "Taranmadı")}
                    </Td>
                    <Td wrap>{drop.scan?.yara?.length ? drop.scan.yara.join(", ") : drop.scan && !drop.scan.error ? "Eşleşme yok" : "—"}</Td>
                    <Td mono wrap>{drop.sha256 || "—"}</Td>
                  </tr>
                ))}
              </Table>
            </section>
          ) : null}
          {report.files.length === 0 ? (
            <Empty>Dosya oluşturulmadı ya da silinmedi.</Empty>
          ) : (
            <Table head={["Zaman", "İşlem", "Yol", "Süreç"]}>
              {report.files.map((row, index) => (
                <tr key={index} className="zg-row border-t">
                  <Td mono>{at(row.t)}</Td>
                  <Td>
                    <Pill tone={row.action === "Sildi" ? "red" : "green"}>{row.action}</Pill>
                  </Td>
                  <Td mono wrap>
                    {row.path}
                  </Td>
                  <Td>{row.image}</Td>
                </tr>
              ))}
            </Table>
          )}
          </div>
        ) : null}

        {tab === "kayit" ? (
          report.registry.length === 0 ? (
            <Empty>Kayıt defterine yazılmadı.</Empty>
          ) : (
            <Table head={["Zaman", "İşlem", "Anahtar", "Değer", "Süreç"]}>
              {report.registry.map((row, index) => (
                <tr key={index} className={`zg-row border-t ${row.persistence ? "bg-rose-500/5" : ""}`}>
                  <Td mono>{at(row.t)}</Td>
                  <Td>
                    <span className="mr-1">{row.type}</span>
                    {row.persistence ? <Pill tone="red">Kalıcılık</Pill> : null}
                  </Td>
                  <Td mono wrap>
                    {row.key}
                  </Td>
                  <Td mono wrap>
                    {row.value || "—"}
                  </Td>
                  <Td>{row.image}</Td>
                </tr>
              ))}
            </Table>
          )
        ) : null}

        {tab === "zaman" ? (
          report.timeline.length === 0 ? (
            <Empty>Olay yok.</Empty>
          ) : (
            <ol className="zg-line relative ml-[76px] border-l">
              {report.timeline.map((item, index) => (
                <li key={index} className="relative py-1.5 pl-4">
                  <span className="zg-faint absolute -left-[76px] top-2 w-[64px] text-right font-mono text-[10px]">
                    {rel(item.rel)}
                  </span>
                  <span
                    className={`absolute -left-[4.5px] top-[11px] h-2 w-2 rounded-full ${
                      KIND_DOT[item.kind] ?? "bg-slate-400"
                    }`}
                  />
                  <p className="zg-title text-xs font-medium">{item.text}</p>
                  {item.detail ? <p className="zg-muted break-all font-mono text-[10px]">{item.detail}</p> : null}
                </li>
              ))}
            </ol>
          )
        ) : null}

        {tab === "goruntu" && shotUrl ? (
          (report.shots?.length ?? 0) === 0 ? (
            <Empty>Ekran görüntüsü yok.</Empty>
          ) : (
            <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-4">
              {report.shots!.map((shot) => (
                <button
                  key={shot.n}
                  type="button"
                  onClick={() => setZoom(shot.n)}
                  className="zg-line group overflow-hidden rounded-lg border text-left"
                >
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img src={shotUrl(shot.n)} alt={`Ekran ${rel(shot.rel)}`} className="aspect-video w-full object-cover" loading="lazy" />
                  <p className="zg-muted px-2 py-1 font-mono text-[10px]">{rel(shot.rel)}</p>
                </button>
              ))}
            </div>
          )
        ) : null}
      </div>

      {zoom !== null && shotUrl ? (
        <button
          type="button"
          onClick={() => setZoom(null)}
          className="fixed inset-0 z-50 grid cursor-zoom-out place-items-center bg-black/80 p-6"
        >
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src={shotUrl(zoom)} alt="Ekran görüntüsü" className="max-h-full max-w-full rounded-lg" />
        </button>
      ) : null}
    </div>
  );
}
