import { formatBytes } from "@/lib/format";
import { dynamicBand, MITRE, rel, type DynReport } from "@/lib/dynamic";

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function when(unix: number | null | undefined): string {
  if (!unix) return "—";
  return new Intl.DateTimeFormat("tr-TR", { dateStyle: "medium", timeStyle: "medium" }).format(new Date(unix * 1000));
}

function cell(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "—";
  return escapeHtml(String(value));
}

function table(headers: string[], rows: string[][]): string {
  if (rows.length === 0) return `<p class="empty">Kayıt yok.</p>`;
  return `<table><thead><tr>${headers.map((item) => `<th>${escapeHtml(item)}</th>`).join("")}</tr></thead><tbody>${rows
    .map((row) => `<tr>${row.map((item) => `<td>${item}</td>`).join("")}</tr>`)
    .join("")}</tbody></table>`;
}

function bars(items: Array<{ label: string; value: number; max: number; color: string }>): string {
  if (items.length === 0) return `<p class="empty">Kayıt yok.</p>`;
  return `<div class="bars">${items
    .map((item) => {
      const width = Math.max(4, Math.round((item.value / Math.max(item.max, 1)) * 100));
      return `<div class="bar-row"><span>${escapeHtml(item.label)}</span><div class="track"><i style="width:${width}%;background:${item.color}"></i></div><b>${item.value}</b></div>`;
    })
    .join("")}</div>`;
}

function scoreColor(score: number): string {
  if (score >= 70) return "#e11d48";
  if (score >= 40) return "#d97706";
  if (score > 0) return "#0284c7";
  return "#047857";
}

export function buildDynamicReportHtml(report: DynReport): string {
  const band = dynamicBand(report.score);
  const color = scoreColor(report.score);
  const t0 = report.job.started ?? report.job.created;
  const behaviors = report.behaviors ?? [];
  const processes = report.processes ?? [];
  const network = report.network ?? [];
  const flows = report.flows ?? [];
  const dns = report.dns ?? [];
  const http = report.http ?? [];
  const services = report.services ?? [];
  const files = report.files ?? [];
  const registry = report.registry ?? [];
  const ports = report.ports ?? [];
  const timeline = report.timeline ?? [];
  const iocs = report.iocs ?? { domains: [], ips: [], urls: [], hashes: [] };
  const maxPoints = Math.max(48, ...behaviors.map((item) => item.points), 1);
  const counts = [
    ["Süreç", report.counts?.processes ?? processes.length],
    ["Ağ", report.counts?.network ?? network.length],
    ["DNS", report.counts?.dns ?? dns.length],
    ["HTTP", report.counts?.http ?? http.length],
    ["Dosya", report.counts?.files ?? files.length],
    ["Kayıt", report.counts?.registry ?? registry.length],
  ] as Array<[string, number]>;
  const maxCount = Math.max(1, ...counts.map((item) => item[1]));

  return `<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="utf-8" />
  <title>ZenGuard raporu — ${escapeHtml(report.job.name)}</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: "Segoe UI", sans-serif; color: #12352e; background: #f0fdfa; }
    .page { max-width: 980px; margin: 0 auto; padding: 28px 22px 48px; }
    header.hero { background: linear-gradient(135deg, #022c22, #047857); color: white; border-radius: 18px; padding: 28px; }
    header.hero p { margin: 6px 0 0; opacity: .88; }
    h1 { margin: 8px 0 0; font-size: 28px; }
    h2 { margin: 0 0 12px; font-size: 16px; }
    .muted { color: #3f6f68; }
    .grid { display: grid; gap: 14px; }
    .cards { grid-template-columns: repeat(4, minmax(0, 1fr)); margin-top: 16px; }
    .card, section { background: white; border: 1px solid #a7f3d0; border-radius: 14px; padding: 16px; }
    section { margin-top: 14px; }
    .card b { display: block; font-size: 22px; margin-top: 4px; }
    .scorebox { display: flex; gap: 22px; align-items: center; margin-top: 16px; }
    .ring { width: 118px; height: 118px; border-radius: 50%; display: grid; place-items: center; background: conic-gradient(${color} ${report.score}%, #d1fae5 0); }
    .ring span { width: 86px; height: 86px; border-radius: 50%; background: white; display: grid; place-items: center; font-size: 28px; font-weight: 800; color: ${color}; }
    .meter { height: 12px; background: #d1fae5; border-radius: 99px; overflow: hidden; margin-top: 10px; }
    .meter i { display: block; height: 100%; width: ${Math.max(report.score, 2)}%; background: ${color}; }
    .bars { display: grid; gap: 8px; }
    .bar-row { display: grid; grid-template-columns: 180px 1fr 36px; gap: 8px; align-items: center; font-size: 13px; }
    .track { height: 10px; background: #ecfdf5; border-radius: 99px; overflow: hidden; }
    .track i { display: block; height: 100%; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #d1fae5; vertical-align: top; word-break: break-all; }
    th { color: #3f6f68; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
    .empty { color: #64748b; margin: 0; }
    .tag { display: inline-block; margin-left: 6px; padding: 1px 6px; border-radius: 99px; background: #ecfdf5; color: #047857; font-family: Consolas, monospace; font-size: 11px; }
    footer { margin-top: 18px; color: #3f6f68; font-size: 12px; }
    @media print { body { background: white; } .page { padding: 0; } }
    @media (max-width: 800px) {
      .cards { grid-template-columns: 1fr 1fr; }
      .bar-row { grid-template-columns: 1fr 36px; }
      .bar-row span { grid-column: 1 / -1; }
    }
  </style>
</head>
<body>
  <div class="page">
    <header class="hero">
      <div>ZenGuard · çalıştırma raporu</div>
      <h1>${escapeHtml(report.job.name)}</h1>
      <p>${escapeHtml(band.label)} · ${when(report.savedAt ?? report.job.finished)}</p>
    </header>

    <div class="grid cards">
      <div class="card"><span class="muted">Boyut</span><b>${escapeHtml(formatBytes(report.job.size))}</b></div>
      <div class="card"><span class="muted">İzleme</span><b>${Math.round(report.job.duration / 60)} dk</b></div>
      <div class="card"><span class="muted">Başlangıç</span><b style="font-size:14px">${when(report.job.started)}</b></div>
      <div class="card"><span class="muted">Bitiş</span><b style="font-size:14px">${when(report.job.finished)}</b></div>
    </div>

    <section>
      <h2>Çalıştırma skoru</h2>
      <div class="scorebox">
        <div class="ring"><span>${report.score}</span></div>
        <div style="flex:1">
          <strong style="color:${color}">${escapeHtml(band.label)}</strong>
          <div class="meter"><i></i></div>
          <p>${escapeHtml(report.summary || "Bu puan yalnız bu çalıştırmada görülen işlere göre.")}</p>
          <p class="muted">SHA-256: ${escapeHtml(report.job.sha256)}</p>
        </div>
      </div>
    </section>

    <section>
      <h2>Puan dağılımı</h2>
      ${bars(behaviors.map((item) => ({ label: item.title, value: item.points, max: maxPoints, color: "#e11d48" })))}
    </section>

    <section>
      <h2>Ne kadar iz var</h2>
      ${bars(counts.map(([label, value]) => ({ label, value, max: maxCount, color: "#047857" })))}
    </section>

    <section>
      <h2>MITRE ATT&CK</h2>
      ${table(
        ["Taktik", "Kod", "Teknik"],
        behaviors.map((item) => {
          const code = item.mitre || MITRE[item.key]?.[0] || "—";
          const title = item.mitreTitle || MITRE[item.key]?.[1] || item.title;
          const tactic = ({
            shell: "Çalıştırma",
            evasion: "Savunmadan kaçınma",
            persist: "Kalıcılık",
            registry: "Savunmadan kaçınma",
            drop: "Komuta kontrol",
            mass: "Etki",
            external: "Komuta kontrol",
            dns: "Komuta kontrol",
            http: "Komuta kontrol",
            tls: "Komuta kontrol",
            listen: "Komuta kontrol",
          } as Record<string, string>)[item.key] || "—";
          return [escapeHtml(tactic), escapeHtml(code), escapeHtml(title)];
        }),
      )}
    </section>

    <section>
      <h2>Davranışlar</h2>
      ${table(
        ["Davranış", "MITRE", "Puan", "Ayrıntı"],
        behaviors.map((item) => {
          const code = item.mitre || MITRE[item.key]?.[0] || "—";
          const title = item.mitreTitle || MITRE[item.key]?.[1] || "";
          return [escapeHtml(item.title), `${escapeHtml(code)}${title ? `<br /><span class="muted">${escapeHtml(title)}</span>` : ""}`, `+${item.points}`, escapeHtml(item.detail)];
        }),
      )}
    </section>

    <section>
      <h2>Süreç ağacı</h2>
      ${
        processes.length === 0
          ? `<p class="empty">Kayıt yok.</p>`
          : `<ul>${processes
              .map((item) => {
                const byPid = new Map(processes.map((node) => [node.pid, node]));
                let depth = 0;
                let parent = item.ppid ? byPid.get(item.ppid) : undefined;
                while (parent && depth < 8) {
                  depth += 1;
                  parent = parent.ppid ? byPid.get(parent.ppid) : undefined;
                }
                return `<li style="margin-left:${depth * 22}px">${depth ? "└ " : ""}${escapeHtml(item.name)} · PID ${item.pid}</li>`;
              })
              .join("")}</ul>`
      }
    </section>

    <section>
      <h2>Süreçler</h2>
      ${table(
        ["PID", "Ad", "Komut", "Başlangıç", "SHA-256"],
        processes.map((item) => [cell(item.pid), cell(item.name), cell(item.cmd || item.image), cell(rel(item.t - t0)), cell(item.sha256)]),
      )}
    </section>

    <section>
      <h2>Ağ bağlantıları</h2>
      ${table(
        ["Zaman", "Süreç", "Hedef", "Port", "Ad", "Kaynak"],
        network.map((item) => [cell(rel(item.t - t0)), cell(item.image), cell(item.dst), cell(item.dport), cell(item.host), item.fake ? "Sahte sunucu" : "Dış deneme"]),
      )}
    </section>

    <section>
      <h2>Paket akışları</h2>
      ${table(
        ["Hedef", "Port", "Giden", "Gelen", "Bayt", "Durum"],
        flows.map((item) => [cell(item.dst), cell(item.dport), cell(item.out), cell(item.in), cell(item.bytes), cell(item.state)]),
      )}
    </section>

    <section>
      <h2>DNS</h2>
      ${table(
        ["Zaman", "Alan adı", "Yanıt", "Süreç"],
        dns.map((item) => [cell(rel(item.t - t0)), cell(item.name), cell(item.answer || item.served), cell(item.image)]),
      )}
    </section>

    <section>
      <h2>HTTP</h2>
      ${table(
        ["Zaman", "İstek", "Port", "Tarayıcı", "Süreç"],
        http.map((item) => [cell(rel(item.t - t0)), cell(`${item.method} ${item.host}${item.path}`), cell(item.port), cell(item.ua), cell(item.image)]),
      )}
    </section>

    <section>
      <h2>TLS ve sahte servisler</h2>
      ${table(
        ["Zaman", "Tür", "Ad", "Port", "Bayt", "Süreç"],
        services.map((item) => [cell(rel(item.t - t0)), cell(item.kind), cell(item.sni), cell(item.port), cell(item.bytes), cell(item.image)]),
      )}
    </section>

    <section>
      <h2>Bırakılan dosya taraması</h2>
      ${table(
        ["Dosya", "ClamAV", "YARA", "SHA-256"],
        (report.drops ?? []).map((drop) => [
          cell(drop.path),
          cell(drop.scan?.error || drop.scan?.signature || drop.scan?.classification || (drop.scan ? "Temiz" : "Taranmadı")),
          cell(drop.scan?.yara?.length ? drop.scan.yara.join(", ") : drop.scan && !drop.scan.error ? "Eşleşme yok" : "—"),
          cell(drop.sha256),
        ]),
      )}
    </section>

    <section>
      <h2>Dosyalar</h2>
      ${table(
        ["Zaman", "İşlem", "Yol", "Süreç"],
        files.map((item) => [cell(rel(item.t - t0)), cell(item.action), cell(item.path), cell(item.image)]),
      )}
    </section>

    <section>
      <h2>Kayıt defteri</h2>
      ${table(
        ["Zaman", "İşlem", "Anahtar", "Değer", "Kalıcılık"],
        registry.map((item) => [cell(rel(item.t - t0)), cell(item.type), cell(item.key), cell(item.value), item.persistence ? "Evet" : "Hayır"]),
      )}
    </section>

    <section>
      <h2>Dinlenen portlar</h2>
      ${table(
        ["Protokol", "Yerel", "Uzak", "Durum", "PID"],
        ports.map((item) => [cell(item.proto), cell(`${item.local}:${item.lport}`), cell(`${item.remote}:${item.rport}`), cell(item.state), cell(item.pid)]),
      )}
    </section>

    <section>
      <h2>Zaman çizelgesi</h2>
      ${table(
        ["Zaman", "Tür", "Olay", "Ayrıntı"],
        timeline.map((item) => [cell(rel(item.rel)), cell(item.kind), cell(item.text), cell(item.detail)]),
      )}
    </section>

    <section>
      <h2>Yakalanan adresler</h2>
      ${table(
        ["Tür", "Değer"],
        [
          ...iocs.domains.map((item) => ["Alan adı", cell(item)]),
          ...iocs.ips.map((item) => ["IP", cell(item)]),
          ...iocs.urls.map((item) => ["URL", cell(item)]),
          ...iocs.hashes.map((item) => [cell(item.kind), `${cell(item.name)}<br />${cell(item.sha256)}`]),
        ],
      )}
    </section>

    <footer>
      Dosya izole Windows makinesinde çalıştı. İnternet kapalıdır; istekler sahte sunucuya düşer.
      Paket kaydı oturum süresince tutulur, çıkışta silinir.
    </footer>
  </div>
</body>
</html>`;
}

export function downloadDynamicReport(report: DynReport) {
  const blob = new Blob([buildDynamicReportHtml(report)], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const base = report.job.name.replace(/\.[^.]+$/, "") || "analiz";
  link.href = url;
  link.download = `zenguard-${base}-rapor.html`;
  link.click();
  URL.revokeObjectURL(url);
}
