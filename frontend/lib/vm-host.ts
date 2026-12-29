import { execFileSync, spawn } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

const CONTROL = "http://127.0.0.1:18766";
const PYTHONW = "C:\\Program Files\\Python314\\pythonw.exe";
const PLAN = process.env.ZENGUARD_PLAN === "pro" ? "pro" : "premium";

export type JobBrief = {
  id: string;
  name: string;
  sha256: string;
  size: number;
  duration: number;
  status: "queued" | "delivering" | "running" | "done" | "failed";
  error: string | null;
  created: number;
  started: number | null;
  finished: number | null;
  remaining: number | null;
};

export type SessionState = {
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
  jobs: JobBrief[];
  current: string | null;
  baseReady: boolean;
  error?: string;
};

function repoRoot(): string {
  const cwd = process.cwd();
  if (fs.existsSync(path.join(cwd, "frontend", "package.json"))) return cwd;
  return path.resolve(cwd, "..");
}

async function call(pathname: string, init?: RequestInit, timeout = 4000): Promise<Response> {
  return fetch(`${CONTROL}${pathname}`, { ...init, cache: "no-store", signal: AbortSignal.timeout(timeout) });
}

let launching: Promise<void> | null = null;

async function alive(): Promise<boolean> {
  try {
    return (await call("/state", undefined, 1500)).ok;
  } catch {
    return false;
  }
}

async function ensureControl(): Promise<void> {
  if (await alive()) return;
  if (!launching) {
    launching = (async () => {
      const script = path.join(repoRoot(), "sandbox", "control.py");
      const launcher = fs.existsSync(PYTHONW) ? PYTHONW : "C:\\Windows\\pyw.exe";
      const args = fs.existsSync(PYTHONW) ? [script] : ["-3", script];
      const child = spawn(launcher, args, { cwd: repoRoot(), detached: true, windowsHide: true, stdio: "ignore" });
      child.unref();
      for (let i = 0; i < 30; i += 1) {
        await new Promise((resolve) => setTimeout(resolve, 250));
        if (await alive()) return;
      }
      throw new Error("Makine yöneticisi başlamadı.");
    })().finally(() => {
      launching = null;
    });
  }
  return launching;
}

async function json<T>(response: Response): Promise<T> {
  const body = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) throw new Error(body.error || "Makine yöneticisi yanıt vermedi.");
  return body;
}

export async function sessionState(beat: boolean): Promise<SessionState> {
  await ensureControl();
  return json<SessionState>(await call(`/state${beat ? "?beat=1" : ""}`));
}

export async function startSession(): Promise<SessionState> {
  await ensureControl();
  return json<SessionState>(
    await call("/session/start", { method: "POST", body: JSON.stringify({ plan: PLAN }) }, 30000),
  );
}

export async function extendSession(minutes: number): Promise<SessionState> {
  await ensureControl();
  return json<SessionState>(await call("/session/extend", { method: "POST", body: JSON.stringify({ minutes }) }));
}

export async function endSession(): Promise<SessionState> {
  await ensureControl();
  return json<SessionState>(await call("/session/end", { method: "POST" }, 30000));
}

export async function seedTestSamples(): Promise<{ ok: boolean }> {
  await ensureControl();
  return json<{ ok: boolean }>(await call("/session/seed-test-samples", { method: "POST" }, 120000));
}

export async function submitJob(name: string, data: ArrayBuffer | Buffer, duration: number): Promise<JobBrief> {
  await ensureControl();
  const query = new URLSearchParams({ name, duration: String(duration) });
  return json<JobBrief>(
    await call(`/job?${query}`, { method: "POST", body: new Blob([new Uint8Array(data)]), headers: { "Content-Type": "application/octet-stream" } }, 60000),
  );
}

export async function deliverFile(name: string, data: ArrayBuffer | Buffer): Promise<{ name: string; path: string }> {
  await ensureControl();
  const query = new URLSearchParams({ name });
  return json<{ name: string; path: string }>(
    await call(`/file?${query}`, { method: "POST", body: new Blob([new Uint8Array(data)]), headers: { "Content-Type": "application/octet-stream" } }, 60000),
  );
}

export async function analysisBytes(id: string): Promise<{ name: string; data: Buffer }> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new Error("Geçersiz kayıt.");
  const response = await fetch(`http://127.0.0.1:8000/api/v1/analyses/${id}`, { cache: "no-store" });
  if (!response.ok) throw new Error("Analiz kaydı bulunamadı.");
  const row = (await response.json()) as { original_filename?: string; storage_path?: string; sha256?: string };
  if (!row.storage_path || !/^[a-f0-9]{2}\/[a-f0-9]{64}$/.test(row.storage_path)) {
    throw new Error("Kayıtlı dosya yolu geçersiz.");
  }
  const bins = ["C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.exe", "docker"];
  const script = "import base64,sys; sys.stdout.write(base64.b64encode(open(sys.argv[1],'rb').read()).decode())";
  const guest = `/var/lib/zenguard/quarantine/${row.storage_path}`;
  let reason = "Docker yanıt vermedi.";
  for (const bin of bins) {
    if (bin !== "docker" && !fs.existsSync(bin)) continue;
    try {
      const encoded = execFileSync(bin, ["exec", "zenguard-backend", "python", "-c", script, guest], {
        windowsHide: true,
        encoding: "utf8",
        maxBuffer: 80 * 1024 * 1024,
      }).trim();
      const data = Buffer.from(encoded, "base64");
      if (!data.length) throw new Error("Dosya boş döndü.");
      return { name: row.original_filename || "dosya.bin", data };
    } catch (error) {
      reason = error instanceof Error ? error.message.split("\n")[0].slice(0, 180) : reason;
    }
  }
  throw new Error(`Geçmişteki dosya diskte bulunamadı. ${reason}`);
}

export async function jobReport(id: string): Promise<unknown | null> {
  const response = await call(`/job/${encodeURIComponent(id)}`, undefined, 15000);
  return response.ok ? response.json() : null;
}

export async function jobFile(id: string, kind: "pcap" | `shot/${number}`): Promise<Response | null> {
  const response = await call(`/job/${encodeURIComponent(id)}/${kind}`, undefined, 15000);
  return response.ok ? response : null;
}

export function dynamicReport(sha256: string): unknown | null {
  const file = path.join(repoRoot(), "data", "dynamic", `${sha256}.json`);
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

export function dynamicShot(sha256: string, index: number): Buffer | null {
  const file = path.join(repoRoot(), "data", "dynamic", sha256, `shot-${index}.jpg`);
  if (!fs.existsSync(file)) return null;
  return fs.readFileSync(file);
}

export type DynamicRunSummary = {
  sha256: string;
  name: string;
  score: number;
  summary: string;
  savedAt: number | null;
  size: number;
};

export function listDynamicReports(): DynamicRunSummary[] {
  const dir = path.join(repoRoot(), "data", "dynamic");
  if (!fs.existsSync(dir)) return [];
  const rows: DynamicRunSummary[] = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith(".json")) continue;
    try {
      const data = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")) as {
        job?: { name?: string; sha256?: string; size?: number };
        score?: number;
        summary?: string;
        savedAt?: number;
      };
      const sha256 = String(data.job?.sha256 || name.replace(/\.json$/, "")).toLowerCase();
      if (!/^[a-f0-9]{64}$/.test(sha256)) continue;
      rows.push({
        sha256,
        name: data.job?.name || sha256.slice(0, 12),
        score: Number(data.score) || 0,
        summary: data.summary || "",
        savedAt: typeof data.savedAt === "number" ? data.savedAt : null,
        size: Number(data.job?.size) || 0,
      });
    } catch {
      continue;
    }
  }
  return rows.sort((a, b) => (b.savedAt ?? 0) - (a.savedAt ?? 0));
}
