export type DynJob = {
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

export type DynProcess = {
  pid: number;
  ppid: number | null;
  name: string;
  image: string | null;
  cmd: string;
  t: number;
  rel: number;
  end: number | null;
  sha256: string | null;
  user: string | null;
};

export type DynConnection = {
  t: number;
  pid: number;
  image: string;
  proto: string;
  src: string;
  sport: number | string;
  dst: string;
  dport: number | string;
  host: string;
  fake: boolean;
  count: number;
};

export type DynFlow = {
  t: number;
  proto: string;
  src: string;
  sport: number;
  dst: string;
  dport: number;
  out: number;
  in: number;
  bytes: number;
  state: string;
  external: boolean;
};

export type DynDns = { t: number; pid: number | null; image: string; name: string; answer: string; served?: string };

export type DynHttp = {
  t: number;
  method: string;
  host: string;
  path: string;
  port: number;
  ua: string;
  pid: number | null;
  image: string;
};

export type DynService = {
  t: number;
  kind: string;
  port: number;
  sni: string;
  preview: string;
  bytes: number;
  pid: number | null;
  image: string;
};

export type DynFile = { t: number; pid: number; image: string; action: string; path: string };

export type DynRegistry = {
  t: number;
  pid: number;
  image: string;
  type: string;
  key: string;
  value: string;
  persistence: boolean;
};

export type DynPort = {
  proto: string;
  local: string;
  lport: number;
  remote: string;
  rport: number;
  state: string;
  pid: number;
};

export type DynEvent = { t: number; rel: number; kind: string; text: string; detail: string; pid: number | null };

export type DynBehavior = { key: string; points: number; title: string; detail: string };

export type DynReport = {
  job: DynJob;
  score: number;
  summary?: string;
  behaviors: DynBehavior[];
  processes: DynProcess[];
  network: DynConnection[];
  flows: DynFlow[];
  dns: DynDns[];
  http: DynHttp[];
  services: DynService[];
  files: DynFile[];
  registry: DynRegistry[];
  ports: DynPort[];
  timeline: DynEvent[];
  iocs: {
    domains: string[];
    ips: string[];
    urls: string[];
    hashes: Array<{ name: string; sha256: string; kind: string }>;
  };
  shots?: Array<{ n: number; rel: number }>;
  counts: Record<string, number>;
  savedAt?: number;
};

export function clock(seconds: number): string {
  const value = Math.max(0, Math.floor(seconds));
  const h = Math.floor(value / 3600);
  const m = Math.floor((value % 3600) / 60);
  const s = value % 60;
  const mm = String(m).padStart(2, "0");
  const ss = String(s).padStart(2, "0");
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function rel(seconds: number): string {
  const sign = seconds < 0 ? "-" : "+";
  return `${sign}${Math.abs(seconds).toFixed(1)} sn`;
}

export function dynamicBand(score: number): { label: string; tone: string } {
  if (score >= 70) return { label: "Zararlı davranış", tone: "text-rose-600" };
  if (score >= 40) return { label: "Şüpheli davranış", tone: "text-amber-600" };
  if (score > 0) return { label: "Az iz", tone: "text-sky-600" };
  return { label: "Davranış yok", tone: "zg-accent" };
}
