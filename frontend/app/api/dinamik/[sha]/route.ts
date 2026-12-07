import { NextResponse } from "next/server";
import { dynamicReport } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ sha: string }> }) {
  const { sha } = await params;
  const key = sha.toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(key)) return NextResponse.json({ error: "Geçersiz özet." }, { status: 400 });
  const report = dynamicReport(key);
  if (!report) return NextResponse.json({ error: "Dinamik analiz yok." }, { status: 404 });
  return NextResponse.json(report);
}
