import { NextResponse } from "next/server";
import { jobReport } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[a-f0-9]{12}$/.test(id)) return NextResponse.json({ error: "Geçersiz kimlik." }, { status: 400 });
  const report = await jobReport(id).catch(() => null);
  if (!report) return NextResponse.json({ error: "Analiz bulunamadı." }, { status: 404 });
  return NextResponse.json(report);
}
