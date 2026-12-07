import { NextResponse } from "next/server";
import { jobFile } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string; n: string }> }) {
  const { id, n } = await params;
  if (!/^[a-f0-9]{12}$/.test(id) || !/^\d{1,4}$/.test(n)) {
    return NextResponse.json({ error: "Geçersiz istek." }, { status: 400 });
  }
  const file = await jobFile(id, `shot/${Number(n)}`).catch(() => null);
  if (!file) return NextResponse.json({ error: "Görüntü yok." }, { status: 404 });
  return new Response(await file.arrayBuffer(), {
    headers: { "Content-Type": "image/jpeg", "Cache-Control": "private, max-age=600" },
  });
}
