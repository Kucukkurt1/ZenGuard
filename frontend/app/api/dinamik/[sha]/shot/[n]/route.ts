import { NextResponse } from "next/server";
import { dynamicShot } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ sha: string; n: string }> }) {
  const { sha, n } = await params;
  const key = sha.toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(key) || !/^\d{1,4}$/.test(n)) {
    return NextResponse.json({ error: "Geçersiz istek." }, { status: 400 });
  }
  const file = dynamicShot(key, Number(n));
  if (!file) return NextResponse.json({ error: "Görüntü yok." }, { status: 404 });
  return new Response(new Uint8Array(file), {
    headers: { "Content-Type": "image/jpeg", "Cache-Control": "private, max-age=600" },
  });
}
