import { NextResponse } from "next/server";
import { jobFile } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[a-f0-9]{12}$/.test(id)) return NextResponse.json({ error: "Geçersiz kimlik." }, { status: 400 });
  const file = await jobFile(id, "pcap").catch(() => null);
  if (!file) return NextResponse.json({ error: "Ağ kaydı yok." }, { status: 404 });
  return new Response(await file.arrayBuffer(), {
    headers: {
      "Content-Type": "application/vnd.tcpdump.pcap",
      "Content-Disposition": `attachment; filename="zenguard-${id}.pcap"`,
    },
  });
}
