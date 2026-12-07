import { NextResponse } from "next/server";
import { analysisBytes, deliverFile, submitJob } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function failure(error: unknown) {
  const message = error instanceof Error ? error.message : "Dosya makineye bırakılamadı.";
  return NextResponse.json({ error: message }, { status: 400 });
}

export async function POST(request: Request) {
  try {
    const type = request.headers.get("content-type") || "";
    if (type.includes("application/json")) {
      const body = (await request.json()) as { analysisId?: string; action?: string; duration?: number };
      if (!body.analysisId) return NextResponse.json({ error: "Kayıt seçilmedi." }, { status: 400 });
      const stored = await analysisBytes(body.analysisId);
      if (body.action === "run") {
        return NextResponse.json(await submitJob(stored.name, stored.data, Number(body.duration) || 60));
      }
      return NextResponse.json(await deliverFile(stored.name, stored.data));
    }
    const form = await request.formData();
    const file = form.get("file");
    if (!(file instanceof File)) return NextResponse.json({ error: "Dosya seçilmedi." }, { status: 400 });
    return NextResponse.json(await deliverFile(file.name, await file.arrayBuffer()));
  } catch (error) {
    return failure(error);
  }
}
