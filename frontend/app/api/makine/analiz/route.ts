import { NextResponse } from "next/server";
import { submitJob } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  try {
    const form = await request.formData();
    const file = form.get("file");
    const duration = Number(form.get("duration") || 60);
    if (!(file instanceof File)) return NextResponse.json({ error: "Dosya seçilmedi." }, { status: 400 });
    return NextResponse.json(await submitJob(file.name, await file.arrayBuffer(), duration));
  } catch (error) {
    const message = error instanceof Error ? error.message : "Dosya makineye gönderilemedi.";
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
