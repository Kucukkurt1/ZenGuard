import { NextResponse } from "next/server";
import { endSession, extendSession, seedTestSamples, sessionState, startSession } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function failure(error: unknown, fallback: string) {
  const message = error instanceof Error ? error.message : fallback;
  return NextResponse.json({ error: message }, { status: 400 });
}

export async function GET(request: Request) {
  const beat = new URL(request.url).searchParams.get("beat") === "1";
  try {
    return NextResponse.json(await sessionState(beat));
  } catch (error) {
    return failure(error, "Makine durumu alınamadı.");
  }
}

export async function POST(request: Request) {
  const body = (await request.json().catch(() => ({}))) as { action?: string; minutes?: number };
  try {
    if (body.action === "start") return NextResponse.json(await startSession());
    if (body.action === "extend") return NextResponse.json(await extendSession(Number(body.minutes)));
    if (body.action === "end") return NextResponse.json(await endSession());
    if (body.action === "testSamples") return NextResponse.json(await seedTestSamples());
    return NextResponse.json({ error: "Geçersiz işlem." }, { status: 400 });
  } catch (error) {
    return failure(error, "İşlem yapılamadı.");
  }
}
