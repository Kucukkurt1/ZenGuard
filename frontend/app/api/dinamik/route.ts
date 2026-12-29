import { NextResponse } from "next/server";
import { listDynamicReports } from "@/lib/vm-host";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({ items: listDynamicReports() });
}
