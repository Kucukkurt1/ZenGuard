"use client";

import { useEffect, useRef, useState } from "react";

type VncClient = {
  scaleViewport: boolean;
  resizeSession: boolean;
  showDotCursor: boolean;
  background: string;
  qualityLevel: number;
  compressionLevel: number;
  addEventListener: (type: string, listener: () => void) => void;
  disconnect: () => void;
  focus: () => void;
};

export function VmScreen({ host, active }: { host: string; active: boolean }) {
  const node = useRef<HTMLDivElement>(null);
  const [attempt, setAttempt] = useState(0);
  const [live, setLive] = useState(false);

  useEffect(() => {
    if (!active || !host || !node.current) return;
    const target = node.current;
    const stopped = { current: false };
    let client: VncClient | null = null;

    void (async () => {
      const mod = await import("@novnc/novnc");
      if (stopped.current) return;
      const RFB = mod.default as new (element: HTMLElement, url: string, options?: { shared?: boolean }) => VncClient;
      const scheme = window.location.protocol === "https:" ? "wss" : "ws";
      const next = new RFB(target, `${scheme}://${host}:6080/websockify`, { shared: true });
      next.scaleViewport = true;
      next.resizeSession = false;
      next.showDotCursor = false;
      next.background = "#000000";
      next.qualityLevel = 5;
      next.compressionLevel = 1;
      next.addEventListener("connect", () => {
        if (!stopped.current) setLive(true);
      });
      next.addEventListener("disconnect", () => {
        if (stopped.current) return;
        setLive(false);
        window.setTimeout(() => {
          if (!stopped.current) setAttempt((value) => value + 1);
        }, 1500);
      });
      client = next;
    })();

    return () => {
      stopped.current = true;
      setLive(false);
      client?.disconnect();
    };
  }, [active, host, attempt]);

  return (
    <>
      <div ref={node} className="vm-screen absolute inset-0" />
      {active && !live ? (
        <div className="pointer-events-none absolute inset-0 grid place-items-center bg-black">
          <p className="font-mono text-xs text-emerald-200/70">ekrana bağlanılıyor…</p>
        </div>
      ) : null}
    </>
  );
}
