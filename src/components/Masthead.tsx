import { useEffect, useRef, useState } from "react";
import { appendRow, shortHash, verifyChain, type ChainRow } from "../lib/chain";
import { auditActions } from "../data/blueprint";
import { Chip, IconWind, IconLock, IconShield } from "./shared";

const metaFor = (action: string): Record<string, string | number | boolean> => {
  if (action.startsWith("auth.login")) return {};
  if (action === "message.send") return { messageId: String(4000 + Math.floor(Math.random() * 900)), privacyMode: Math.random() > 0.5 };
  if (action === "report.file") return { category: ["spam", "fraud", "harassment"][Math.floor(Math.random() * 3)] };
  return { refId: crypto.randomUUID().slice(0, 13) };
};

function WindLines() {
  const lines = [
    { d: "M-60 90 C 260 30, 520 150, 860 80 S 1320 40, 1560 110", c: "rgba(91,217,194,0.30)", w: 1.4, t: "14s" },
    { d: "M-60 160 C 240 110, 560 220, 900 150 S 1300 110, 1560 180", c: "rgba(116,174,207,0.22)", w: 1.1, t: "19s" },
    { d: "M-60 235 C 300 180, 520 300, 880 225 S 1330 190, 1560 255", c: "rgba(91,217,194,0.16)", w: 1, t: "24s" },
    { d: "M-60 310 C 260 260, 540 370, 900 300 S 1310 270, 1560 330", c: "rgba(242,181,68,0.10)", w: 1, t: "29s" },
    { d: "M-60 385 C 300 340, 560 440, 920 375 S 1340 350, 1560 410", c: "rgba(116,174,207,0.12)", w: 1, t: "17s" },
  ];
  return (
    <svg className="drift-slow pointer-events-none absolute inset-0 h-full w-full" viewBox="0 0 1500 460" preserveAspectRatio="none" aria-hidden>
      {lines.map((l, i) => (
        <path key={i} d={l.d} fill="none" stroke={l.c} strokeWidth={l.w} className="wind-line" style={{ animationDuration: l.t, animationDelay: `${-i * 3.2}s` }} />
      ))}
    </svg>
  );
}

export function Masthead() {
  const [rows, setRows] = useState<ChainRow[]>([]);
  const [linksOk, setLinksOk] = useState(true);
  const busy = useRef(false);
  const rowsRef = useRef(rows);
  rowsRef.current = rows;

  useEffect(() => {
    let alive = true;
    const tick = async () => {
      if (busy.current) return;
      busy.current = true;
      try {
        const current = rowsRef.current;
        const action = auditActions[Math.floor(Math.random() * auditActions.length)];
        const row = await appendRow(current, action, metaFor(action));
        if (!alive) return;
        const next = [...current, row].slice(-14);
        setRows(next);
        setLinksOk((await verifyChain(next)).ok);
      } finally {
        busy.current = false;
      }
    };
    tick();
    const id = setInterval(tick, 1700);
    return () => { alive = false; clearInterval(id); };
  }, []);

  const visible = rows.slice(-4);
  const seq = useRef(84_312);

  return (
    <header className="relative overflow-hidden border-b border-line">
      <WindLines />
      <div className="pointer-events-none absolute inset-0 zephyr-grid" />

      <div className="relative mx-auto max-w-7xl px-5 pb-10 pt-6 md:px-8">
        {/* spec strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line/70 pb-4 font-mono text-[11px] uppercase tracking-[0.18em] text-faint">
          <div className="flex items-center gap-2.5 text-mist">
            <IconWind size={15} className="text-gale" />
            <span>Engineering spec · ZPH-SRV-001</span>
            <span className="text-line2">/</span>
            <span>Rev 0.1 · MVP</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-gale">
              <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-gale" /> chain live
            </span>
            <span className="text-line2">·</span>
            <span>classification: privacy-sensitive</span>
          </div>
        </div>

        <div className="mt-10 grid gap-10 lg:grid-cols-[1.5fr_1fr] lg:gap-14">
          {/* wordmark + thesis */}
          <div>
            <p className="font-mono text-xs uppercase tracking-[0.3em] text-gale">server blueprint</p>
            <h1 className="mt-3 font-display text-[clamp(3.4rem,9vw,6.8rem)] font-bold leading-[0.92] tracking-tight text-ink">
              ZEPHYR<span className="cursor-blink text-gale">_</span>
            </h1>
            <p className="mt-5 max-w-xl text-lg leading-relaxed text-mist md:text-xl">
              A privacy-preserving <span className="text-ink">anti-fraud messenger</span> backend — ciphertext-only
              message store, hash-chained append-only audit, and a rules engine that throttles abuse
              without ever reading a word of your conversation.
            </p>

            <div className="mt-7 flex flex-wrap items-center gap-2">
              <Chip tone="gale">Node 20</Chip>
              <Chip tone="gale">Fastify 4</Chip>
              <Chip tone="storm">Neon · PostgreSQL 15</Chip>
              <Chip tone="storm">Vitest e2e</Chip>
              <Chip tone="flare">argon2id m=64MiB t=3</Chip>
              <Chip tone="flare">AES-256-GCM</Chip>
              <span className="inline-flex items-center gap-1.5 rounded-sm border border-ember/45 bg-ember/10 px-2 py-0.5 font-mono text-[10.5px] uppercase tracking-wider text-ember">
                <IconLock size={11} /> E2EE not implemented — roadmap: libsignal
              </span>
            </div>

            {/* doctrine line */}
            <div className="mt-8 grid max-w-xl gap-2.5 text-[13.5px] leading-snug">
              {[
                { icon: <IconEyeOffMini />, text: "The server never decrypts — no decrypt primitive exists in the codebase." },
                { icon: <IconShield size={14} className="text-gale" />, text: "Fraud scoring reads ciphertext hashes, counters and enums. Never content." },
                { icon: <IconLock size={14} className="text-flare" />, text: "Tokens, hashes, plaintext and raw IPs never reach logs or audit meta." },
              ].map((r, i) => (
                <div key={i} className="flex items-start gap-2.5 text-mist">
                  <span className="mt-0.5">{r.icon}</span>
                  <span>{r.text}</span>
                </div>
              ))}
            </div>
          </div>

          {/* manifest panel */}
          <aside className="relative">
            <div className="border border-line bg-panel/85 shadow-[0_18px_50px_-20px_rgba(0,0,0,0.6)]">
              <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
                <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">live audit feed</span>
                <span className={`font-mono text-[11px] ${linksOk ? "text-gale" : "text-ember"}`}>
                  {linksOk ? `✓ ${rows.length} links verified` : "✗ chain broken"}
                </span>
              </div>
              <div className="flex h-[248px] flex-col justify-end gap-1.5 overflow-hidden px-4 py-3">
                {visible.map((r) => (
                  <div key={r.id} className="tick-in border border-line/70 bg-deep/80 px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[12px] font-medium text-galebright">#{String((seq.current += 1)).padStart(6, "0")} {r.action}</span>
                      <span className="font-mono text-[10px] text-faint">{r.createdAt.slice(11, 19)}Z</span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10.5px] text-faint">
                      <span className="mono-clip">row {shortHash(r.rowHash, 12)}</span>
                      <span className="mono-clip text-line2">← prev {shortHash(r.prevHash, 6)}</span>
                    </div>
                  </div>
                ))}
                {rows.length === 0 && <div className="pb-10 text-center font-mono text-xs text-faint">seeding genesis…</div>}
              </div>
              <div className="border-t border-line px-4 py-2.5 font-mono text-[10.5px] leading-relaxed text-faint">
                row_hash = SHA-256(prev_hash ‖ action ‖ meta ‖ created_at)
              </div>
            </div>

            {/* stack manifest */}
            <dl className="mt-4 grid grid-cols-2 gap-px border border-line bg-line text-[12px]">
              {[
                ["runtime", "Node 20 · ESM"],
                ["http", "Fastify 4 + rate-limit"],
                ["store", "Neon Postgres · pg"],
                ["kdf", "argon2id 64MiB/t3"],
                ["cipher", "AES-256-GCM · key_v"],
                ["tests", "vitest · fake-repo e2e"],
              ].map(([k, v]) => (
                <div key={k} className="bg-panel px-3 py-2.5">
                  <dt className="font-mono text-[10px] uppercase tracking-[0.18em] text-faint">{k}</dt>
                  <dd className="mt-0.5 font-mono text-[12px] text-ink">{v}</dd>
                </div>
              ))}
            </dl>
          </aside>
        </div>
      </div>
    </header>
  );
}

function IconEyeOffMini() {
  return (
    <svg width={14} height={14} viewBox="0 0 24 24" fill="none" stroke="var(--color-gale)" strokeWidth="1.7" strokeLinecap="round">
      <path d="M4 4l16 16" />
      <path d="M9.9 5.2A9.8 9.8 0 0 1 12 5c4.5 0 8.2 2.8 10 7-.6 1.4-1.5 2.7-2.6 3.7M6.1 6.7C4.6 7.7 3.3 9.2 2 12c1.8 4.2 5.5 7 10 7 1.6 0 3.1-.3 4.4-.9" />
      <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
    </svg>
  );
}
