import { useMemo, useState } from "react";
import { bands, fraudRules } from "../data/blueprint";
import { Reveal, SectionHead, IconBolt, IconCheck } from "./shared";

interface Inputs {
  accountAgeH: number;
  reports7d: number;
  msgsPerMin: number;
  suspiciousDomain: boolean;
  identicalBurst: number;
  newDevice: boolean;
  requests24h: number;
}

const PRESETS: { name: string; note: string; v: Inputs }[] = [
  { name: "clean user", note: "aged account, calm behaviour", v: { accountAgeH: 400, reports7d: 0, msgsPerMin: 4, suspiciousDomain: false, identicalBurst: 0, newDevice: false, requests24h: 1 } },
  { name: "fresh spammer", note: "new account + copy-paste flood", v: { accountAgeH: 12, reports7d: 0, msgsPerMin: 8, suspiciousDomain: false, identicalBurst: 7, newDevice: true, requests24h: 3 } },
  { name: "reported bot", note: "reports + velocity + burst", v: { accountAgeH: 30, reports7d: 3, msgsPerMin: 44, suspiciousDomain: true, identicalBurst: 6, newDevice: true, requests24h: 14 } },
];

function firedWeight(code: string, v: Inputs): number {
  switch (code) {
    case "ACCOUNT_AGE_LT_72H": return v.accountAgeH < 72 ? 25 : 0;
    case "REPORTS_7D": return v.reports7d >= 2 ? Math.min(v.reports7d * 20, 40) : 0;
    case "VELOCITY_GT_30_MIN": return v.msgsPerMin > 30 ? 20 : 0;
    case "SUSPICIOUS_DOMAIN": return v.suspiciousDomain ? 15 : 0;
    case "BODY_HASH_BURST_GE5_1H": return v.identicalBurst >= 5 ? 15 : 0;
    case "NEW_DEVICE": return v.newDevice ? 10 : 0;
    case "REQUEST_BURST_GT10_24H": return v.requests24h > 10 ? 10 : 0;
    default: return 0;
  }
}

export function FraudConsole() {
  const [v, setV] = useState<Inputs>(PRESETS[1].v);
  const set = (k: keyof Inputs, val: number | boolean) => setV((p) => ({ ...p, [k]: val }));

  const result = useMemo(() => {
    const fired = fraudRules
      .map((r) => ({ rule: r, w: firedWeight(r.code, v) }))
      .filter((x) => x.w > 0);
    const risk = Math.min(100, fired.reduce((s, x) => s + x.w, 0));
    const band = bands.find((b) => risk >= Number(b.range.split("–")[0]) && risk <= Number(b.range.split("–")[1]))!;
    return { fired, risk, band };
  }, [v]);

  return (
    <section id="fraud" className="scroll-mt-24">
      <SectionHead index="01" kicker="rules only · no ML · no content reads" title="The fraud engine, live" />

      <div className="grid gap-6 lg:grid-cols-[1.15fr_1fr]">
        {/* controls */}
        <Reveal>
          <div className="border border-line bg-panel/70">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
              <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">signal inputs</span>
              <div className="flex flex-wrap gap-1.5">
                {PRESETS.map((p) => (
                  <button
                    key={p.name}
                    onClick={() => setV(p.v)}
                    title={p.note}
                    className="border border-line2 bg-deep px-2.5 py-1 font-mono text-[11px] text-mist transition-colors hover:border-gale/60 hover:text-gale"
                  >
                    {p.name}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-x-8 gap-y-5 px-5 py-5 sm:grid-cols-2">
              {fraudRules.map((r) => {
                const w = firedWeight(r.code, v);
                const fired = w > 0;
                if (r.kind === "toggle") {
                  const on = !!v[r.inputKey as keyof Inputs];
                  return (
                    <button
                      key={r.code}
                      onClick={() => set(r.inputKey as keyof Inputs, !on)}
                      className={`group flex items-start justify-between gap-3 border px-3.5 py-3 text-left transition-all ${
                        fired ? "border-flare/50 bg-flare/6" : "border-line bg-deep/60 hover:border-line2"
                      }`}
                    >
                      <span>
                        <span className="block font-display text-[14px] font-semibold text-ink">{r.label}</span>
                        <span className="mt-0.5 block font-mono text-[10.5px] text-faint">{r.thresholdLabel}</span>
                      </span>
                      <span className={`mt-1 flex h-5 w-10 shrink-0 items-center border px-0.5 transition-colors ${on ? "justify-end border-flare/60 bg-flare/25" : "justify-start border-line2 bg-deep"}`}>
                        <span className={`h-3.5 w-3.5 transition-colors ${on ? "bg-flare" : "bg-faint"}`} />
                      </span>
                    </button>
                  );
                }
                const val = Number(v[r.inputKey as keyof Inputs]);
                return (
                  <label key={r.code} className={`block border px-3.5 py-3 transition-colors ${fired ? "border-flare/50 bg-flare/6" : "border-line bg-deep/60"}`}>
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="font-display text-[14px] font-semibold text-ink">{r.label}</span>
                      <span className={`font-mono text-[12px] ${fired ? "text-flare" : "text-mist"}`}>
                        {val}{r.unit ? ` ${r.unit}` : ""}
                      </span>
                    </span>
                    <span className="mt-0.5 block font-mono text-[10.5px] text-faint">{r.thresholdLabel}</span>
                    <input
                      type="range" min={0} max={r.max} value={val}
                      onChange={(e) => set(r.inputKey as keyof Inputs, Number(e.target.value))}
                      className="mt-2.5 w-full accent-[#f2b544]"
                    />
                  </label>
                );
              })}
            </div>
          </div>

          {/* weight ledger */}
          <div className="mt-4 border border-line bg-panel/70">
            <div className="border-b border-line px-5 py-2.5 font-mono text-[11px] uppercase tracking-[0.2em] text-faint">weight ledger</div>
            <ul>
              {fraudRules.map((r) => {
                const w = firedWeight(r.code, v);
                return (
                  <li key={r.code} className={`flex items-center justify-between gap-3 border-b border-line/60 px-5 py-2 last:border-b-0 ${w > 0 ? "bg-flare/5" : ""}`}>
                    <span className="flex items-center gap-2.5 min-w-0">
                      <span className={`flex h-4 w-4 shrink-0 items-center justify-center border ${w > 0 ? "border-flare/70 text-flare" : "border-line2 text-faint"}`}>
                        {w > 0 && <IconCheck size={10} />}
                      </span>
                      <span className={`truncate font-mono text-[12px] ${w > 0 ? "text-ink" : "text-faint"}`}>{r.code}</span>
                      {r.cap && <span className="shrink-0 font-mono text-[10px] uppercase text-faint">{r.cap}</span>}
                    </span>
                    <span className={`shrink-0 font-mono text-[12.5px] font-semibold ${w > 0 ? "text-flare" : "text-line2"}`}>
                      {w > 0 ? `+${w}` : `+${r.code === "REPORTS_7D" ? "20·n" : r.weight}`}
                    </span>
                  </li>
                );
              })}
            </ul>
          </div>
        </Reveal>

        {/* verdict */}
        <Reveal delay={120}>
          <div className="border border-line bg-panel/70 lg:sticky lg:top-24">
            <div className="flex items-center justify-between border-b border-line px-5 py-3">
              <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">verdict</span>
              <span className="font-mono text-[11px] text-faint">risk = min(100, Σ weights)</span>
            </div>

            <div className="px-5 pb-5 pt-6">
              <div className="flex items-end gap-4">
                <span className="font-display text-[5.2rem] font-bold leading-none tracking-tight" style={{ color: result.band.color }}>
                  {result.risk}
                </span>
                <div className="pb-2">
                  <span className="inline-flex items-center gap-2 border px-2.5 py-1 font-mono text-[11px] uppercase tracking-[0.18em]"
                    style={{ color: result.band.color, borderColor: `color-mix(in srgb, ${result.band.color} 55%, transparent)`, background: `color-mix(in srgb, ${result.band.color} 10%, transparent)` }}>
                    <IconBolt size={12} /> {result.band.name} · {result.band.range}
                  </span>
                  <p className="mt-2 font-mono text-[11.5px] text-mist">{result.band.action}</p>
                </div>
              </div>

              {/* gauge with band segments */}
              <div className="mt-6">
                <div className="relative h-3 w-full overflow-hidden bg-deep">
                  <div className="absolute inset-0 flex">
                    <div className="h-full bg-gale/15" style={{ width: "30%" }} />
                    <div className="h-full bg-flare/15" style={{ width: "30%" }} />
                    <div className="h-full bg-[#f2913d]/15" style={{ width: "25%" }} />
                    <div className="h-full bg-ember/15" style={{ width: "15%" }} />
                  </div>
                  <div className="gauge-fill absolute inset-y-0 left-0" style={{ width: `${result.risk}%`, backgroundColor: result.band.color }} />
                </div>
                <div className="mt-1.5 flex justify-between font-mono text-[10px] text-faint">
                  <span>0</span><span>30</span><span>60</span><span>85</span><span>100</span>
                </div>
              </div>

              {/* fired breakdown */}
              <div className="mt-6 space-y-1.5">
                {result.fired.length === 0 && (
                  <p className="border border-line bg-deep/60 px-3.5 py-3 font-mono text-[12px] text-mist">
                    no signals fired — this send sails through as <span className="text-gale">normal</span>.
                  </p>
                )}
                {result.fired.map(({ rule, w }) => (
                  <div key={rule.code} className="flex items-center justify-between border border-line bg-deep/60 px-3.5 py-2">
                    <span className="font-mono text-[11.5px] text-mist">{rule.label}</span>
                    <span className="font-mono text-[12px] font-semibold text-flare">+{w}</span>
                  </div>
                ))}
              </div>

              {result.band.name === "critical" && (
                <div className="tick-in mt-4 border border-ember/50 bg-ember/10 px-4 py-3">
                  <p className="font-mono text-[12px] font-semibold uppercase tracking-wider text-ember">outbound paused</p>
                  <p className="mt-1 text-[13px] leading-relaxed text-mist">
                    The send route answers <code className="font-mono text-ember">423 OUTBOUND_PAUSED</code>, a
                    content-free audit row is appended, and the account cools down. Receipts and reads still work —
                    the target can hear, just not shout.
                  </p>
                </div>
              )}

              <p className="mt-5 border-t border-line pt-4 font-mono text-[11px] leading-relaxed text-faint">
                Every rule above reads counters, timestamps, enums and <span className="text-mist">SHA-256 over ciphertext</span>.
                The duplicate-burst rule compares body_hash — equal hashes prove equal payloads without decoding a single byte.
              </p>
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
