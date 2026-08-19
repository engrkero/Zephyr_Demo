import { useEffect, useState } from "react";
import { appendRow, verifyChain, shortHash, GENESIS, type ChainRow } from "../lib/chain";
import { auditActions } from "../data/blueprint";
import { Reveal, SectionHead, Chip, IconCheck, IconX, IconLink } from "./shared";

const SAMPLE_META: Record<string, Record<string, string | number | boolean>> = {
  "message.send": { messageId: "4127", privacyMode: true },
  "auth.login.failed": {},
  "report.file": { category: "spam", reportId: "9b1e4c2a" },
  "block.create": { blockedUserId: "7c1f02de" },
  "device.revoke": { deviceId: "e3a91b77" },
};

type Verdict = { state: "idle" } | { state: "checking" } | { state: "ok"; links: number } | { state: "broken"; at: number };

export function ChainDemo() {
  const [rows, setRows] = useState<ChainRow[]>([]);
  const [action, setAction] = useState("message.send");
  const [verdict, setVerdict] = useState<Verdict>({ state: "idle" });
  const [tamperedId, setTamperedId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  // seed a short genesis chain once
  useEffect(() => {
    (async () => {
      let acc: ChainRow[] = [];
      for (const a of ["auth.signup", "auth.login.success", "contact.request.send", "message.send"]) {
        acc = [...acc, await appendRow(acc, a, SAMPLE_META[a] ?? { refId: "seed" })];
      }
      setRows(acc);
    })();
  }, []);

  const append = async () => {
    if (busy) return;
    setBusy(true);
    try {
      const row = await appendRow(rows, action, SAMPLE_META[action] ?? {});
      setRows((r) => [...r, row]);
      setVerdict({ state: "idle" });
      setTamperedId(null);
    } finally {
      setBusy(false);
    }
  };

  const tamper = () => {
    if (rows.length < 2) return;
    const idx = Math.floor(rows.length / 2);
    const target = rows[idx];
    setRows((r) => r.map((x) => (x.id === target.id ? { ...x, metaText: '{"forged":"rewrite"}' } : x)));
    setTamperedId(target.id);
    setVerdict({ state: "idle" });
  };

  const verify = async () => {
    setVerdict({ state: "checking" });
    await new Promise((r) => setTimeout(r, 350)); // let the eye follow
    const res = await verifyChain(rows);
    setVerdict(res.ok ? { state: "ok", links: rows.length } : { state: "broken", at: res.brokenAt! });
  };

  return (
    <section id="audit" className="scroll-mt-24">
      <SectionHead index="02" kicker="append-only · SHA-256 linked" title="An audit trail you can't rewrite" />

      <div className="grid gap-6 lg:grid-cols-[380px_1fr]">
        {/* controls */}
        <Reveal>
          <div className="border border-line bg-panel/70">
            <div className="border-b border-line px-5 py-3 font-mono text-[11px] uppercase tracking-[0.2em] text-faint">chain console</div>
            <div className="space-y-4 px-5 py-5">
              <label className="block">
                <span className="font-mono text-[11px] uppercase tracking-wider text-faint">action</span>
                <select
                  value={action}
                  onChange={(e) => setAction(e.target.value)}
                  className="mt-1.5 w-full border border-line2 bg-deep px-3 py-2 font-mono text-[12.5px] text-ink outline-none focus:border-gale/60"
                >
                  {auditActions.map((a) => (
                    <option key={a} value={a} className="bg-deep">{a}</option>
                  ))}
                </select>
              </label>

              <div className="border border-line bg-deep/70 px-3.5 py-3">
                <p className="font-mono text-[10.5px] uppercase tracking-wider text-faint">meta (sanitised, content-free)</p>
                <pre className="mt-1.5 overflow-x-auto font-mono text-[12px] leading-relaxed text-galebright">
                  {JSON.stringify(SAMPLE_META[action] ?? {}, null, 1)}
                </pre>
              </div>

              <div className="grid gap-2">
                <button
                  onClick={append}
                  className="group flex items-center justify-center gap-2 border border-gale/50 bg-gale/12 px-4 py-2.5 font-mono text-[12.5px] font-semibold uppercase tracking-wider text-gale transition-all hover:bg-gale/20 active:translate-y-px"
                >
                  <IconLink size={14} /> append link
                </button>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    onClick={verify}
                    className="border border-line2 bg-deep px-3 py-2 font-mono text-[12px] uppercase tracking-wider text-mist transition-colors hover:border-gale/50 hover:text-gale"
                  >
                    verify chain
                  </button>
                  <button
                    onClick={tamper}
                    className="border border-line2 bg-deep px-3 py-2 font-mono text-[12px] uppercase tracking-wider text-mist transition-colors hover:border-ember/60 hover:text-ember"
                  >
                    tamper row
                  </button>
                </div>
              </div>

              <div className="border border-line bg-deep/70 px-3.5 py-3">
                <p className="font-mono text-[10.5px] uppercase tracking-wider text-faint">server-side guarantees</p>
                <ul className="mt-2 space-y-1.5 text-[12.5px] leading-snug text-mist">
                  <li>· <span className="font-mono text-ink">zephyr_app</span> holds INSERT + SELECT only</li>
                  <li>· trigger rejects UPDATE / DELETE outright</li>
                  <li>· <span className="font-mono text-ink">pg_advisory_xact_lock</span> serialises appends</li>
                  <li>· meta sanitiser drops anything contentful</li>
                </ul>
              </div>

              {verdict.state === "ok" && (
                <div className="tick-in flex items-center gap-2.5 border border-gale/50 bg-gale/10 px-3.5 py-3">
                  <IconCheck size={16} className="text-gale" />
                  <p className="font-mono text-[12px] text-gale">chain intact — {verdict.links} links recomputed from genesis</p>
                </div>
              )}
              {verdict.state === "broken" && (
                <div className="tick-in flex items-center gap-2.5 border border-ember/55 bg-ember/10 px-3.5 py-3">
                  <IconX size={16} className="text-ember" />
                  <p className="font-mono text-[12px] text-ember">forgery detected at row #{verdict.at} — hashes diverge</p>
                </div>
              )}
              {verdict.state === "checking" && (
                <p className="font-mono text-[12px] text-faint">recomputing SHA-256 link by link…</p>
              )}
            </div>
          </div>
        </Reveal>

        {/* chain visual */}
        <Reveal delay={120}>
          <div className="border border-line bg-panel/70">
            <div className="flex items-center justify-between border-b border-line px-5 py-3">
              <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">audit_logs · live replica</span>
              <Chip tone={tamperedId ? "ember" : "gale"}>{rows.length} rows</Chip>
            </div>

            <div className="relative max-h-[560px] space-y-0 overflow-y-auto px-5 py-5">
              {/* genesis */}
              <div className="mb-3 flex items-center gap-3">
                <span className="h-2.5 w-2.5 shrink-0 rounded-full border border-faint bg-transparent" />
                <span className="font-mono text-[11px] uppercase tracking-wider text-faint">genesis · prev = {GENESIS.slice(0, 18)}…</span>
                <span className="h-px flex-1 bg-line" />
              </div>

              {rows.map((r, i) => {
                const broken = verdict.state === "broken" && verdict.at === r.id;
                const isTampered = tamperedId === r.id;
                return (
                  <div key={r.id} className="relative pl-7">
                    {i < rows.length - 1 && <span className="absolute bottom-[-2px] left-[4.5px] top-[18px] w-px bg-line2" />}
                    <span className={`absolute left-0 top-[7px] h-2.5 w-2.5 rounded-full ${broken || isTampered ? "bg-ember" : "bg-gale"}`} />
                    <div
                      className={`tick-in mb-3 border px-4 py-3 transition-colors ${
                        broken ? "border-ember/70 bg-ember/8" : isTampered ? "border-ember/40 bg-ember/5" : "border-line bg-deep/70 hover:border-line2"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[12.5px] font-semibold text-ink">
                          <span className="text-faint">#{String(r.id).padStart(3, "0")}</span> {r.action}
                        </span>
                        <span className="font-mono text-[10.5px] text-faint">{r.createdAt}</span>
                      </div>
                      <div className="mt-2 grid gap-1 font-mono text-[11px] leading-relaxed sm:grid-cols-[70px_1fr]">
                        <span className="text-faint">meta</span>
                        <span className={isTampered ? "text-ember" : "text-mist"}>{r.metaText}</span>
                        <span className="text-faint">prev_hash</span>
                        <span className="mono-clip text-storm">{shortHash(r.prevHash, 16)}</span>
                        <span className="text-faint">row_hash</span>
                        <span className={`mono-clip ${broken ? "text-ember" : "text-galebright"}`}>
                          {shortHash(r.rowHash, 16)} {broken && "← does not recompute"}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
