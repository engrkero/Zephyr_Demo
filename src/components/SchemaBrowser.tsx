import { useState } from "react";
import { tables, type Column } from "../data/blueprint";
import { Reveal, SectionHead, Chip, IconDb } from "./shared";

function FlagBadge({ flag }: { flag?: Column["flag"] }) {
  if (!flag) return null;
  if (flag === "ciphertext") return <span className="font-mono text-[9.5px] uppercase tracking-wider text-gale">enc</span>;
  if (flag === "hash") return <span className="font-mono text-[9.5px] uppercase tracking-wider text-storm">sha-256</span>;
  if (flag === "purged") return <span className="font-mono text-[9.5px] uppercase tracking-wider text-flare">≤24h</span>;
  if (flag === "append") return <span className="font-mono text-[9.5px] uppercase tracking-wider text-ember">chain</span>;
  return null;
}

export function SchemaBrowser() {
  const [selected, setSelected] = useState("audit_logs");
  const table = tables.find((t) => t.name === selected)!;

  return (
    <section id="schema" className="scroll-mt-24">
      <SectionHead index="04" kicker="schema.sql · 16 tables · pgcrypto" title="Data model, ciphertext-first" />

      <div className="grid gap-6 lg:grid-cols-[300px_1fr]">
        {/* table index */}
        <Reveal>
          <div className="border border-line bg-panel/70 lg:sticky lg:top-24">
            <div className="flex items-center gap-2 border-b border-line px-4 py-3">
              <IconDb size={14} className="text-gale" />
              <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">tables</span>
            </div>
            <ul className="max-h-[520px] overflow-y-auto py-1.5">
              {tables.map((t) => (
                <li key={t.name}>
                  <button
                    onClick={() => setSelected(t.name)}
                    className={`flex w-full items-center justify-between gap-2 px-4 py-2 text-left font-mono text-[12.5px] transition-colors ${
                      selected === t.name ? "bg-gale/10 text-galebright" : "text-mist hover:bg-panel2 hover:text-ink"
                    }`}
                  >
                    <span className="truncate">{t.name}</span>
                    {t.badge === "APPEND-ONLY" && <span className="shrink-0 text-[9px] uppercase text-ember">a-o</span>}
                    {t.badge === "CIPHERTEXT-ONLY" && <span className="shrink-0 text-[9px] uppercase text-gale">enc</span>}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </Reveal>

        {/* detail */}
        <Reveal delay={100}>
          <div key={table.name} className="tick-in border border-line bg-panel/70">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
              <div>
                <h3 className="font-mono text-lg font-semibold text-ink">{table.name}</h3>
                <p className="mt-1 max-w-xl text-[13.5px] leading-relaxed text-mist">{table.purpose}</p>
              </div>
              {table.badge === "APPEND-ONLY" && <Chip tone="ember">append-only · INSERT+SELECT grants</Chip>}
              {table.badge === "CIPHERTEXT-ONLY" && <Chip tone="gale">no plaintext column exists</Chip>}
              {table.badge === "SUPPORTING" && <Chip tone="mist">supporting table</Chip>}
            </div>

            <table className="w-full text-left">
              <thead>
                <tr className="border-b border-line font-mono text-[10.5px] uppercase tracking-[0.18em] text-faint">
                  <th className="px-5 py-2.5 font-medium">column</th>
                  <th className="px-3 py-2.5 font-medium">type</th>
                  <th className="px-5 py-2.5 font-medium">note</th>
                </tr>
              </thead>
              <tbody>
                {table.columns.map((c) => (
                  <tr key={c.name} className="route-row border-b border-line/60 align-top last:border-b-0">
                    <td className="px-5 py-2.5">
                      <span className="flex items-center gap-2 font-mono text-[12.5px] text-ink">
                        {c.name} <FlagBadge flag={c.flag} />
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[12px] text-storm">{c.type}</td>
                    <td className="px-5 py-2.5 text-[12.5px] leading-relaxed text-mist">{c.note ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            {table.name === "audit_logs" && (
              <div className="border-t border-line bg-deep/70 px-5 py-4">
                <p className="mb-2 font-mono text-[10.5px] uppercase tracking-[0.2em] text-faint">chain trigger (plpgsql, abridged)</p>
                <pre className="overflow-x-auto font-mono text-[12px] leading-relaxed text-galebright">{`NEW.prev_hash := COALESCE(last.row_hash, x'00…00');
NEW.row_hash  := sha256(NEW.prev_hash || action || meta::text || created_at::text);
-- BEFORE UPDATE OR DELETE → RAISE EXCEPTION 'append-only'`}</pre>
              </div>
            )}
            {table.name === "messages" && (
              <div className="border-t border-line bg-deep/70 px-5 py-4">
                <p className="mb-2 font-mono text-[10.5px] uppercase tracking-[0.2em] text-faint">privacy purge + backup exclusion</p>
                <pre className="overflow-x-auto font-mono text-[12px] leading-relaxed text-galebright">{`-- hourly sweep wipes privacy rows ≤24h after delivery
-- publication row filter keeps them out of logical backups:
ALTER PUBLICATION zephyr_backup ADD TABLE messages WHERE (privacy_mode = false);`}</pre>
              </div>
            )}
          </div>
        </Reveal>
      </div>
    </section>
  );
}
