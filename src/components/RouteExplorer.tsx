import { useState } from "react";
import { routeGroups } from "../data/blueprint";
import { Reveal, SectionHead, MethodTag, Chip, IconLock } from "./shared";

export function RouteExplorer() {
  const [open, setOpen] = useState<string | null>("POST /v1/auth/signup");

  return (
    <section id="api" className="scroll-mt-24">
      <SectionHead index="03" kicker="34 endpoints · /v1 · bearer auth" title="The API surface" />

      <div className="space-y-8">
        {routeGroups.map((group, gi) => (
          <Reveal key={group.id} delay={gi * 60}>
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="font-display text-xl font-semibold text-ink">{group.title}</h3>
              <p className="max-w-xl font-mono text-[11px] leading-relaxed text-faint">{group.note}</p>
            </div>

            <div className="border border-line bg-panel/70">
              {group.routes.map((r) => {
                const key = `${r.method} ${r.path}`;
                const isOpen = open === key;
                return (
                  <div key={key} className="border-b border-line/70 last:border-b-0">
                    <button
                      onClick={() => setOpen(isOpen ? null : key)}
                      className={`route-row flex w-full items-center gap-3 px-4 py-3 text-left ${isOpen ? "bg-gale/5" : ""}`}
                    >
                      <MethodTag m={r.method} />
                      <code className="mono-clip min-w-0 flex-1 truncate font-mono text-[13px] text-ink">{r.path}</code>
                      {r.auth !== false && <IconLock size={13} className="shrink-0 text-faint" />}
                      {r.rate && <Chip tone="flare">{r.rate}</Chip>}
                      <span className={`shrink-0 font-mono text-[11px] text-faint transition-transform ${isOpen ? "rotate-90 text-gale" : ""}`}>›</span>
                    </button>

                    {isOpen && (
                      <div className="tick-in border-t border-line/70 bg-deep/70 px-4 py-4">
                        <p className="max-w-2xl text-[13.5px] leading-relaxed text-mist">{r.desc}</p>
                        {r.example && (
                          <div className="mt-3 grid gap-3 lg:grid-cols-2">
                            {r.example.req && (
                              <div>
                                <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-faint">request</p>
                                <pre className="overflow-x-auto border border-line bg-abyss px-3.5 py-3 font-mono text-[12px] leading-relaxed text-galebright">{r.example.req}</pre>
                              </div>
                            )}
                            <div>
                              <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-faint">response</p>
                              <pre className="overflow-x-auto border border-line bg-abyss px-3.5 py-3 font-mono text-[12px] leading-relaxed text-storm">{r.example.res}</pre>
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </Reveal>
        ))}
      </div>
    </section>
  );
}
