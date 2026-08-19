import { useEffect, useState } from "react";

const SECTIONS = [
  { id: "fraud", index: "01", label: "fraud engine" },
  { id: "audit", index: "02", label: "audit chain" },
  { id: "api", index: "03", label: "api surface" },
  { id: "schema", index: "04", label: "data model" },
  { id: "security", index: "05", label: "security" },
  { id: "tests", index: "06", label: "delivery" },
];

export function NavRail() {
  const [active, setActive] = useState("fraud");

  useEffect(() => {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) setActive(e.target.id);
        }
      },
      { rootMargin: "-30% 0px -55% 0px" },
    );
    SECTIONS.forEach((s) => {
      const el = document.getElementById(s.id);
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, []);

  return (
    <nav className="sticky top-24 hidden self-start xl:block">
      <p className="mb-3 font-mono text-[10px] uppercase tracking-[0.25em] text-faint">contents</p>
      <ul className="space-y-1">
        {SECTIONS.map((s) => {
          const isActive = active === s.id;
          return (
            <li key={s.id}>
              <a
                href={`#${s.id}`}
                className={`group flex items-center gap-3 border-l-2 py-1.5 pl-3.5 font-mono text-[12px] transition-all ${
                  isActive ? "border-gale text-galebright" : "border-line text-faint hover:border-line2 hover:text-mist"
                }`}
              >
                <span className={`text-[10px] ${isActive ? "text-gale" : "text-line2"}`}>{s.index}</span>
                {s.label}
                {isActive && <span className="h-1 w-1 rounded-full bg-gale" />}
              </a>
            </li>
          );
        })}
      </ul>
      <div className="mt-8 border border-line bg-panel/60 px-3.5 py-3">
        <p className="font-mono text-[10px] uppercase tracking-[0.2em] text-faint">quick start</p>
        <pre className="mt-2 overflow-x-auto font-mono text-[11px] leading-relaxed text-mist">{`cd apps/server
psql $DB -f src/db/schema.sql
npm i && npm test
npm run dev`}</pre>
      </div>
    </nav>
  );
}
