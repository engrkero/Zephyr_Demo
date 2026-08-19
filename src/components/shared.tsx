import { useEffect, useRef, useState, type ReactNode } from "react";

/* ---- scroll reveal ------------------------------------------------------ */
export function Reveal({ children, className = "", delay = 0 }: { children: ReactNode; className?: string; delay?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(
      ([e]) => {
        if (e.isIntersecting) {
          setInView(true);
          io.disconnect();
        }
      },
      { threshold: 0.12 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return (
    <div ref={ref} className={`reveal ${inView ? "is-in" : ""} ${className}`} style={{ transitionDelay: `${delay}ms` }}>
      {children}
    </div>
  );
}

/* ---- section heading ----------------------------------------------------- */
export function SectionHead({ index, title, kicker }: { index: string; title: string; kicker: string }) {
  return (
    <Reveal className="mb-8 md:mb-10">
      <div className="flex items-baseline gap-4">
        <span className="font-mono text-sm font-semibold text-gale">{index}</span>
        <div className="h-px flex-1 bg-gradient-to-r from-line2 to-transparent" />
        <span className="font-mono text-[11px] uppercase tracking-[0.22em] text-faint">{kicker}</span>
      </div>
      <h2 className="mt-3 font-display text-3xl font-700 tracking-tight text-ink md:text-[2.6rem] md:leading-[1.05]" style={{ fontWeight: 700 }}>
        {title}
      </h2>
    </Reveal>
  );
}

/* ---- small bits ------------------------------------------------------------ */
export function Chip({ children, tone = "mist" }: { children: ReactNode; tone?: "gale" | "flare" | "ember" | "storm" | "mist" }) {
  const tones: Record<string, string> = {
    gale: "text-gale border-gale/35 bg-gale/8",
    flare: "text-flare border-flare/35 bg-flare/8",
    ember: "text-ember border-ember/35 bg-ember/8",
    storm: "text-storm border-storm/35 bg-storm/8",
    mist: "text-mist border-line2 bg-panel",
  };
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-sm border px-2 py-0.5 font-mono text-[10.5px] uppercase tracking-wider ${tones[tone]}`}>
      {children}
    </span>
  );
}

export function MethodTag({ m }: { m: string }) {
  const map: Record<string, string> = {
    GET: "text-gale border-gale/40",
    POST: "text-flare border-flare/40",
    PATCH: "text-storm border-storm/40",
    DELETE: "text-ember border-ember/40",
  };
  return <span className={`inline-block w-16 shrink-0 border px-1.5 py-0.5 text-center font-mono text-[10.5px] font-semibold ${map[m] ?? "text-mist border-line2"}`}>{m}</span>;
}

/* ---- inline SVG icon set (stroke, 1.5px) ----------------------------------- */
const base = "inline-block shrink-0";
type P = { size?: number; className?: string };

export const IconWind = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
    <path d="M3 8h9a2.5 2.5 0 1 0-2.4-3.2" /><path d="M3 12h14a2.6 2.6 0 1 1-2.5 3.4" /><path d="M3 16h7a2.2 2.2 0 1 1-2.1 2.9" />
  </svg>
);
export const IconLock = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
    <rect x="4.5" y="10.5" width="15" height="10" rx="1.5" /><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" /><circle cx="12" cy="15.5" r="1.4" fill="currentColor" stroke="none" />
  </svg>
);
export const IconLink = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
    <path d="M9.5 14.5 14.5 9.5" /><path d="M11 6.8 13 4.9a3.8 3.8 0 0 1 5.4 5.4l-2 1.9" /><path d="M13 17.2l-2 1.9a3.8 3.8 0 0 1-5.4-5.4l2-1.9" />
  </svg>
);
export const IconShield = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
    <path d="M12 3 5 5.8v5.4c0 4.4 3 7.9 7 9.8 4-1.9 7-5.4 7-9.8V5.8L12 3Z" /><path d="m9 11.6 2.1 2.1L15.3 9.5" />
  </svg>
);
export const IconDb = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
    <ellipse cx="12" cy="5.5" rx="7" ry="2.8" /><path d="M5 5.5v13c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-13" /><path d="M5 12c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8" />
  </svg>
);
export const IconBolt = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round">
    <path d="M13 2 4.5 13.5H11L10 22l8.5-11.5H12L13 2Z" />
  </svg>
);
export const IconEyeOff = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
    <path d="M4 4l16 16" /><path d="M9.9 5.2A9.8 9.8 0 0 1 12 5c4.5 0 8.2 2.8 10 7-.6 1.4-1.5 2.7-2.6 3.7M6.1 6.7C4.6 7.7 3.3 9.2 2 12c1.8 4.2 5.5 7 10 7 1.6 0 3.1-.3 4.4-.9" />
    <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
  </svg>
);
export const IconTerminal = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
    <rect x="3" y="4.5" width="18" height="15" rx="1.5" /><path d="m7 9.5 3 2.7-3 2.7" /><path d="M12.5 15.5H17" />
  </svg>
);
export const IconCheck = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="m5 12.5 4.5 4.5L19 7.5" />
  </svg>
);
export const IconX = ({ size = 16, className = "" }: P) => (
  <svg className={`${base} ${className}`} width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
    <path d="M6 6l12 12M18 6 6 18" />
  </svg>
);
