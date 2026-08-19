import { Masthead } from "./components/Masthead";
import { NavRail } from "./components/NavRail";
import { FraudConsole } from "./components/FraudConsole";
import { ChainDemo } from "./components/ChainDemo";
import { RouteExplorer } from "./components/RouteExplorer";
import { SchemaBrowser } from "./components/SchemaBrowser";
import { SecurityGrid } from "./components/SecurityGrid";
import { Reveal, SectionHead, Chip, IconTerminal, IconCheck, IconWind } from "./components/shared";
import { fileTree } from "./data/blueprint";

const PIPELINE = [
  { step: "signup ×3", detail: "argon2id hash · token shown once · SHA-256 stored", tone: "text-gale" },
  { step: "login", detail: "bad creds fail closed · limiter headers asserted", tone: "text-gale" },
  { step: "request → accept", detail: "mutual contact + conversation provisioned", tone: "text-storm" },
  { step: "send message", detail: "plaintext sealed to body_enc · never echoed", tone: "text-flare" },
  { step: "receipt + long-poll", detail: "privacy clock starts · poll wakes on send", tone: "text-storm" },
  { step: "fraud storm → 423", detail: "burst + reports push risk to 90 · outbound paused", tone: "text-ember" },
  { step: "verify audit chain", detail: "every link recomputes from genesis · meta content-free", tone: "text-gale" },
];

function TestsSection() {
  return (
    <section id="tests" className="scroll-mt-24">
      <SectionHead index="06" kicker="vitest · no postgres required" title="Proven by an end-to-end run" />

      <Reveal>
        <div className="border border-line bg-panel/70">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
            <span className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-faint">
              <IconTerminal size={14} className="text-gale" /> tests/flow.test.js · the exact scenario
            </span>
            <Chip tone="gale">fastify.inject · fake repo seam</Chip>
          </div>
          <ol className="grid gap-px bg-line/60 md:grid-cols-2 xl:grid-cols-7">
            {PIPELINE.map((p, i) => (
              <li key={p.step} className="group bg-panel px-4 py-4 transition-colors hover:bg-panel2">
                <div className="flex items-center gap-2">
                  <span className={`font-mono text-[10.5px] ${p.tone}`}>{String(i + 1).padStart(2, "0")}</span>
                  <span className="h-px flex-1 bg-line group-hover:bg-line2" />
                  <IconCheck size={11} className="text-faint transition-colors group-hover:text-gale" />
                </div>
                <p className="mt-2 font-display text-[14px] font-semibold leading-tight text-ink">{p.step}</p>
                <p className="mt-1.5 font-mono text-[10.5px] leading-relaxed text-faint">{p.detail}</p>
              </li>
            ))}
          </ol>
          <div className="border-t border-line px-5 py-3.5">
            <p className="font-mono text-[12px] leading-relaxed text-mist">
              <span className="text-gale">$</span> npm test <span className="text-faint">— unit suite (crypto · chain · rules · media) +
              e2e flow boot the identical app on an in-memory repo. The Postgres adapter implements the same seam, so
              green here means the contract holds; Neon only changes the storage engine.</span>
            </p>
          </div>
        </div>
      </Reveal>

      {/* file tree */}
      <Reveal delay={100}>
        <div className="mt-6 grid gap-6 lg:grid-cols-[1.2fr_1fr]">
          <div className="border border-line bg-panel/70">
            <div className="border-b border-line px-5 py-3 font-mono text-[11px] uppercase tracking-[0.2em] text-faint">deliverable tree</div>
            <pre className="overflow-x-auto px-5 py-4 font-mono text-[12px] leading-[1.75] text-mist">
              {fileTree.map((line, i) => (
                <span key={i} className={i === 0 ? "block font-semibold text-galebright" : "block"}>
                  {line}
                </span>
              ))}
            </pre>
          </div>
          <div className="flex flex-col justify-between border border-line bg-panel/70">
            <div className="px-5 py-4">
              <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">colophon</p>
              <p className="mt-3 text-[14px] leading-relaxed text-mist">
                ZEPHYR server blueprint ZPH-SRV-001, rev 0.1. Built around one conviction: an anti-fraud system does
                not need to read your messages to stop fraud — it needs <span className="text-ink">counters, clocks,
                ciphertext hashes and an audit trail nobody can quietly edit</span>.
              </p>
              <p className="mt-3 text-[14px] leading-relaxed text-mist">
                Where that conviction is not yet fully kept — end-to-end encryption — the code says so out loud, and
                the roadmap is already named: <span className="font-mono text-flare">libsignal</span>.
              </p>
            </div>
            <div className="flex items-center justify-between border-t border-line px-5 py-3 font-mono text-[10.5px] uppercase tracking-[0.2em] text-faint">
              <span className="flex items-center gap-2"><IconWind size={13} className="text-gale" /> zephyr · move like air, leave no trace</span>
              <span>node 20 · fastify · neon</span>
            </div>
          </div>
        </div>
      </Reveal>
    </section>
  );
}

export default function App() {
  return (
    <div className="zephyr-bg min-h-screen">
      <Masthead />
      <div className="mx-auto max-w-7xl px-5 py-14 md:px-8 md:py-20">
        <div className="gap-10 xl:grid xl:grid-cols-[190px_1fr]">
          <NavRail />
          <main className="min-w-0 space-y-20 md:space-y-24">
            <FraudConsole />
            <ChainDemo />
            <RouteExplorer />
            <SchemaBrowser />
            <SecurityGrid />
            <TestsSection />
          </main>
        </div>
      </div>
      <footer className="border-t border-line py-6">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-5 font-mono text-[10.5px] uppercase tracking-[0.2em] text-faint md:px-8">
          <span>zph-srv-001 · privacy-sensitive · do not distribute</span>
          <span className="flex items-center gap-2">
            <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-gale" /> audit chain verified at render
          </span>
        </div>
      </footer>
    </div>
  );
}
