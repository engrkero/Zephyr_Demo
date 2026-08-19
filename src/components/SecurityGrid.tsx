import { hardConstraints } from "../data/blueprint";
import { Reveal, SectionHead, Chip, IconShield, IconEyeOff } from "./shared";

function Panel({ title, chip, children, className = "" }: { title: string; chip?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <div className={`flex flex-col border border-line bg-panel/70 ${className}`}>
      <div className="flex items-center justify-between gap-2 border-b border-line px-4 py-2.5">
        <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-faint">{title}</span>
        {chip}
      </div>
      <div className="flex-1 px-4 py-4">{children}</div>
    </div>
  );
}

export function SecurityGrid() {
  return (
    <section id="security" className="scroll-mt-24">
      <SectionHead index="05" kicker="defense in depth · least privilege" title="Security posture" />

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-12">
        {/* argon2id — tall */}
        <Reveal className="xl:col-span-4">
          <Panel title="password kdf" chip={<Chip tone="flare">argon2id</Chip>} className="h-full">
            <div className="grid grid-cols-3 gap-px bg-line">
              {[
                ["memory", "64 MiB", "65536 KiB — GPU-hostile"],
                ["time", "t = 3", "three passes"],
                ["lanes", "p = 1", "single thread"],
              ].map(([k, v, n]) => (
                <div key={k} className="bg-deep px-3 py-3">
                  <p className="font-mono text-[10px] uppercase tracking-wider text-faint">{k}</p>
                  <p className="mt-1 font-display text-xl font-bold text-flare">{v}</p>
                  <p className="mt-0.5 font-mono text-[10px] leading-snug text-faint">{n}</p>
                </div>
              ))}
            </div>
            <p className="mt-4 text-[13px] leading-relaxed text-mist">
              PHC strings live in <code className="font-mono text-ink">users.password_hash</code> and exactly nowhere
              else. Failed logins still run a full verify so response timing never reveals whether a handle exists.
            </p>
          </Panel>
        </Reveal>

        {/* session lifecycle — wide */}
        <Reveal className="md:col-span-2 xl:col-span-8" delay={60}>
          <Panel title="session lifecycle" chip={<Chip tone="gale">32-byte tokens</Chip>} className="h-full">
            <div className="space-y-5">
              <div>
                <div className="mb-1.5 flex justify-between font-mono text-[11px]">
                  <span className="text-mist">idle expiry — <span className="text-gale">7 days</span> since last_seen_at</span>
                  <span className="text-faint">sliding</span>
                </div>
                <div className="h-2 bg-deep">
                  <div className="h-full w-[23%] bg-gale/70" />
                </div>
              </div>
              <div>
                <div className="mb-1.5 flex justify-between font-mono text-[11px]">
                  <span className="text-mist">absolute expiry — <span className="text-flare">30 days</span> from issuance</span>
                  <span className="text-faint">hard stop</span>
                </div>
                <div className="h-2 bg-deep">
                  <div className="h-full w-full bg-gradient-to-r from-flare/70 to-flare/25" />
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-3">
                {[
                  ["issued", "crypto.randomBytes(32) → base64url, shown once"],
                  ["stored", "SHA-256(token) only — table can't mint sessions"],
                  ["revoked", "logout, device revoke, revoke-all keep current"],
                ].map(([k, v]) => (
                  <div key={k} className="border border-line bg-deep/70 px-3 py-2.5">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-gale">{k}</p>
                    <p className="mt-1 text-[12px] leading-snug text-mist">{v}</p>
                  </div>
                ))}
              </div>
            </div>
          </Panel>
        </Reveal>

        {/* AES-GCM anatomy — wide */}
        <Reveal className="md:col-span-2 xl:col-span-7" delay={40}>
          <Panel title="message sealing · AES-256-GCM" chip={<Chip tone="gale">key_v rotation</Chip>} className="h-full">
            <div className="flex flex-wrap items-stretch gap-1 font-mono text-[11.5px]">
              <div className="flex flex-col justify-between border border-gale/50 bg-gale/10 px-3 py-2">
                <span className="text-galebright">body_enc</span><span className="text-[9.5px] text-faint">ciphertext ‖ 16B tag</span>
              </div>
              <div className="flex flex-col justify-between border border-storm/50 bg-storm/10 px-3 py-2">
                <span className="text-storm">body_iv</span><span className="text-[9.5px] text-faint">12B random nonce</span>
              </div>
              <div className="flex flex-col justify-between border border-flare/50 bg-flare/10 px-3 py-2">
                <span className="text-flare">key_v</span><span className="text-[9.5px] text-faint">FIELD_KEY version</span>
              </div>
              <div className="flex flex-col justify-between border border-line2 bg-deep px-3 py-2">
                <span className="text-mist">body_hash</span><span className="text-[9.5px] text-faint">SHA-256(ciphertext)</span>
              </div>
            </div>
            <div className="mt-4 flex items-start gap-2.5 border border-ember/40 bg-ember/6 px-3.5 py-3">
              <IconEyeOff size={15} className="mt-0.5 shrink-0 text-ember" />
              <p className="text-[12.5px] leading-relaxed text-mist">
                <span className="font-semibold text-ember">Honest note:</span> this is at-rest encryption under a
                server-held key — <span className="text-ink">E2EE is not implemented yet</span>. The roadmap is a
                libsignal double-ratchet where only devices hold keys. Until then the codebase enforces the next-best
                invariant: <span className="text-ink">no decrypt primitive exists anywhere</span>.
              </p>
            </div>
          </Panel>
        </Reveal>

        {/* rate limits */}
        <Reveal className="xl:col-span-5" delay={80}>
          <Panel title="rate limits · @fastify/rate-limit" className="h-full">
            <table className="w-full font-mono text-[12px]">
              <tbody>
                {[
                  ["POST /auth/signup", "5 / 10 min", "flare"],
                  ["POST /auth/login", "5 / 5 min", "flare"],
                  ["POST …/messages", "60 / min", "flare"],
                  ["POST /reports", "10 / 5 min", "mist"],
                  ["global default", "300 / min", "mist"],
                ].map(([route, limit, tone]) => (
                  <tr key={route} className="border-b border-line/60 last:border-b-0">
                    <td className="py-2 pr-2 text-mist">{route}</td>
                    <td className={`py-2 text-right font-semibold ${tone === "flare" ? "text-flare" : "text-mist"}`}>{limit}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="mt-3 text-[12px] leading-relaxed text-faint">
              Send limits bucket by SHA-256 of the bearer header — per-user without the token ever touching a log line.
            </p>
          </Panel>
        </Reveal>

        {/* HSTS + headers strip */}
        <Reveal className="md:col-span-2 xl:col-span-12" delay={60}>
          <div className="border border-line bg-panel/70 px-4 py-3.5">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <span className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-faint">
                <IconShield size={14} className="text-gale" /> every response
              </span>
              <code className="mono-clip overflow-x-auto whitespace-nowrap font-mono text-[12px] text-galebright">
                Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
              </code>
              <span className="text-line2">·</span>
              {["nosniff", "DENY framing", "no-referrer", "camera/mic/geo off", "CORP same-origin"].map((h) => (
                <span key={h} className="border border-line2 bg-deep px-2 py-0.5 font-mono text-[10.5px] text-mist">{h}</span>
              ))}
            </div>
          </div>
        </Reveal>
      </div>

      {/* hard constraints */}
      <Reveal delay={80}>
        <div className="mt-8 border border-line bg-deep/60">
          <div className="flex items-center justify-between border-b border-line px-5 py-3">
            <span className="font-mono text-[11px] uppercase tracking-[0.2em] text-ember">hard constraints — non-negotiable</span>
            <span className="font-mono text-[11px] text-faint">enforced in code review + tests</span>
          </div>
          <ol className="grid gap-x-10 md:grid-cols-2">
            {hardConstraints.map((c, i) => (
              <li key={i} className="flex gap-3.5 border-b border-line/50 px-5 py-3.5 md:[&:nth-last-child(-n+1)]:border-b-0 border-line/50">
                <span className="font-display text-lg font-bold text-ember/80">{String(i + 1).padStart(2, "0")}</span>
                <span className="text-[13.5px] leading-relaxed text-mist">{c}</span>
              </li>
            ))}
          </ol>
        </div>
      </Reveal>
    </section>
  );
}
