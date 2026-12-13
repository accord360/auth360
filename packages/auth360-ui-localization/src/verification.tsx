import { useHeroSequence } from "@accord360/ui";
import {
  UserRound,
  Fingerprint,
  ShieldCheck,
  Building2,
  KeyRound,
  MailCheck,
  Server,
  Users,
  AppWindow,
} from "lucide-react";
import { msg } from "./index";

export function Verification() {
  const scene = useHeroSequence();
  return (
    <div className="a360-product-art" aria-hidden="true">
      <svg ref={scene} viewBox="0 0 320 320" fill="none" stroke="currentColor" strokeWidth="2">
        {["M60 104 Q60 220 160 220", "M160 220 Q260 220 260 104", "M260 104 Q160 0 60 104"].map(
          (d, i) => (
            <g key={d}>
              <path d={d} opacity=".22" />
              <g data-flight={`${i * 1.25 + 0.25} 1.15`}>
                <path d={d} />
                <circle data-packet="" r="6" fill="var(--a360-secondary)" stroke="var(--surface)" />
              </g>
            </g>
          ),
        )}
        {([UserRound, Fingerprint, ShieldCheck] as const).map((Icon, i) => (
          <g key={i} transform={`translate(${60 + i * 100} ${i === 1 ? 220 : 104})`}>
            <g data-beat={i * 1.25}>
              <circle r="40" fill="var(--surface)" stroke="var(--border)" />
              <Icon x="-22" y="-22" size={44} strokeWidth={1.6} />
            </g>
            <g transform="translate(30 26)">
              <g data-beat={i * 1.25 + 0.95}>
                <circle r="13" fill="var(--a360-secondary)" stroke="var(--surface)" />
                <path d="M-6 0l4 4 8-9" stroke="var(--surface)" strokeLinecap="round" />
              </g>
            </g>
          </g>
        ))}
      </svg>
    </div>
  );
}

export function UseCases({ platform = false }: { platform?: boolean }) {
  const cases = platform
    ? ([
        [Users, "teamAccess", "teamAccessDetail"],
        [Server, "managedDeployment", "managedDeploymentDetail"],
        [KeyRound, "adminHandoff", "adminHandoffDetail"],
      ] as const)
    : ([
        [AppWindow, "connectApps", "connectAppsDetail"],
        [Building2, "businessAccounts", "businessAccountsDetail"],
        [MailCheck, "accountRecovery", "accountRecoveryDetail"],
      ] as const);
  return (
    <section className="mt-12">
      <h2 className="text-2xl font-semibold">
        {msg(platform ? "workspaceExamples" : "customerExamples")}
      </h2>
      <div className="mt-6 grid gap-5 md:grid-cols-3">
        {cases.map(([Icon, title, detail]) => (
          <article key={title}>
            <Icon className="text-primary" aria-hidden="true" />
            <h3 className="mt-5 text-xl font-semibold">{msg(title)}</h3>
            <p className="mt-3 leading-relaxed text-muted-foreground">{msg(detail)}</p>
          </article>
        ))}
      </div>
    </section>
  );
}
