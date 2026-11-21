import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight, KeyRound, ShieldCheck, Users } from "lucide-react";
import { Button } from "@auth360/identity-core-ui/components/button";
import { ThemeControls } from "@/components/theme-controls";
import { signupEnvironment } from "@/server/signup.functions";

export const Route = createFileRoute("/")({
  loader: () => signupEnvironment(),
  component: Landing,
});

function Landing() {
  const environment = Route.useLoaderData();
  return (
    <div className="min-h-screen">
      <header className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-6 py-6">
        <a href="/" className="flex items-center gap-3 font-bold" aria-label="Auth360 Home">
          <img src="/lock.png" alt="" width="32" height="32" />
          Auth360
        </a>
        <div className="flex items-center gap-3">
          <ThemeControls />
          <Button variant="outline" asChild>
            <a href="/auth/start?return_to=%2Ftenants">Log In</a>
          </Button>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-16 md:py-28">
        <div className="max-w-3xl">
          <p className="mb-6 text-sm font-semibold tracking-widest text-accent-strong uppercase">
            Identity Infrastructure
          </p>
          <h1 className="text-5xl leading-tight font-semibold tracking-tight md:text-7xl">
            One Place to Secure Your Applications.
          </h1>
          <p className="mt-6 max-w-2xl text-lg leading-relaxed text-muted-foreground">
            Manage identities, connect applications, and control access with Realm-local OAuth and
            OpenID Connect.
          </p>
          <div className="mt-9 flex flex-wrap gap-3">
            <Button size="lg" asChild>
              <a
                href={
                  environment.mode === "management"
                    ? "/register"
                    : "/auth/start?return_to=%2Fconsole"
                }
              >
                Get Started <ArrowRight />
              </a>
            </Button>
            <Button size="lg" variant="outline" asChild>
              <a href="/auth/start?return_to=%2Fconsole">Open Console</a>
            </Button>
          </div>
        </div>
        <div className="mt-20 grid gap-6 md:grid-cols-3">
          {[
            {
              title: "Isolated Realms",
              text: "Give every identity domain a clear boundary.",
              icon: ShieldCheck,
            },
            {
              title: "Application Connections",
              text: "Configure OAuth Clients, scopes, and trusted redirects.",
              icon: KeyRound,
            },
            {
              title: "Explicit Access",
              text: "Manage Users, Groups, and roles with clear authority.",
              icon: Users,
            },
          ].map(({ title, text, icon: Icon }) => (
            <section key={title} className="rounded-xl border bg-card p-6">
              <Icon className="mb-5 size-6 text-accent-strong" />
              <h2 className="text-lg font-semibold">{title}</h2>
              <p className="mt-2 leading-relaxed text-muted-foreground">{text}</p>
            </section>
          ))}
        </div>
      </main>
    </div>
  );
}
