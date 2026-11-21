import { motion } from "motion/react";
import { AnimatedContent } from "../features/motion";
import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight, Fingerprint, ShieldCheck, Users } from "lucide-react";
import { PlatformAppearance } from "../features/appearance";

import { getLandingSession } from "../server/platform.functions";

export const Route = createFileRoute("/")({
  loader: () => getLandingSession(),
  component: Landing,
});

function Landing() {
  const { signedIn } = Route.useLoaderData();
  const destination = signedIn ? "/workspaces" : "/auth/start";
  return (
    <div className="min-h-full bg-background text-foreground">
      <header className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-6">
        <a
          href="/"
          className="flex items-center gap-3 text-xl font-semibold"
          aria-label="Auth360 home"
        >
          <ShieldCheck className="text-primary" size={30} aria-hidden="true" />
          Auth360
        </a>
        <nav className="flex items-center gap-5" aria-label="Main navigation">
          <PlatformAppearance />
          <a href={destination} className="text-sm font-medium">
            {signedIn ? "Open console" : "Sign in"} <span aria-hidden="true">↗</span>
          </a>
        </nav>
      </header>
      <main className="mx-auto max-w-6xl px-6 pb-16">
        <AnimatedContent className="max-w-3xl py-16 md:py-24">
          <p className="text-sm font-medium uppercase tracking-widest text-primary">
            The Auth360 platform
          </p>
          <h1 className="mt-6 text-5xl font-semibold leading-tight tracking-tight md:text-7xl">
            Identity for every
            <br />
            side of your business.
          </h1>
          <p className="mt-7 max-w-xl text-lg leading-relaxed text-muted-foreground">
            Bring your identity products together. Start with Customer Identity, manage your
            deployments, and collaborate with your team in one workspace.
          </p>
          <motion.a
            whileHover={{ y: -2 }}
            whileTap={{ scale: 0.98 }}
            href={destination}
            className="mt-9 inline-flex items-center gap-3 rounded-lg bg-primary px-6 py-3 font-medium text-primary-foreground"
          >
            {signedIn ? "Go to your workspace" : "Get started"}{" "}
            <ArrowRight size={18} aria-hidden="true" />
          </motion.a>
        </AnimatedContent>
        <section aria-labelledby="products-heading">
          <h2 id="products-heading" className="text-2xl font-semibold">
            One platform. Distinct identity products.
          </h2>
          <div className="mt-6 grid gap-5 md:grid-cols-2">
            <motion.article
              whileHover={{ y: -4 }}
              className="rounded-2xl border bg-card p-7 md:p-9"
            >
              <div className="flex items-center justify-between gap-3">
                <Fingerprint size={30} className="text-primary" aria-hidden="true" />
                <span className="rounded-full border px-3 py-1 text-xs">Available now</span>
              </div>
              <h3 className="mt-8 text-2xl font-semibold">Customer Identity</h3>
              <p className="mt-4 leading-relaxed text-muted-foreground">
                Give your applications customer accounts, organizations, and secure sign-in. Create
                and manage a Customer Identity server from your workspace.
              </p>
              <a
                href={destination}
                className="mt-7 inline-flex items-center gap-2 font-medium text-primary"
              >
                {signedIn ? "Open your workspace" : "Get started with Customer Identity"}{" "}
                <ArrowRight size={16} aria-hidden="true" />
              </a>
            </motion.article>
            <motion.article
              whileHover={{ y: -4 }}
              className="rounded-2xl border bg-card p-7 md:p-9"
            >
              <div className="flex items-center justify-between gap-3">
                <Users size={30} className="text-muted-foreground" aria-hidden="true" />
                <span className="rounded-full border px-3 py-1 text-xs text-muted-foreground">
                  Coming soon
                </span>
              </div>
              <h3 className="mt-8 text-2xl font-semibold">Workforce Identity</h3>
              <p className="mt-4 leading-relaxed text-muted-foreground">
                Employee identity and access for your organization, alongside your customer identity
                products on the same platform.
              </p>
              <p className="mt-7 text-sm text-muted-foreground">
                Not yet available for deployment.
              </p>
            </motion.article>
          </div>
        </section>
      </main>
      <footer className="mx-auto flex max-w-6xl flex-wrap justify-between gap-3 border-t px-6 py-6 text-sm text-muted-foreground">
        <span>Auth360</span>
        <span>Customer identity. Workforce identity. One platform.</span>
      </footer>
    </div>
  );
}
