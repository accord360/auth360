import { publicPath } from "../lib/base-path";
import { createFileRoute } from "@tanstack/react-router";
import { ShieldCheck, ArrowRight } from "lucide-react";
export const Route = createFileRoute("/")({
  component: () => (
    <main className="min-h-screen bg-background px-6 py-20">
      <section className="mx-auto max-w-3xl">
        <ShieldCheck size={36} className="text-primary mb-8" />
        <p className="text-primary font-medium mb-3">CUSTOMER IDENTITY</p>
        <h1 className="text-5xl font-semibold leading-tight">
          One place for identity.
          <br />
          Your infrastructure.
        </h1>
        <p className="text-muted-foreground text-lg mt-6 max-w-xl">
          Manage your identity directories, applications and customer access from an independent
          identity service.
        </p>
        <a
          href={publicPath("/admin/login")}
          className="mt-10 inline-flex items-center gap-3 rounded-lg bg-primary text-primary-foreground px-6 py-3"
        >
          Administrator sign in <ArrowRight size={18} />
        </a>
        <p className="text-muted-foreground mt-12">
          Signing in to an application? Follow its sign-in link to your identity directory.
        </p>
      </section>
    </main>
  ),
});
