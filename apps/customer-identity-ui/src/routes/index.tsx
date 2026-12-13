import { msg } from "@auth360/ui-localization";
import { publicPath } from "../lib/base-path";
import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
export const Route = createFileRoute("/")({
  component: () => (
    <main className="min-h-screen bg-background px-6 py-20">
      <section className="mx-auto max-w-3xl">
        <div className="mb-6 flex items-center gap-3 text-sm text-muted-foreground">
          <img
            src={publicPath("/favicon.svg")}
            alt=""
            width="36"
            height="36"
            className="shrink-0 rounded-lg"
          />
          {msg("accord360Product")}
        </div>
        <p className="text-primary font-medium mb-3">{msg("customerIdentityEyebrow")}</p>
        <h1 className="text-5xl font-semibold leading-tight">
          {msg("onePlaceForIdentity")}
          <br />
          {msg("yourInfrastructure")}
        </h1>
        <p className="text-muted-foreground text-lg mt-6 max-w-xl">
          {msg("manageYourIdentityDirectoriesApplicationsAndCustomerAccess")}
        </p>
        <a
          href={publicPath("/admin/login")}
          className="mt-10 inline-flex items-center gap-3 rounded-lg bg-primary text-primary-foreground px-6 py-3"
        >
          {msg("inlineAdministratorSignIn")}
          <ArrowRight size={18} />
        </a>
        <p className="text-muted-foreground mt-12">
          {msg("signingInToApplicationFollowItsSignIn")}
        </p>
      </section>
    </main>
  ),
});
