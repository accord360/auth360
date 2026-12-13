import { Verification, UseCases } from "@auth360/ui-localization/verification";
import { AuthMark } from "@auth360/identity-core-ui/components/auth-mark";
import { msg } from "@auth360/ui-localization";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { motion } from "motion/react";
import { AnimatedContent } from "../features/motion";
import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight, Fingerprint, Users } from "lucide-react";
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
    <div className="a360-product-landing bg-background text-foreground">
      <header className="grid grid-cols-[1fr_auto] sm:flex">
        <a
          href="/"
          className="flex items-center gap-3 text-xl font-semibold"
          aria-label={msg("auth360Home")}
        >
          <AuthMark size={36} />
          Auth360
        </a>
        <nav className="contents" aria-label={msg("mainNavigation")}>
          <div className="col-span-2 row-start-2 flex items-center justify-end gap-3 sm:ml-auto">
            <LocaleControls />
            <PlatformAppearance />
          </div>
          <a href={destination} className="col-start-2 row-start-1 text-sm font-medium sm:ml-2">
            {signedIn ? msg("openConsole") : msg("signIn")} <span aria-hidden="true">↗</span>
          </a>
        </nav>
      </header>
      <main>
        <AnimatedContent className="a360-product-hero">
          <div>
            <div className="text-sm font-medium uppercase tracking-widest text-primary">
              {msg("auth360PlatformDescription")}
            </div>
            <h1>
              {msg("identityForEvery")}
              <br />
              <span>{msg("sideOfYourBusiness")}</span>
            </h1>
            <p>{msg("bringYourIdentityProductsTogetherStartWithCustomer")}</p>
            <motion.a
              whileHover={{ y: -2 }}
              whileTap={{ scale: 0.98 }}
              href={destination}
              className="mt-9 inline-flex items-center gap-3 rounded-lg bg-primary px-6 py-3 font-medium text-primary-foreground"
            >
              {signedIn ? msg("goToYourWorkspace") : msg("getStarted")}{" "}
              <ArrowRight size={18} aria-hidden="true" />
            </motion.a>
          </div>
          <Verification />
        </AnimatedContent>
        <section aria-labelledby="products-heading">
          <h2 id="products-heading" className="text-2xl font-semibold">
            {msg("onePlatformDistinctIdentityProducts")}
          </h2>
          <div className="mt-6 grid gap-5 md:grid-cols-2">
            <motion.article
              whileHover={{ y: -4 }}
              className="rounded-2xl border bg-card p-7 md:p-9"
            >
              <div className="flex items-center justify-between gap-3">
                <Fingerprint size={30} className="text-primary" aria-hidden="true" />
                <span className="rounded-full border px-3 py-1 text-xs">{msg("availableNow")}</span>
              </div>
              <h3 className="mt-8 text-2xl font-semibold">{msg("customerIdentity")}</h3>
              <p className="mt-4 leading-relaxed text-muted-foreground">
                {msg("giveYourApplicationsCustomerAccountsOrganizationsAndSecure")}
              </p>
              <a
                href={destination}
                className="mt-7 inline-flex items-center gap-2 font-medium text-primary"
              >
                {signedIn ? msg("openYourWorkspace") : msg("getStartedWithCustomerIdentity")}{" "}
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
                  {msg("comingSoon")}
                </span>
              </div>
              <h3 className="mt-8 text-2xl font-semibold">{msg("workforceIdentity")}</h3>
              <p className="mt-4 leading-relaxed text-muted-foreground">
                {msg("employeeIdentityAndAccessForYourOrganizationAlongside")}
              </p>
              <p className="mt-7 text-sm text-muted-foreground">
                {msg("notYetAvailableForDeployment")}
              </p>
            </motion.article>
          </div>
        </section>
        <UseCases platform />
      </main>
      <footer className="flex flex-wrap justify-between gap-3">
        <span>{msg("accord360Product")}</span>
        <span>{msg("customerIdentityWorkforceIdentityOnePlatform")}</span>
      </footer>
    </div>
  );
}
