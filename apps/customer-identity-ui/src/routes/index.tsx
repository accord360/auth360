import { Verification, UseCases } from "@auth360/ui-localization/verification";
import { PublicAppearance } from "@auth360/identity-core-ui/components/appearance-controls";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { AuthMark } from "@auth360/identity-core-ui/components/auth-mark";
import { msg } from "@auth360/ui-localization";
import { publicPath } from "../lib/base-path";
import { createFileRoute } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
export const Route = createFileRoute("/")({
  component: () => (
    <div className="a360-product-landing bg-background text-foreground">
      <header className="auth-header">
        <a href={publicPath("/")} className="flex items-center gap-3 text-xl font-semibold">
          <AuthMark src={publicPath("/favicon.svg")} />
          <span>
            Auth360<small>{msg("accord360Product")}</small>
          </span>
        </a>
        <nav className="contents" aria-label={msg("mainNavigation")}>
          <PublicAppearance
            action={publicPath("/appearance")}
            language={<LocaleControls action={publicPath("/locale")} returnTo={publicPath("/")} />}
            accountAction={
              <a href={publicPath("/admin/login")} aria-label={msg("inlineAdministratorSignIn")}>
                {msg("signIn")}
              </a>
            }
          />
        </nav>
      </header>
      <main>
        <section className="a360-product-hero">
          <div>
            <div className="text-sm font-medium uppercase tracking-widest text-primary">
              {msg("customerIdentityEyebrow")}
            </div>
            <h1>
              {msg("onePlaceForIdentity")}
              <br />
              <span>{msg("yourInfrastructure")}</span>
            </h1>
            <p>{msg("manageYourIdentityDirectoriesApplicationsAndCustomerAccess")}</p>
            <a href={publicPath("/admin/login")} className="bg-primary text-primary-foreground">
              {msg("inlineAdministratorSignIn")}
              <ArrowRight size={18} aria-hidden="true" />
            </a>
          </div>
          <Verification />
        </section>
        <article>
          <p>{msg("signingInToApplicationFollowItsSignIn")}</p>
        </article>
        <UseCases />
      </main>
      <footer>{msg("accord360Product")}</footer>
    </div>
  ),
});
