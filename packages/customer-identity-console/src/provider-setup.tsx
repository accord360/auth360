import type { ReactNode } from "react";
import { ArrowUpRight } from "lucide-react";
import { Panel, CopyValue } from "@auth360/identity-console-ui";
import type { Page, Json, Action } from "./models";

/** Provider-specific registration prerequisites; no credentials enter this component. */
export function ProviderRegistrationHelp({ kind }: { kind: unknown }) {
  return (
    <aside className="form-guidance" aria-label="Provider registration instructions">
      <h3>Before you start</h3>
      {kind === "google" ? (
        <>
          <p>
            Create a Web application OAuth client in Google Auth Platform and configure its consent
            screen and test users as needed. Copy its client ID here; keep its client secret for the
            next step.
          </p>
          <p>
            Issuer URL: <code>https://accounts.google.com</code>
          </p>
          <a
            href="https://developers.google.com/identity/openid-connect/openid-connect"
            target="_blank"
            rel="noreferrer"
          >
            Google setup documentation ↗
          </a>
        </>
      ) : kind === "microsoft" ? (
        <>
          <p>
            Register an application in Microsoft Entra ID with a Web redirect platform. Copy the
            Application (client) ID and create a client secret. Use the secret Value, not its ID, in
            the next step.
          </p>
          <p>
            Issuer URL: <code>https://login.microsoftonline.com/&#123;tenant-UUID&#125;/v2.0</code>.
            This integration requires your specific tenant UUID; common and organizations issuers
            are not supported.
          </p>
          <a
            href="https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app"
            target="_blank"
            rel="noreferrer"
          >
            Microsoft registration documentation ↗
          </a>
        </>
      ) : (
        <>
          <p>
            Register a confidential web client with your OpenID Connect provider. Obtain its client
            ID, client secret and exact discovery issuer. The issuer must match the provider's
            discovery metadata and be reachable by this service.
          </p>
          <p>
            Use the issuer URL, not the authorization endpoint or the full .well-known discovery
            URL.
          </p>
        </>
      )}
      <p>
        After registration, this console will show your exact callback URL and a secure
        client-secret form. Register that callback with the upstream provider, then enable and test
        sign-in. New providers start disabled.
      </p>
    </aside>
  );
}

export function ProviderSetup({
  page,
  object,
  actions,
  actionControl,
  customerBase,
}: {
  page: Page;
  object: Record<string, Json>;
  actions: Action[];
  actionControl: (action: Action) => ReactNode;
  customerBase: string;
}) {
  const secret = actions.find((action) => action.id === "provider_secret");
  const configure = actions.find((action) => action.id === "provider_update");
  return (
    <Panel
      title="Finish provider setup"
      description="Register the callback, save the client secret, then enable and test customer sign-in."
    >
      <ol className="auth-test-steps">
        <li>
          <h3>Register the callback URL</h3>
          <p>
            In your provider's web application settings, add this exact URL to the allowed redirect
            URIs. It is the callback for this console's hosted customer login.
          </p>
          {page.providerCallbackUrl ? (
            <div className="provider-callback">
              <code>{page.providerCallbackUrl}</code>
              <CopyValue value={page.providerCallbackUrl} />
            </div>
          ) : (
            <p>Callback URL unavailable. Check the deployment's public UI origin configuration.</p>
          )}
          <p>
            The deployment's API hosted UI origin must match this public UI origin. A different
            hostname, port or path will cause redirect mismatch errors.
          </p>
        </li>
        <li>
          <h3>Add the client secret</h3>
          <p>
            <strong>
              {object.has_secret ? "Client secret saved." : "Client secret not configured."}
            </strong>{" "}
            Use the secret issued for the client ID shown below. Stored secrets cannot be viewed.
          </p>
          {secret ? (
            actionControl(secret)
          ) : (
            <p>You need provider-management permission to set the client secret.</p>
          )}
        </li>
        <li>
          <h3>Enable and test sign-in</h3>
          <p>
            <strong>{object.enabled ? "Provider enabled." : "Provider disabled."}</strong> After
            saving the secret and registering the callback, open Configure identity provider and set
            Enabled to Yes.
          </p>
          {configure && actionControl(configure)}
          <p>
            Open customer login in a separate browser session and choose Continue with{" "}
            {typeof object.name === "string" ? object.name : "your provider"}. Complete upstream
            sign-in and confirm that you return to the expected customer account. Registration
            policy still applies to new customers. First-time external registration requires Open
            signup in Directory settings and a verified email from the provider. With Closed or
            Invitation only signup, customers must first access an existing account and link the
            provider from Linked identities. Matching email addresses never link accounts
            automatically.
          </p>
          <a
            className="text-link"
            href={`${customerBase}/${page.directory}/login`}
            target="_blank"
            rel="noreferrer"
          >
            Test provider sign-in
            <ArrowUpRight size={14} />
          </a>
          <p>
            Saved configuration is not proof of a successful connection. If sign-in fails, check the
            exact callback, client ID, secret expiry and issuer, then review the audit log.
          </p>
        </li>
      </ol>
    </Panel>
  );
}
