import { msg } from "@auth360/ui-localization";
import type { ReactNode } from "react";
import { ArrowUpRight } from "lucide-react";
import { Panel, CopyValue } from "@auth360/identity-core-ui";
import type { Page, Json, Action } from "./models";

/** Provider-specific registration prerequisites; no credentials enter this component. */
export function ProviderRegistrationHelp({ kind }: { kind: unknown }) {
  return (
    <aside className="form-guidance" aria-label={msg("providerRegistrationInstructions")}>
      <h3>{msg("beforeYouStart")}</h3>
      {kind === "google" ? (
        <>
          <p>{msg("createWebApplicationOauthClientInGoogleAuth")}</p>
          <p>
            {msg("inlineIssuerUrl")}
            <code>https://accounts.google.com</code>
          </p>
          <a
            href="https://developers.google.com/identity/openid-connect/openid-connect"
            target="_blank"
            rel="noreferrer"
          >
            {msg("googleSetupDocumentation")}
          </a>
        </>
      ) : kind === "microsoft" ? (
        <>
          <p>{msg("registerApplicationInMicrosoftEntraIdWithWeb")}</p>
          <p>
            {msg("inlineIssuerUrl")}
            <code>https://login.microsoftonline.com/&#123;tenant-UUID&#125;/v2.0</code>
            {msg("integrationRequiresYourSpecificTenantUuidCommonAnd")}
          </p>
          <a
            href="https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app"
            target="_blank"
            rel="noreferrer"
          >
            {msg("microsoftRegistrationDocumentation")}
          </a>
        </>
      ) : (
        <>
          <p>{msg("registerConfidentialWebClientWithYourOpenidConnect")}</p>
          <p>{msg("useIssuerUrlNotAuthorizationEndpointOrFull")}</p>
        </>
      )}
      <p>{msg("afterRegistrationConsoleWillShowYourExactCallback")}</p>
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
      title={msg("finishProviderSetup")}
      description={msg("registerCallbackSaveClientSecretThenEnableAnd")}
    >
      <ol className="auth-test-steps">
        <li>
          <h3>{msg("registerCallbackUrl")}</h3>
          <p>{msg("inYourProviderWebApplicationSettingsAddExact")}</p>
          {page.providerCallbackUrl ? (
            <div className="provider-callback">
              <code>{page.providerCallbackUrl}</code>
              <CopyValue value={page.providerCallbackUrl} />
            </div>
          ) : (
            <p>{msg("callbackUrlUnavailableCheckDeploymentPublicUiOrigin")}</p>
          )}
          <p>{msg("deploymentApiHostedUiOriginMustMatchPublic")}</p>
        </li>
        <li>
          <h3>{msg("addTheClientSecret")}</h3>
          <p>
            <strong>
              {object.has_secret ? msg("clientSecretSaved") : msg("clientSecretNotConfigured")}
            </strong>{" "}
            {msg("useSecretIssuedForClientIdShownBelow")}
          </p>
          {secret ? (
            actionControl(secret)
          ) : (
            <p>{msg("youNeedProviderManagementPermissionToSetClient")}</p>
          )}
        </li>
        <li>
          <h3>{msg("enableAndTestSignIn")}</h3>
          <p>
            <strong>{object.enabled ? msg("providerEnabled") : msg("providerDisabled")}</strong>
            {msg("afterSavingSecretAndRegisteringCallbackOpenConfigure")}
          </p>
          {configure && actionControl(configure)}
          <p>
            {msg("openCustomerLoginInSeparateBrowserSessionAnd")}{" "}
            {typeof object.name === "string" ? object.name : msg("yourProvider")}
            {msg("completeUpstreamSignInAndConfirmYouReturn")}
          </p>
          <a
            className="text-link"
            href={`${customerBase}/${page.directory}/login`}
            target="_blank"
            rel="noreferrer"
          >
            {msg("testProviderSignIn")}
            <ArrowUpRight size={14} />
          </a>
          <p>{msg("savedConfigurationIsNotProofOfSuccessfulConnection")}</p>
        </li>
      </ol>
    </Panel>
  );
}
