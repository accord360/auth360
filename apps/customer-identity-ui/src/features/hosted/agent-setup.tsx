import { msg } from "@auth360/ui-localization";
import { Field, FieldLabel, FieldDescription, Input, Button } from "@auth360/identity-core-ui";

/** Safe catalog projection. Provider credentials never enter this form. */
export interface AgentServiceChoice {
  id: string;
  name: string;
  scopes: string[];
  enabled: boolean;
  has_secret: boolean;
}
export function AgentSetupForm({
  services,
  csrf,
  action,
  cancel,
  existingApplication = false,
}: {
  services: AgentServiceChoice[];
  csrf: string;
  action: string;
  cancel: string;
  existingApplication?: boolean;
}) {
  const available = services.filter((service) => service.enabled && service.has_secret);
  return (
    <>
      <p>
        {existingApplication
          ? msg("registerSoftwareActorOnExistingConfidentialApplicationAnd")
          : msg("createSoftwareActorAndChooseServicesItMay")}
      </p>
      <form method="post" action={action} className="my-6 grid gap-6">
        <input type="hidden" name="_csrf" value={csrf} />
        <Field>
          <FieldLabel htmlFor="name">{msg("agentName")}</FieldLabel>
          <Input id="name" name="name" required maxLength={120} aria-describedby="name-help" />
          <FieldDescription id="name-help">
            {msg("nameCustomersRecognizeOnConsentScreen")}
          </FieldDescription>
        </Field>
        {existingApplication ? (
          <Field>
            <FieldLabel htmlFor="client_id">{msg("existingApplicationId")}</FieldLabel>
            <Input id="client_id" name="client_id" required aria-describedby="client-help" />
            <FieldDescription id="client-help">
              {msg("enabledConfidentialAuthorizationCodeApplicationWithPkceTo")}
            </FieldDescription>
          </Field>
        ) : (
          <Field>
            <FieldLabel htmlFor="redirect_uris">{msg("backendCallbackUrls")}</FieldLabel>
            <textarea
              className="rounded border p-3"
              id="redirect_uris"
              name="redirect_uris"
              required
              maxLength={40960}
              rows={3}
              aria-describedby="callback-help"
            />
            <FieldDescription id="callback-help">
              {msg("oneExactUrlPerLineUseHttpsOr")}
            </FieldDescription>
          </Field>
        )}
        <fieldset className="grid gap-4">
          <legend className="mb-3 font-semibold">{msg("connectedAppsAndProviderScopes")}</legend>
          <p className="text-sm text-muted-foreground">
            {msg("selectExactProviderPermissionsApplicationMayRequestEach")}
          </p>
          {available.map((service) => (
            <fieldset key={service.id} className="grid gap-3 rounded border p-4">
              <legend className="font-medium">{service.name}</legend>
              <Field>
                <FieldLabel htmlFor={`duration-${service.id}`}>
                  {msg("approvalDurationMinutes")}
                </FieldLabel>
                <Input
                  id={`duration-${service.id}`}
                  name={`duration_${service.id}`}
                  type="number"
                  min={1}
                  max={1440}
                  step={1}
                  defaultValue={10}
                  required
                />
                <FieldDescription>
                  {msg("requestedByYourApplicationNotChosenOnCustomer")}
                </FieldDescription>
              </Field>
              {service.scopes.map((scope, index) => (
                <Field key={scope}>
                  <FieldLabel htmlFor={`service-${service.id}-${index}`}>
                    <input
                      type="checkbox"
                      id={`service-${service.id}-${index}`}
                      name="provider_scopes"
                      value={JSON.stringify({ connector_id: service.id, scope })}
                    />
                    <span className="break-all">{scope}</span>
                  </FieldLabel>
                  <FieldDescription>
                    {msg("providerDefinedPermissionCustomerApprovalIsStillRequired")}
                  </FieldDescription>
                </Field>
              ))}
            </fieldset>
          ))}
          {!available.length && <p>{msg("noReadyConnectedAppsAddAndEnableConnected")}</p>}
        </fieldset>
        <p className="text-sm text-muted-foreground">
          {msg("creationDoesNotGrantAccessToCustomerAccounts")}
          {!existingApplication &&
            " Save the generated client secret in your agent backend when shown."}
        </p>
        <Button type="submit" disabled={!available.length}>
          {existingApplication ? msg("registerExistingAgent") : msg("createAgent")}
        </Button>
        <a href={cancel}>{msg("cancelAndReturnToAgents")}</a>
      </form>
    </>
  );
}
