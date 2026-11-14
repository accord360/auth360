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
          ? "Register a software actor on an existing confidential application and choose the services it may request. Its credentials and callbacks stay the same."
          : "Create a software actor and choose the services it may request. We create its OAuth client and provider permission allowances automatically."}
      </p>
      <form method="post" action={action} className="my-6 grid gap-6">
        <input type="hidden" name="_csrf" value={csrf} />
        <Field>
          <FieldLabel htmlFor="name">Agent name</FieldLabel>
          <Input id="name" name="name" required maxLength={120} aria-describedby="name-help" />
          <FieldDescription id="name-help">
            A name customers recognize on the consent screen.
          </FieldDescription>
        </Field>
        {existingApplication ? (
          <Field>
            <FieldLabel htmlFor="client_id">Existing application ID</FieldLabel>
            <Input id="client_id" name="client_id" required aria-describedby="client-help" />
            <FieldDescription id="client-help">
              The enabled confidential authorization-code application with PKCE to register.
            </FieldDescription>
          </Field>
        ) : (
          <Field>
            <FieldLabel htmlFor="redirect_uris">Backend callback URLs</FieldLabel>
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
              One exact URL per line. Use HTTPS, or localhost HTTP for development. Your agent
              backend exchanges the authorization code here using PKCE.
            </FieldDescription>
          </Field>
        )}
        <fieldset className="grid gap-4">
          <legend className="mb-3 font-semibold">Connected apps and provider scopes</legend>
          <p className="text-sm text-muted-foreground">
            Select the exact provider permissions this application may request. Each service
            requires its own customer connection and consent. Include openid for Google account
            identity verification.
          </p>
          {available.map((service) => (
            <fieldset key={service.id} className="grid gap-3 rounded border p-4">
              <legend className="font-medium">{service.name}</legend>
              <Field>
                <FieldLabel htmlFor={`duration-${service.id}`}>
                  Approval duration (minutes)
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
                  Requested by your application, not chosen on customer consent. Maximum 24 hours;
                  the customer session must support the full duration.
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
                    Provider-defined permission. Customer approval is still required.
                  </FieldDescription>
                </Field>
              ))}
            </fieldset>
          ))}
          {!available.length && (
            <p>No ready connected apps. Add and enable a connected app before creating an agent.</p>
          )}
        </fieldset>
        <p className="text-sm text-muted-foreground">
          Creation does not grant access to customer accounts. Application assignments and customer
          access policy still applies.
          {!existingApplication &&
            " Save the generated client secret in your agent backend when shown."}
        </p>
        <Button type="submit" disabled={!available.length}>
          {existingApplication ? "Register existing agent" : "Create agent"}
        </Button>
        <a href={cancel}>Cancel and return to agents</a>
      </form>
    </>
  );
}
