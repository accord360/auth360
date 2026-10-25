import { Field, FieldLabel, FieldDescription, Input, Button } from "@auth360/identity-core-ui";

/** Safe catalog projection. Provider credentials never enter this form. */
export interface AgentServiceChoice {
  id: string;
  name: string;
  action: string;
  enabled: boolean;
  has_secret: boolean;
}
export function AgentSetupForm({
  services,
  csrf,
  action,
  cancel,
}: {
  services: AgentServiceChoice[];
  csrf: string;
  action: string;
  cancel: string;
}) {
  const available = services.filter((service) => service.enabled && service.has_secret);
  return (
    <>
      <p>
        Create a software actor and choose the services it may request. We create its OAuth client
        and permission mappings automatically.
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
            One exact URL per line. Use HTTPS, or localhost HTTP for development. Your agent backend
            exchanges the authorization code here using PKCE.
          </FieldDescription>
        </Field>
        <fieldset className="grid gap-4">
          <legend className="mb-3 font-semibold">Connected apps and actions</legend>
          <p className="text-sm text-muted-foreground">
            Select one or more actions. Each service requires its own customer connection and
            consent.
          </p>
          {available.map((service) => (
            <Field key={service.id} className="rounded border p-4">
              <FieldLabel htmlFor={`service-${service.id}`}>
                <input
                  type="checkbox"
                  id={`service-${service.id}`}
                  name="actions"
                  value={`${service.id}|${service.action}`}
                  aria-describedby={`help-${service.id}`}
                />
                {service.name} —{" "}
                {service.action === "calendar.availability.read"
                  ? "Read calendar availability"
                  : "Read configured service fields"}
              </FieldLabel>
              <FieldDescription id={`help-${service.id}`}>
                {service.action === "calendar.availability.read"
                  ? "Read busy intervals from the customer's primary calendar. Event contents are excluded."
                  : "Read only the fixed endpoint and response fields configured for this connected app."}
              </FieldDescription>
            </Field>
          ))}
          {!available.length && (
            <p>No ready connected apps. Add and enable a connected app before creating an agent.</p>
          )}
        </fieldset>
        <p className="text-sm text-muted-foreground">
          Creation does not grant access to customer accounts. Application assignments and customer
          roles still apply. Save the generated client secret in your agent backend when shown.
        </p>
        <Button type="submit" disabled={!available.length}>
          Create agent
        </Button>
        <a href={cancel}>Cancel and return to agents</a>
      </form>
    </>
  );
}
