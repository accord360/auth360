import { useState } from "react";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui/components/field";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@auth360/identity-core-ui/components/select";
import { integrationExample } from "@/lib/integration-example";
import type { getClient } from "@/server/client.functions";

export function ClientQuickstart({ data }: { data: Awaited<ReturnType<typeof getClient>> }) {
  const { client, summary } = data;
  const [scopeId, setScopeId] = useState(client.allowed_scopes[0]?.scope_id ?? "");
  const [callback, setCallback] = useState(client.callbacks[0]?.redirect_uri ?? "");
  const selectedCallback =
    client.callbacks.find((item) => item.redirect_uri === callback)?.redirect_uri ??
    client.callbacks[0]?.redirect_uri ??
    "";
  const scope = client.allowed_scopes.find((item) => item.scope_id === scopeId);
  const machine = client.application_type === "machine_to_machine";
  const tokenEndpoint = summary.endpoints.find((endpoint) => endpoint.code === "token")?.url;
  const authorizationEndpoint = summary.endpoints.find(
    (endpoint) => endpoint.code === "authorization",
  )?.url;
  const usableCredential = data.credentials.some(
    (credential) =>
      credential.status === "active" &&
      !credential.revoked_at &&
      (!credential.expires_at || Date.parse(credential.expires_at) > Date.now()),
  );
  const ready = Boolean(
    client.status === "active" &&
    scope &&
    tokenEndpoint &&
    (!machine || usableCredential) &&
    (machine || (selectedCallback && authorizationEndpoint)),
  );
  return (
    <section className="space-y-4 rounded-xl border bg-card p-6">
      <h2 className="text-xl font-semibold">Run This Flow</h2>
      <p className="text-sm text-muted-foreground">
        Configure the basic resource-server example with the values below. The Python walkthrough
        uses this Client's real endpoints and allowed scope. It keeps tokens in memory.
      </p>
      <Field>
        <FieldLabel htmlFor="example-scope">Example Scope</FieldLabel>
        <Select value={scopeId} onValueChange={setScopeId}>
          <SelectTrigger id="example-scope">
            <SelectValue placeholder="Grant a scope first" />
          </SelectTrigger>
          <SelectContent>
            {client.allowed_scopes.map((item) => (
              <SelectItem key={item.scope_id} value={item.scope_id}>
                {item.qualified_name ?? "Awaiting scope cutover"} · {item.audience}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </Field>
      {!machine && (
        <Field>
          <FieldLabel htmlFor="example-callback">Example Callback</FieldLabel>
          <Select value={selectedCallback} onValueChange={setCallback}>
            <SelectTrigger id="example-callback">
              <SelectValue placeholder="Register an exact callback first" />
            </SelectTrigger>
            <SelectContent>
              {client.callbacks.map((item) => (
                <SelectItem key={item.id} value={item.redirect_uri}>
                  {item.redirect_uri}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
      )}
      {client.client_type === "confidential" && (
        <FieldDescription>
          Set CLIENT_SECRET in your local environment using a newly created credential. Existing
          secrets cannot be retrieved.
        </FieldDescription>
      )}
      {client.token_endpoint_auth_method === "private_key_jwt" ? (
        <p role="status">
          Use an integration that supports this Client's private-key authentication method. This
          example supports public or Client Secret Basic authentication.
        </p>
      ) : client.require_dpop ? (
        <p role="status">
          This Client requires DPoP. Use a DPoP-capable integration; the basic Bearer example does
          not provide a DPoP proof.
        </p>
      ) : ready && scope && tokenEndpoint ? (
        <CopyValue
          multiline
          label="Integration Example"
          value={integrationExample({
            issuer: summary.realm.issuer,
            tokenEndpoint,
            authorizationEndpoint: authorizationEndpoint ?? undefined,
            clientId: client.id,
            confidential: client.client_type === "confidential",
            machine,
            audience: scope.audience,
            scope: scope.qualified_name ?? "",
            callback: machine ? undefined : selectedCallback,
          })}
        />
      ) : (
        <p role="status">
          Complete the Realm readiness checklist, grant an allowed scope, and configure an exact
          callback for interactive Clients to generate this walkthrough.
        </p>
      )}
    </section>
  );
}
