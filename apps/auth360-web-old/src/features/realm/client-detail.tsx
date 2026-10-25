import { DeleteResourceAction } from "@/components/delete-resource-action";
import { deleteClient } from "@/server/client.functions";
import { useState } from "react";
import { Link, useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { DetailActionDialog } from "@auth360/identity-core-ui/components/detail-action-dialog";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Badge } from "@auth360/identity-core-ui/components/badge";
import { ClientQuickstart } from "./client-quickstart";
import {
  getClient,
  addCallback,
  removeCallback,
  createClientCredential,
  revokeClientCredential,
  setClientScope,
  setClientUserAccess,
  setClientGroupAccess,
} from "@/server/client.functions";
import { realmHref, applicationTypes } from "@/lib/client-schema";
import { CallbackForm } from "./callback-form";
import { SelectionForm } from "@auth360/identity-core-ui/components/selection-form";

export function ClientDetail({ data }: { data: Awaited<ReturnType<typeof getClient>> }) {
  return <ClientDetailContent key={data.client.id} data={data} />;
}
function ClientDetailContent({ data }: { data: Awaited<ReturnType<typeof getClient>> }) {
  const router = useRouter();
  const { client } = data;
  const scope = { tenantId: data.tenantId, realmId: data.summary.realm.id };
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [oneTime, setOneTime] = useState<{ id: string; secret: string } | null>(null);
  async function action(operation: () => Promise<{ error: string | null }>, success: string) {
    setPending(true);
    setMessage(null);
    try {
      const result = await operation();
      setMessage(result.error ?? success);
      if (!result.error) await router.invalidate();
    } catch {
      setMessage("Unable to complete this action. Try again.");
    } finally {
      setPending(false);
    }
  }
  return (
    <ConsoleShell data={data.console}>
      <a href={`${realmHref(scope)}/clients`} className="text-sm text-muted-foreground">
        Back to OAuth Clients
      </a>
      <header className="space-y-3">
        <div className="flex items-center gap-4">
          <h1 className="text-3xl font-semibold">{client.name}</h1>
          <Badge variant="secondary">{client.status}</Badge>
        </div>
        <p className="text-muted-foreground">{applicationTypes[client.application_type]}</p>
        <CopyValue value={client.id} label="Client ID" />
      </header>
      {message && <p role="status">{message}</p>}
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Connection Details</h2>
        <p className="text-sm text-muted-foreground">Issuer</p>
        <CopyValue value={data.summary.realm.issuer} label="Issuer" />
        {data.summary.endpoints.map(
          (endpoint) =>
            endpoint.url && (
              <div key={endpoint.code}>
                <p className="mb-2 text-sm text-muted-foreground">
                  {endpoint.code.replaceAll("_", " ")}
                </p>
                <CopyValue value={endpoint.url} label={endpoint.code} />
              </div>
            ),
        )}
        <dl className="grid gap-2 text-sm">
          <dt>Client Type</dt>
          <dd>{client.client_type}</dd>
          <dt>Token Endpoint Authentication</dt>
          <dd>{client.token_endpoint_auth_method}</dd>
          <dt>Grant Types</dt>
          <dd>{client.grant_types.join(", ")}</dd>
          <dt>PKCE Required</dt>
          <dd>{client.require_pkce ? "Yes" : "No"}</dd>
          <dt>DPoP Required</dt>
          <dd>{client.require_dpop ? "Yes" : "No"}</dd>
        </dl>
      </section>
      <section className="space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Callback URIs</h2>
        {client.callbacks.length === 0 && <p>No callback URIs registered.</p>}
        {client.callbacks.map((callback) => (
          <div key={callback.id} className="flex flex-wrap items-center justify-between gap-3">
            <CopyValue value={callback.redirect_uri} label="Callback URI" />
            {data.canManage && (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() =>
                  void action(
                    () =>
                      removeCallback({
                        data: { scope, clientId: client.id, redirectId: callback.id },
                      }),
                    "Callback URI removed.",
                  )
                }
              >
                Remove Callback
              </Button>
            )}
          </div>
        ))}
        {data.canManage && client.application_type !== "machine_to_machine" && (
          <DetailActionDialog
            action="Add Callback"
            title="Add Callback URI"
            description={`Add an exact redirect URI for ${client.name}.`}
          >
            {(close) => (
              <CallbackForm
                onSubmit={async (uri) => {
                  const result = await addCallback({ data: { scope, clientId: client.id, uri } });
                  if (!result.error) {
                    setMessage("Callback URI added.");
                    await router.invalidate();
                    close();
                  }
                  return result;
                }}
              />
            )}
          </DetailActionDialog>
        )}
      </section>
      <section className="space-y-5 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Client Credentials</h2>
        {data.credentials.length === 0 && <p>No credentials created.</p>}
        {data.credentials.map((credential) => (
          <div key={credential.id} className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <CopyValue value={credential.id} label="Credential Identifier" />
              <p className="text-sm text-muted-foreground">
                {credential.status}
                {credential.revoked_at ? " · Revoked" : ""} · Created {credential.created_at}
                {credential.expires_at ? ` · Expires ${credential.expires_at}` : " · No expiry"}
              </p>
            </div>
            {data.canManage && !credential.revoked_at && (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() => {
                  if (oneTime?.id === credential.id) setOneTime(null);
                  void action(
                    () =>
                      revokeClientCredential({
                        data: { scope, clientId: client.id, credentialId: credential.id },
                      }),
                    "Credential revoked.",
                  );
                }}
              >
                Revoke Credential
              </Button>
            )}
          </div>
        ))}
        {oneTime && (
          <div className="space-y-3 rounded-lg border p-4">
            <p>Copy this secret now. It will not be shown again.</p>
            <CopyValue value={oneTime.secret} label="New Client Secret" />
            <Button variant="outline" onClick={() => setOneTime(null)}>
              Dismiss Secret
            </Button>
          </div>
        )}
        {data.canManage && client.client_type === "confidential" && (
          <DetailActionDialog
            action="Create Credential"
            title="Create Credential"
            description={`Create a credential for ${client.name}. Copy its secret once after creation.`}
          >
            {(close) => (
              <Button
                disabled={pending}
                onClick={() => {
                  setOneTime(null);
                  void action(async () => {
                    const result = await createClientCredential({
                      data: { scope, clientId: client.id },
                    });
                    if (result.credential) {
                      setOneTime(result.credential);
                      close();
                    }
                    return result;
                  }, "Credential created.");
                }}
              >
                Confirm Create Credential
              </Button>
            )}
          </DetailActionDialog>
        )}
      </section>
      <section className="space-y-3 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Allowed Scopes</h2>
        {client.allowed_scopes.length === 0 ? (
          <p>No scopes granted yet.</p>
        ) : (
          client.allowed_scopes.map((item) => (
            <div key={item.scope_id} className="flex flex-wrap items-center justify-between gap-3">
              <p>
                {item.qualified_name ?? "Awaiting scope cutover"}{" "}
                <span className="text-muted-foreground">{item.audience}</span>
              </p>
              {data.canManage && (
                <Button
                  variant="outline"
                  disabled={pending}
                  onClick={() =>
                    void action(
                      () =>
                        setClientScope({
                          data: {
                            scope,
                            clientId: client.id,
                            scopeId: item.scope_id,
                            grant: false,
                          },
                        }),
                      "Scope revoked.",
                    )
                  }
                >
                  Revoke Scope
                </Button>
              )}
            </div>
          ))
        )}
        {data.canManage && (
          <DetailActionDialog
            action="Grant Scope"
            title="Grant Scope"
            description={`Apply access for ${client.name} in this Realm.`}
          >
            {(close) => (
              <SelectionForm
                label="Available Scope"
                options={data.summary.resource_scopes
                  .filter(
                    (item) =>
                      !client.allowed_scopes.some((grant) => grant.scope_id === item.scope_id),
                  )
                  .map((item) => [item.scope_id, `${item.scope} · ${item.audience}`])}
                submitLabel="Grant Scope"
                onSubmit={async (scopeId) => {
                  const result = await setClientScope({
                    data: { scope, clientId: client.id, scopeId, grant: true },
                  });
                  if (!result.error) {
                    await router.invalidate();
                    close();
                  }
                  return result;
                }}
              />
            )}
          </DetailActionDialog>
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Realm User Access</h2>
        {data.access.direct.length === 0 && <p>No direct Realm User access granted.</p>}
        {data.access.direct.map((access) => (
          <div
            key={access.mapping_id}
            className="flex flex-wrap items-center justify-between gap-3"
          >
            <p>{access.display_name} · Direct access</p>
            {data.canManage && (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() =>
                  void action(
                    () =>
                      setClientUserAccess({
                        data: {
                          scope,
                          clientId: client.id,
                          userId: access.realm_user_id,
                          grant: false,
                        },
                      }),
                    "Direct Client access revoked. Group-derived access remains unchanged.",
                  )
                }
              >
                Revoke Direct Access
              </Button>
            )}
          </div>
        ))}
        {data.access.groups.map((access) => (
          <div
            key={access.mapping_id}
            className="flex flex-wrap items-center justify-between gap-3"
          >
            <p>
              Group: {access.name} · {access.member_count} Members
            </p>
            {data.canManage && (
              <Button
                variant="outline"
                disabled={pending}
                onClick={() =>
                  void action(
                    () =>
                      setClientGroupAccess({
                        data: {
                          scope,
                          clientId: client.id,
                          groupId: access.realm_group_id,
                          grant: false,
                        },
                      }),
                    "Group Client access revoked. Direct access remains unchanged.",
                  )
                }
              >
                Revoke {access.name} Access
              </Button>
            )}
          </div>
        ))}
        {data.canManage && client.application_type !== "machine_to_machine" && (
          <DetailActionDialog
            action="Grant Group Access"
            title="Grant Group Access"
            description={`Apply access for ${client.name} in this Realm.`}
          >
            {(close) => (
              <SelectionForm
                label="Active Realm Group"
                options={data.groups
                  .filter(
                    (group) =>
                      group.status === "active" &&
                      !data.access.groups.some((access) => access.realm_group_id === group.id),
                  )
                  .map((group) => [group.id, group.name])}
                submitLabel="Grant Group Access"
                onSubmit={async (groupId) => {
                  const result = await setClientGroupAccess({
                    data: { scope, clientId: client.id, groupId, grant: true },
                  });
                  if (!result.error) {
                    await router.invalidate();
                    close();
                  }
                  return result;
                }}
              />
            )}
          </DetailActionDialog>
        )}
        {data.canManage && client.application_type !== "machine_to_machine" && (
          <DetailActionDialog
            action="Grant Client Access"
            title="Grant Client Access"
            description={`Apply access for ${client.name} in this Realm.`}
          >
            {(close) => (
              <SelectionForm
                label="Active Realm User"
                options={data.users
                  .filter(
                    (user) =>
                      user.status === "active" &&
                      !data.access.direct.some((access) => access.realm_user_id === user.id),
                  )
                  .map((user) => [user.id, user.display_name])}
                submitLabel="Grant Client Access"
                onSubmit={async (userId) => {
                  const result = await setClientUserAccess({
                    data: { scope, clientId: client.id, userId, grant: true },
                  });
                  if (!result.error) {
                    await router.invalidate();
                    close();
                  }
                  return result;
                }}
              />
            )}
          </DetailActionDialog>
        )}
      </section>
      {data.canManage && (
        <Button asChild variant="outline">
          <Link to={String(`${realmHref(scope)}/clients/${client.id}/edit`)}>Edit Client</Link>
        </Button>
      )}
      <ClientQuickstart
        key={`${client.config_revision}:${client.allowed_scopes.map((scope) => scope.scope_id).join(",")}`}
        data={data}
      />
      {data.canManage && (
        <DeleteResourceAction
          kind="Client"
          name={client.name}
          description="Remove user and group access and allowed scopes first. Deleting prevents new tokens and refreshes; historical audit records remain. Existing access tokens expire normally."
          onDelete={() => deleteClient({ data: { scope, clientId: client.id } })}
          returnTo={`${realmHref(scope)}/clients`}
        />
      )}
    </ConsoleShell>
  );
}
