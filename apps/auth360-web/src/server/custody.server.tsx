import { z } from "zod";
import { documentPage, redirect, sessionHandle } from "./auth.server";
import { managementApi, standaloneApi, unwrap } from "./api.server";
import type { WebConfig } from "./config.server";
import { ApiFailure } from "./http.server";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import { Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui/components/field";

const inputSchema = z.object({
  label: z.string().trim().min(1).max(120),
  purpose: z.enum([
    "provider_client_secret",
    "oauth_refresh_token",
    "api_key",
    "bearer_token",
    "basic_auth",
    "mfa_seed",
  ]),
  value: z
    .string()
    .min(1)
    .refine((value) => new TextEncoder().encode(value).length <= 65536),
});
/** Native documents: credential values never enter a React loader or hydrated form. */
export async function custodyRoute(
  request: Request,
  config: WebConfig,
): Promise<Response | undefined> {
  const path = new URL(request.url).pathname;
  const managed =
    /^\/tenants\/(tnt_[A-Za-z0-9_-]+)\/realms\/(rlm_[A-Za-z0-9_-]+)\/secrets\/(new|sec_[A-Za-z0-9_-]+\/replace)$/.exec(
      path,
    );
  const standalone =
    /^\/realm\/(rlm_[A-Za-z0-9_-]+)\/secrets\/(new|sec_[A-Za-z0-9_-]+\/replace)$/.exec(path);
  if (!managed && !standalone) return undefined;
  if (!["GET", "POST"].includes(request.method))
    return new Response("Method not allowed", { status: 405 });
  if (
    (config.mode === "management" && !managed) ||
    (config.mode !== "management" && (!standalone || standalone[1] !== config.realmId))
  )
    throw new ApiFailure(404, "NOT_FOUND", "Realm unavailable.");
  const tenant_id = managed?.[1] ?? "";
  const realm_id = managed?.[2] ?? standalone![1];
  const action = managed?.[3] ?? standalone![2];
  const creating = action === "new";
  const secret_id = creating ? "" : action.split("/")[0];
  const base = managed
    ? `/tenants/${tenant_id}/realms/${realm_id}/secrets`
    : `/realm/${realm_id}/secrets`;
  const session = sessionHandle(request);
  const params = { path: { tenant_id, realm_id, secret_id } };
  const metadata = creating
    ? null
    : config.mode === "management"
      ? unwrap(
          await managementApi(config, session).GET(
            "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}",
            { params },
          ),
        )
      : unwrap(
          await standaloneApi(config, session).GET("/realm/{realm_id}/secrets/{secret_id}", {
            params,
          }),
        );
  // Authorize GET as well as POST, before rendering a credential entry document.
  const custody =
    config.mode === "management"
      ? unwrap(
          await managementApi(config, session).GET(
            "/tenants/{tenant_id}/realms/{realm_id}/custody",
            { params },
          ),
        )
      : unwrap(await standaloneApi(config, session).GET("/realm/{realm_id}/custody", { params }));
  if (!custody.secret_storage_available || (metadata && metadata.status !== "active"))
    throw new ApiFailure(409, "UNAVAILABLE", "Credential entry is unavailable.");
  let error: string | undefined;
  if (request.method === "POST") {
    const form = await request.formData();
    const parsed = inputSchema.safeParse({
      label: metadata?.label ?? form.get("label"),
      purpose: metadata?.purpose ?? form.get("purpose"),
      value: form.get("value"),
    });
    const revision = z.coerce
      .number()
      .int()
      .positive()
      .safe()
      .safeParse(form.get("expected_revision"));
    if (!parsed.success || (!creating && !revision.success))
      error = "Provide a label, a supported purpose, and a credential of 1–65536 bytes.";
    else {
      try {
        if (creating) {
          const body = parsed.data;
          const item =
            config.mode === "management"
              ? unwrap(
                  await managementApi(config, session).POST(
                    "/tenants/{tenant_id}/realms/{realm_id}/secrets",
                    { params, body },
                  ),
                )
              : unwrap(
                  await standaloneApi(config, session).POST("/realm/{realm_id}/secrets", {
                    params,
                    body,
                  }),
                );
          return redirect(`${base}/${item.id}`);
        }
        const body = { value: parsed.data.value, expected_revision: revision.data! };
        if (config.mode === "management")
          unwrap(
            await managementApi(config, session).PATCH(
              "/tenants/{tenant_id}/realms/{realm_id}/secrets/{secret_id}",
              { params, body },
            ),
          );
        else
          unwrap(
            await standaloneApi(config, session).PATCH("/realm/{realm_id}/secrets/{secret_id}", {
              params,
              body,
            }),
          );
        return redirect(`${base}/${secret_id}`);
      } catch (failure) {
        error =
          failure instanceof ApiFailure && failure.status === 409
            ? "This credential changed. Review its details before submitting a replacement."
            : "Unable to store the credential. Check availability and try again.";
      }
    }
  }
  return documentPage(
    creating ? "Store Credential" : "Replace Credential",
    <>
      <h1>{creating ? "Store Credential" : `Replace ${metadata?.label}`}</h1>
      <p>Credentials are encrypted at rest. Stored values cannot be retrieved from the console.</p>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <form method="post" action={path} autoComplete="off">
        {!creating && <input type="hidden" name="expected_revision" value={metadata!.revision} />}
        {creating && (
          <>
            <Field>
              <FieldLabel htmlFor="label">Label</FieldLabel>
              <Input id="label" name="label" required maxLength={120} />
              <FieldDescription>A name that identifies this credential.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="purpose">Purpose</FieldLabel>
              <select
                id="purpose"
                name="purpose"
                className="h-10 rounded-md border bg-background px-3"
                required
              >
                {inputSchema.shape.purpose.options.map((purpose) => (
                  <option key={purpose} value={purpose}>
                    {purpose.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
              <FieldDescription>Purpose is fixed after creation.</FieldDescription>
            </Field>
          </>
        )}
        <Field>
          <FieldLabel htmlFor="value">Credential Value</FieldLabel>
          <Input
            type="password"
            id="value"
            name="value"
            autoComplete="new-password"
            required
            maxLength={65536}
          />
          <FieldDescription>Enter the new value. It will not be shown again.</FieldDescription>
        </Field>
        <Button type="submit">{creating ? "Store Credential" : "Replace Credential"}</Button>
        <a href={creating ? base : `${base}/${secret_id}`}>Cancel</a>
      </form>
    </>,
  );
}
