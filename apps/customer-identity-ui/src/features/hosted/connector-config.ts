import type { FieldSpec } from "../../lib/operations";
/** Provider setup fields contain configuration only; credentials use the native secret control. */
export function connectorFields(kind: string): FieldSpec[] {
  const fields =
    kind === "salesforce"
      ? [
          [
            "salesforce_origin",
            "Salesforce My Domain URL",
            "Your org's HTTPS My Domain, for example https://your-org.my.salesforce.com. Provider access is limited to the scopes configured below.",
          ],
        ]
      : kind === "oauth2"
        ? [
            [
              "authorization_url",
              "Authorization URL",
              "The service's OAuth authorization endpoint. Customers approve access here.",
            ],
            ["token_url", "Token URL", "The HTTPS endpoint for code exchange and token refresh."],
            [
              "identity_url",
              "Account identity URL",
              "A bearer-protected JSON endpoint that returns a stable account identifier.",
            ],
            [
              "subject_pointer",
              "Account identifier field",
              "JSON pointer to the stable account ID, for example /sub or /id. Do not use an email address.",
            ],
            [
              "revocation_url",
              "Revocation URL (optional)",
              "The service's token revocation endpoint. If omitted, disconnect removes local access only.",
            ],
            [
              "authentication",
              "Token endpoint authentication",
              "Use the authentication method required by the service.",
            ],
          ]
        : [];
  fields.push([
    "scopes",
    "Provider scopes",
    "Exact OAuth scopes from the provider's documentation, one per line. Include account identity and offline-access scopes required by that provider. These permissions are not Auth360 actions.",
  ]);
  return fields.map(([name, label, description]) => ({
    name,
    label,
    description,
    type: name === "scopes" ? "array" : "string",
    format: null,
    options: name === "authentication" ? ["client_secret_post", "client_secret_basic"] : null,
    required: name !== "revocation_url",
    items: name === "scopes" ? { type: "string" } : null,
    secret: false,
  }));
}
/** Builds non-secret configuration from a native setup form. API validates every destination. */
export function connectorConfiguration(kind: string, form: FormData): string | undefined {
  const value = (key: string) => {
    const entry = form.get(key);
    if (entry !== null && typeof entry !== "string") throw new Error("Expected text configuration");
    return (entry ?? "").trim();
  };
  if (kind === "google_calendar" || kind === "google_gmail") return undefined;
  if (kind === "salesforce") {
    const u = new URL(value("salesforce_origin"));
    if (
      u.protocol !== "https:" ||
      !u.hostname.endsWith(".my.salesforce.com") ||
      u.username ||
      u.password ||
      u.port ||
      u.pathname !== "/" ||
      u.search ||
      u.hash
    )
      throw new Error("Invalid Salesforce My Domain");
    const origin = u.origin;
    return JSON.stringify({
      authorization_url: origin + "/services/oauth2/authorize",
      token_url: origin + "/services/oauth2/token",
      identity_url: origin + "/services/oauth2/userinfo",
      subject_pointer: "/sub",
      revocation_url: origin + "/services/oauth2/revoke",
      scopes: value("scopes").split(/\s+/).filter(Boolean),
      authentication: "client_secret_post",
    });
  }
  if (kind !== "oauth2") throw new Error("Unsupported connector");
  return JSON.stringify({
    authorization_url: value("authorization_url"),
    token_url: value("token_url"),
    identity_url: value("identity_url"),
    subject_pointer: value("subject_pointer"),
    revocation_url: value("revocation_url") || null,
    scopes: value("scopes").split(/\s+/),
    authentication: value("authentication"),
  });
}
