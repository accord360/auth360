import type { FieldSpec } from "../../lib/operations";
/** Provider setup fields contain configuration only; credentials use the native secret control. */
export function connectorFields(kind: string): FieldSpec[] {
  const fields =
    kind === "salesforce"
      ? [
          [
            "salesforce_origin",
            "Salesforce My Domain URL",
            "Your org's HTTPS My Domain, for example https://your-org.my.salesforce.com. The initial action reads the customer's profile.",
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
              "scopes",
              "Provider scopes",
              "Space-separated OAuth permissions. Include the service's offline access scope when required for refresh tokens.",
            ],
            [
              "read_url",
              "Read action URL",
              "The fixed HTTPS GET endpoint this agent may call. Runtime requests cannot change this URL.",
            ],
            [
              "response_fields",
              "Fields the agent may receive",
              "Space-separated JSON pointers to scalar fields, for example /name /status. Objects, arrays and unlisted fields are not returned.",
            ],
            [
              "authentication",
              "Token endpoint authentication",
              "Use the authentication method required by the service.",
            ],
          ]
        : [];
  return fields.map(([name, label, description]) => ({
    name,
    label,
    description,
    type: "string",
    format: null,
    options: name === "authentication" ? ["client_secret_post", "client_secret_basic"] : null,
    required: name !== "revocation_url",
    items: null,
    secret: false,
  }));
}
/** Builds non-secret configuration from a native setup form. API validates every destination. */
export function connectorConfiguration(kind: string, form: FormData): string | undefined {
  const value = (key: string) => String(form.get(key) ?? "").trim();
  if (kind === "google_calendar") return undefined;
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
      scopes: ["openid", "profile", "refresh_token"],
      read_url: origin + "/services/oauth2/userinfo",
      response_fields: ["/name", "/preferred_username"],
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
    read_url: value("read_url"),
    response_fields: value("response_fields").split(/\s+/),
    authentication: value("authentication"),
  });
}
