import { readinessEvidence } from "../../server/readiness-guidance";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { ManagementConsole, type Page } from "@auth360/customer-identity-console";
import { workflows, actionNames } from "@auth360/customer-identity-console/workflows";
import { EditForm, bodySchema as browserSchema } from "@auth360/customer-identity-console/form";
import { bodySchema as serverSchema } from "../../lib/operations";
import { operations } from "../../lib/operations";
import { AgentSetupForm } from "../hosted/agent-setup";

const directory = "11111111-1111-4111-8111-111111111111";
const fixture: Page = {
  admin: true,
  operationId: "list",
  title: "Identity directories",
  path: "/admin/identity-directories",
  data: {
    items: [
      {
        id: directory,
        name: "Example customers",
        status: "active",
        signup_policy: "closed",
        __href: `/admin/identity-directories/${directory}`,
      },
    ],
    next_cursor: null,
  },
  actions: [],
  navigation: [{ label: "Directories", href: "/admin/identity-directories" }],
  csrf: "test-csrf",
  identity: "test-actor",
  browserCsrf: "test-browser",
  providers: [],
  filters: [],
  query: {},
  directories: [],
};
describe("reusable customer management presentation", () => {
  it("registers an existing application without provisioning callbacks or credentials", () => {
    const html = renderToStaticMarkup(
      <AgentSetupForm
        existingApplication
        services={[
          { id: directory, name: "Gmail", scopes: ["openid"], enabled: true, has_secret: true },
        ]}
        csrf="csrf"
        action="/native/agent_create"
        cancel="/agents"
      />,
    );
    expect(html).toContain('name="client_id"');
    expect(html).toContain('name="provider_scopes"');
    expect(html).not.toContain('name="redirect_uris"');
    expect(html).not.toContain('name="client_secret"');
    expect(html).toContain("Register existing agent");
  });
  it("renders agent registration as an addressable creation page", () => {
    expect(workflows.agent_list.actions).toContain("agent_create");
    const html = renderToStaticMarkup(
      <ManagementConsole
        page={{
          ...fixture,
          operationId: "agent_list",
          query: { action: "agent_create" },
          actions: [
            {
              id: "agent_create",
              label: "Register agent",
              params: {},
              defaults: {},
              native: false,
            },
          ],
        }}
        operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
    expect(html).toContain("<h1>Register agent</h1>");
    expect(html).toContain(">Cancel</a>");
    expect(html).not.toContain('role="dialog"');
    expect(html).toContain('id="agent_create-name"');
  });
  it("renders meaningful tables in an alternate host without app server functions", () => {
    const html = renderToStaticMarkup(
      <ManagementConsole
        page={fixture}
        operations={{}}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
    expect(html).toContain("<table");
    expect(html).toContain("Example customers");
    expect(html).toContain("Filter loaded results");
    expect(html).not.toContain("Register application");
    expect(html).not.toContain("API_URL");
  });
  it("accepts a different host route namespace without changing authentication", () => {
    const page = {
      ...fixture,
      navigation: [{ label: "Directories", href: "/managed/deployment/identity-directories" }],
    };
    const html = renderToStaticMarkup(
      <ManagementConsole
        page={page}
        routes={{ admin: "/managed/deployment", customer: "/customers", native: "/secure-forms" }}
        operations={{}}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
    expect(html).toContain('href="/managed/deployment/account"');
    expect(html).toContain('href="/secure-forms/admin_logout"');
    expect(html).not.toContain('href="/admin/account"');
  });
  it("provides a dedicated method page with separate allow/require fields and permission-aware controls", () => {
    const base = `/admin/identity-directories/${directory}`;
    const page: Page = {
      ...fixture,
      directory,
      directoryName: "Methods directory",
      operationId: "authentication_methods",
      title: "Authentication methods",
      path: base + "/authentication-methods",
      data: {
        passwords_allowed: true,
        passkeys_allowed: true,
        passkey_required: false,
        passkeys_configured: true,
        revision: 7,
      },
      navigation: [
        { label: "Authentication methods", href: base + "/authentication-methods" },
        { label: "Identity providers", href: base + "/identity-providers" },
      ],
      actions: [
        {
          id: "passkey_policy_preview",
          label: "Preview",
          params: { identity_directory_id: directory },
          defaults: {},
          native: true,
        },
      ],
    };
    const render = (value: Page) =>
      renderToStaticMarkup(
        <ManagementConsole
          page={value}
          operations={{}}
          submit={async () => ({ ok: true })}
          refresh={async () => {}}
        />,
      );
    const html = render(page);
    expect(html).toContain("<h1>Authentication methods</h1>");
    expect(html).toContain('aria-current="page"');
    expect(html).toContain('name="allow_passwords"');
    expect(html).toContain('name="allow_passkeys"');
    expect(html).toContain('name="require_passkey"');
    expect(html).toContain('name="expected_revision" value="7"');
    expect(html).toContain('action="/native/passkey_policy_preview?identity_directory_id=');
    expect(html).toContain("Manage identity providers");
    expect(html).not.toContain("TOTP");
    expect(html).not.toContain("SMS");
    const readonly = render({ ...page, actions: [] });
    expect(readonly).not.toContain('name="allow_passwords"');
    expect(readonly).toContain("Directory write permission");
    expect(workflows.settings.actions).not.toContain("passkey_policy_preview");
  });
  it("maps every supported admin operation to a workflow or explicit native entry", () => {
    const mapped = new Set(
      Object.values(workflows).flatMap((w) => [...w.actions, ...w.rowActions]),
    );
    for (const op of operations.filter((o) => o.path.startsWith("/v1/admin/"))) {
      if (op.method === "GET") expect(workflows[op.id], op.id).toBeDefined();
      // Existing-client registration remains an API compatibility operation; guided UI provisions the client.
      else if (!op.path.includes("/auth/") && !["admin_logout", "agent_create"].includes(op.id)) {
        expect(mapped.has(op.id), op.id).toBe(true);
        expect(actionNames[op.id], op.id).toBeTruthy();
      }
    }
    expect(workflows.list.actions).toEqual(["create"]);
    expect(workflows.list.rowActions).toEqual([]);
    expect(workflows.admin_client_list.actions).toEqual(["admin_client_create"]);
  });
  it("keeps reusable packages independent of app/runtime and transport modules", () => {
    for (const name of ["identity-core-ui", "customer-identity-console"]) {
      const root = resolve(import.meta.dirname, "../../../../../packages", name, "src");
      for (const file of readdirSync(root, { recursive: true })
        .map(String)
        .filter((f) => /\.tsx?$/.test(f))) {
        const source = readFileSync(resolve(root, file), "utf8");
        const imports = [...source.matchAll(/(?:from\s+|import\s*\()(["'])([^"']+)\1/g)].map(
          (m) => m[2],
        );
        expect(
          imports.filter((i) =>
            /apps\/|server\/|node:|api-client|openapi-fetch|pg$|config\/|cookies/.test(i),
          ),
          file,
        ).toEqual([]);
      }
    }
  });
});

describe("fixed-choice form contracts", () => {
  it("exposes every audited scalar vocabulary from API-owned metadata", () => {
    const choices: Record<string, string[]> = {
      signup_policy: ["open", "invite_only", "closed"],
      kind: ["google", "microsoft", "oidc"],
      role: ["admin", "member"],
    };
    for (const op of operations)
      for (const field of op.fields) {
        if (choices[field.name])
          expect(field.options, `${op.id}.${field.name}`).toEqual(
            field.name === "kind" && op.id.startsWith("connector_")
              ? ["google_calendar", "google_gmail", "oauth2", "salesforce"]
              : choices[field.name],
          );
      }
  });
});

it("validates closed lists on both sides and renders choices without free-text inputs", () => {
  for (const op of operations.filter((v) => !v.native)) {
    for (const field of op.fields) {
      const options = field.options ?? (field.items as { enum?: string[] })?.enum;
      if (!options?.length) continue;
      const array = field.type === "array";
      for (const schema of [browserSchema(op), serverSchema(op)]) {
        expect(schema.shape[field.name].safeParse(array ? [options[0]] : options[0]).success).toBe(
          true,
        );
        expect(
          schema.shape[field.name].safeParse(array ? ["unsupported"] : "unsupported").success,
        ).toBe(false);
      }
      const html = renderToStaticMarkup(
        <EditForm
          op={op}
          action={{ id: op.id, label: "Edit", params: {}, defaults: {}, native: false }}
          onSubmit={async () => ({ ok: true })}
          onDone={() => {}}
          reloadHref="/"
        />,
      );
      expect(html).toContain(`<select${array ? ' multiple=""' : ""}`);
      expect(html).not.toContain(`<input id="${op.id}-${field.name}"`);
    }
  }
});

describe("product guidance", () => {
  const render = (page: Page) =>
    renderToStaticMarkup(
      <ManagementConsole
        page={page}
        operations={{}}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
        routes={{ admin: "/managed", customer: "/customer-test", native: "/native" }}
      />,
    );
  it("uses readable singleton titles", () => {
    const html = render({ ...fixture, operationId: "settings", title: "settings", data: {} });
    expect(html).toContain("<h1>Directory settings</h1>");
  });
  it("adapts onboarding to policy and keeps unavailable management links out of the guide", () => {
    for (const [policy, instruction] of [
      ["open", "Open signup is enabled"],
      ["invite_only", "Registration is invitation only"],
      ["closed", "Public registration is closed"],
    ]) {
      const html = render({
        ...fixture,
        operationId: "read",
        directory,
        data: { signup_policy: policy },
        navigation: [{ label: "Customers", href: "/managed/customers" }],
      });
      expect(html).toContain(instruction);
      expect(html).toContain(`href="/customer-test/${directory}/login"`);
      expect(html).toContain('href="/managed/customers"');
      expect(html).not.toContain("Manage organizations");
      expect(html).toContain("manual checks, not automated test results");
      expect(html).toContain("Membership is authorization after sign-in");
      expect(html).toContain("does not automatically grant application access");
      expect(html).toContain("organization-bound flow");
    }
  });
  it("does not prompt read-only administrators to create empty collection records", () => {
    const html = render({ ...fixture, operationId: "admin_customer_list", data: { items: [] } });
    expect(html).toContain("Records appear here when they are available to your account.");
    expect(html).not.toContain("Invite your first customer");
  });
});

it("renders masked reusable secret inputs and value-blind visibility enhancement", async () => {
  const { SecretInput, secretVisibilityScript } = await import("@auth360/identity-core-ui");
  const html = renderToStaticMarkup(
    <SecretInput id="credential" name="secret" label="Client secret" />,
  );
  expect(html).toContain('type="password"');
  expect(html).toContain('aria-label="Show client secret"');
  expect(html).toContain('aria-pressed="false"');
  expect(html).toContain("hidden");
  expect(secretVisibilityScript).not.toMatch(
    /\.value|fetch\(|localStorage|sessionStorage|console\./,
  );
});

describe("protocol setup evidence", () => {
  it("distinguishes missing, registered and incomplete key/application inventories", () => {
    expect(readinessEvidence("keys", [], false)).toContain("No signing keys configured");
    expect(readinessEvidence("keys", [{ status: "staged" }], false)).toContain(
      "Activate a staged key",
    );
    expect(readinessEvidence("keys", [{ status: "active" }], false)).toContain(
      "Discovery confirms",
    );
    expect(readinessEvidence("keys", [], true)).toContain("loaded results");
    expect(readinessEvidence("applications", [], false)).toContain("No applications registered");
    expect(readinessEvidence("applications", [{ enabled: false }], false)).toContain(
      "No enabled applications",
    );
    expect(readinessEvidence("applications", [{ enabled: true }], false)).toContain(
      "registration alone does not establish readiness",
    );
    expect(readinessEvidence("applications", [], true)).toContain("loaded results");
  });
});
