import { ProviderSignInButton } from "@auth360/identity-core-ui";
import { describe, it, expect } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { CustomerWorkspace, type Page } from "@auth360/customer-identity-console";
import { operations } from "../../lib/operations";
import { errorMessage } from "../../server/api/client.server";
const directory = "11111111-1111-4111-8111-111111111111";
const page: Page = {
  admin: false,
  title: "Example Customer",
  operationId: "customer_profile",
  directory,
  directoryName: "Example directory",
  directories: [],
  path: `/identity-directories/${directory}/account`,
  data: {
    id: "public-id",
    display_name: "Example Customer",
    identifier: "customer@example.test",
    revision: 1,
  },
  actions: [],
  navigation: [],
  csrf: "csrf",
  identity: "customer",
  browserCsrf: "browser",
  providers: [],
  filters: [],
  query: {},
  appearance: { mode: "dark", palette: "indigo" },
};
describe("customer workspace", () => {
  it("hides create and filter controls for an empty restricted organization list", () => {
    const html = renderToStaticMarkup(
      <CustomerWorkspace
        page={{
          ...page,
          operationId: "organization_customer_list",
          data: { items: [] },
          actions: [],
        }}
        operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
    expect(html).toContain("Ask an organization owner to invite you");
    expect(html).not.toContain('placeholder="Filter loaded results');
    expect(html).not.toContain(">Create organization<");
  });

  it("shares the shell without administrator authority and uses customer theme context", () => {
    const html = renderToStaticMarkup(
      <CustomerWorkspace
        page={page}
        operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
    expect(html).toContain("console-shell");
    expect(html).toContain("Personal information");
    expect(html).toContain('name="context" value="' + directory + '"');
    expect(html).toContain('aria-checked="true"');
    expect(html).not.toContain('href="/admin');
    expect(html).not.toContain("Management console");
  });
  it("maps the known delivery failure to fixed setup guidance", () => {
    expect(errorMessage(503, "delivery_unavailable")).toContain("configure SMTP");
    expect(errorMessage(503, "secret-canary")).not.toContain("secret-canary");
    expect(errorMessage(400, "delivery_unavailable")).not.toContain("SMTP");
  });
});

describe("provider branding", () => {
  it("uses official Google artwork based on kind, not an administrator-defined name", () => {
    const html = renderToStaticMarkup(<ProviderSignInButton kind="google" name="Company login" />);
    expect(html).toContain('aria-label="Sign in with Google"');
    expect(html).toContain("/providers/google-signin-light.png");
    expect(html).toContain("/providers/google-signin-dark.png");
    expect(html).toContain('type="submit"');
    const generic = renderToStaticMarkup(<ProviderSignInButton kind="oidc" name="Google" />);
    expect(generic).toContain("Continue with Google");
    expect(generic).not.toContain("/providers/google");
  });
});

describe("personal service connections", () => {
  const render = (overrides: Partial<Page>) =>
    renderToStaticMarkup(
      <CustomerWorkspace
        page={{ ...page, operationId: "connection_list", data: { items: [] }, ...overrides }}
        operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
        submit={async () => ({ ok: true })}
        refresh={async () => {}}
      />,
    );
  it("renders eligible connectors as native consent forms without granting agent authority", () => {
    const html = render({ connectionOptions: [{ id: directory, name: "Team Calendar" }] });
    expect(html).not.toContain("Connect another account");
    expect(html).toContain(
      `action="/identity-directories/${directory}/connections/${directory}/start"`,
    );
    expect(html).toContain('method="post"');
    expect(html).toContain('name="_csrf" value="csrf"');
    expect(html).toContain("Each application needs your approval to use a connection.");
    expect(html).not.toContain("client_secret");
    expect(html).not.toContain("refresh_token");
  });
  it("gives setup guidance without offering a disabled connection", () => {
    const html = render({ connectionOptions: [] });
    expect(html).toContain("Ask your administrator to enable a connected app");
    expect(html).not.toContain(`/connections/${directory}/start`);
  });
  it("shows reconnect with owner-selected connection and a separate revocation warning", () => {
    const html = render({
      operationId: "connection_read",
      data: {
        id: directory,
        connector_id: directory,
        status: "reconnect_required",
        scopes: ["openid", "provider.documents.read"],
      },
      connectionOptions: [{ id: directory, name: "Calendar" }],
      connectionError: "This connection request expired.",
    });
    expect(html).toContain('name="reconnect_id"');
    expect(html).toContain("Existing agent approvals become invalid");
    expect(html).toContain("Provider-granted scopes:");
    expect(html).toContain("provider.documents.read");
    expect(html).toContain("Application approval is separate");
    expect(html).toContain("Already delivered provider tokens");
    expect(html).toContain('role="alert"');
  });
});

it("offers generation-bound reconnect from the connection list for an existing account", () => {
  const connection = "31b5dfc8-74e8-40a2-9b66-0fd04fb0d4ce";
  const html = renderToStaticMarkup(
    <CustomerWorkspace
      page={{
        ...page,
        operationId: "connection_list",
        connectionOptions: [{ id: directory, name: "Gmail" }],
        data: {
          items: [
            {
              id: connection,
              connector_id: directory,
              account_subject: "account-subject",
              status: "ready",
            },
          ],
        },
      }}
      operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
      submit={async () => ({ ok: true })}
      refresh={async () => {}}
    />,
  );
  expect(html).toContain('name="reconnect_id" value="' + connection + '"');
  expect(html).toContain("Reconnect account");
  expect(html).toContain("Connect another account");
  expect(html).toContain("<details");
  expect(html).not.toContain("Filter loaded results");
  expect(html).not.toContain("on this page</strong>");
});
