import { execFileSync } from "node:child_process";
import { expect, it } from "vite-plus/test";
import { integrationExample, type IntegrationConfig } from "./integration-example";

it.each([true, false])(
  "generates valid Python for machine=%s without making metadata executable",
  (machine) => {
    const config: IntegrationConfig = {
      issuer: "https://issuer.example/realms/finsnap",
      authorizationEndpoint: "https://issuer.example/realms/finsnap/oauth/authorize",
      tokenEndpoint: "https://issuer.example/realms/finsnap/oauth/token",
      clientId: "cli_example",
      confidential: machine,
      machine,
      audience: 'https://api.example/"; $(touch /tmp/should-never-run); `id`',
      scope: "scope\nPY\nprint('must remain data')\n#",
      callback: "http://127.0.0.1:4321/callback?quoted=%27",
    };
    const snippet = integrationExample(config);
    const python = snippet.slice("python3 - <<'PY'\n".length, -"\nPY".length);
    const metadata = execFileSync(
      "python3",
      [
        "-c",
        "import ast,json,sys; tree=ast.parse(sys.stdin.read()); assignment=next(node for node in tree.body if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name) and node.targets[0].id=='config'); print(json.dumps(json.loads(ast.literal_eval(assignment.value.args[0]))))",
      ],
      { input: python, encoding: "utf8" },
    );
    expect(JSON.parse(metadata)).toEqual(config);
    expect(python).toContain("secrets.token_urlsafe(64)");
    expect(python).toContain("opener = build_opener(NoRedirect())");
  },
);
