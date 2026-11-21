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

it("reads the callback from the terminal when the copied command uses stdin for Python", () => {
  const snippet = integrationExample({
    issuer: "https://issuer.example",
    authorizationEndpoint: "https://issuer.example/oauth/authorize",
    tokenEndpoint: "https://issuer.example/oauth/token",
    clientId: "cli_example",
    confidential: false,
    machine: false,
    audience: "https://api.example",
    scope: "api:read",
    callback: "http://localhost:4321",
  });
  const output = execFileSync(
    "python3",
    [
      "-c",
      `import os, pty, select, signal, sys, time
command = sys.stdin.read()
pid, terminal = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "-c", command])
output = b""
sent = False
try:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if not select.select([terminal], [], [], 0.1)[0]:
            continue
        try:
            chunk = os.read(terminal, 65536)
        except OSError:
            break
        if not chunk:
            break
        output += chunk
        if b"callback URL (hidden): " in output and not sent:
            os.write(terminal, b"http://localhost:4321/?code=private-test-code&state=wrong-state\\n")
            sent = True
    assert sent, output.decode()
    assert b"Authorization failed or state did not match" in output, output.decode()
    assert b"private-test-code" not in output, "Callback code was echoed"
    print("Callback read privately; invalid state rejected")
finally:
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
    os.close(terminal)
`,
    ],
    { input: snippet, encoding: "utf8", timeout: 12000 },
  );
  expect(output).toContain("Callback read privately; invalid state rejected");
});
