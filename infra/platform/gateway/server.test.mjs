import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createGateway, targetFor, productCookies } from "./server.mjs";
const id = "11111111-1111-4111-8111-111111111111";
const mount = `/customer-identity/${id}`;
test("only registered canonical routes resolve, including after retirement", () => {
  assert.equal(targetFor(mount + "/admin", [id]).host, `customer-${id}-ui`);
  assert.equal(targetFor(mount + "/admin", []), undefined);
  assert.equal(targetFor("/customer-identity/evil.test/admin", [id]), undefined);
  assert.equal(targetFor("/workforce-identity/admin", [id]), undefined);
  assert.equal(targetFor("/workspaces", []).host, "platform-ui");
  assert.equal(targetFor("/customer-identity/platform-auth/admin/login", []), undefined);
});
test("gateway streams product responses without forwarding platform credentials or accepting platform cookies", async () => {
  let observed;
  const product = http.createServer((req, res) => {
    observed = req.headers;
    res.setHeader("Set-Cookie", [
      `customer_ui_admin=value; Path=${mount}/; HttpOnly`,
      "platform_session=bad; Path=/; HttpOnly",
      "auth360_appearance=dark.indigo; Path=/; HttpOnly",
    ]);
    res.end("product alive");
  });
  await new Promise((done) => product.listen(0, "127.0.0.1", done));
  const gateway = createGateway({
    loadInventory: async () => [id],
    origin: "http://localhost",
    resolve: (path, ids) => {
      const target = targetFor(path, ids);
      return target && { ...target, host: "127.0.0.1", port: product.address().port };
    },
  });
  await new Promise((done) => gateway.listen(0, "127.0.0.1", done));
  try {
    const result = await new Promise((resolve, reject) => {
      http
        .get(
          {
            hostname: "127.0.0.1",
            port: gateway.address().port,
            path: mount + "/admin",
            headers: {
              Host: "localhost",
              Authorization: "Bearer platform-secret",
              Cookie:
                "platform_session=secret; customer_ui_admin=product; customer_proof_admin_login=proof; auth360_appearance=dark.indigo",
              "X-Auth360-Bff": "secret",
            },
          },
          (res) => {
            let body = "";
            res.on("data", (c) => (body += c));
            res.on("end", () => resolve({ body, headers: res.headers, status: res.statusCode }));
          },
        )
        .on("error", reject);
    });
    assert.equal(result.status, 200);
    assert.equal(result.body, "product alive");
    assert.equal(observed.authorization, undefined);
    assert.equal(observed["x-auth360-bff"], undefined);
    assert(!observed.cookie.includes("platform_session"));
    assert(observed.cookie.includes("customer_proof_admin_login"));
    assert.equal(result.headers["set-cookie"].length, 2);
    assert(!productCookies("platform_session=x").length);
  } finally {
    gateway.closeAllConnections();
    product.closeAllConnections();
    await Promise.all([new Promise((d) => gateway.close(d)), new Promise((d) => product.close(d))]);
  }
});
