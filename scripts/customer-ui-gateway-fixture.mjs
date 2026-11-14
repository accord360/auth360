// Fixture listeners are owned and terminated by customer-ui-smoke.py.
import { createGateway, targetFor } from "../infra/platform/gateway/server.mjs";
const id = process.env.CUSTOMER_UI_TEST_DEPLOYMENT;
const server = createGateway({
  origin: process.env.CUSTOMER_UI_PUBLIC_ORIGIN,
  loadInventory: async () => [id],
  resolve: (path, inventory) => {
    const target = targetFor(path, inventory);
    return target?.mount
      ? { ...target, host: "127.0.0.1", port: Number(process.env.PORT) }
      : undefined;
  },
});
server.listen(Number(new URL(process.env.CUSTOMER_UI_PUBLIC_ORIGIN).port), "127.0.0.1");
process.on("SIGTERM", () => server.close());
