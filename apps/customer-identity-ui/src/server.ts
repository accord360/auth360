import {
  createServerEntry,
  createStartHandler,
  defaultStreamHandler,
} from "@tanstack/react-start/server";
import { traced } from "./server/telemetry.server";
import { secureRequest } from "./server/security/request.server";
const handle = createStartHandler(defaultStreamHandler);
export default createServerEntry({
  fetch: (request, options) =>
    traced(request, () => secureRequest(request, (safe) => handle(safe, options))),
});
