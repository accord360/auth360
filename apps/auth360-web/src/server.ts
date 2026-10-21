import {
  createServerEntry,
  createStartHandler,
  defaultStreamHandler,
} from "@tanstack/react-start/server";
import { secureRequest } from "./server/security.server";

const handle = createStartHandler(defaultStreamHandler);
export default createServerEntry({
  fetch: (request, options) =>
    secureRequest(request, (safeRequest) => handle(safeRequest, options)),
});
