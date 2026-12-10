import { withLocale } from "@auth360/ui-localization/server";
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
    withLocale(request, () =>
      traced(request, () => secureRequest(request, (safe) => handle(safe, options))),
    ),
});
