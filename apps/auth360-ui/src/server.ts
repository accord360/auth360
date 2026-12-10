import { withLocale } from "@auth360/ui-localization/server";
import {
  createServerEntry,
  createStartHandler,
  defaultStreamHandler,
} from "@tanstack/react-start/server";
import { secureRequest } from "./server/platform.server";
const handle = createStartHandler(defaultStreamHandler);
export default createServerEntry({
  fetch: (request, options) =>
    withLocale(request, () => secureRequest(request, (safe) => handle(safe, options))),
});
