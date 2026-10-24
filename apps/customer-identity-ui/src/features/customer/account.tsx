import type { Page } from "../../server/console.server";
import { Console } from "../shared/console";
/** Directory-local customer presentation shares visuals, not administrator authority. */
export function CustomerConsole({ page }: { page: Page }) {
  return <Console page={page} />;
}
