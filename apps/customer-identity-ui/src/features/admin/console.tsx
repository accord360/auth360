import type { Page } from "../../server/console.server";
import { Console } from "../shared/console";
/** Administrator presentation never selects or reuses a customer session. */
export function AdministratorConsole({ page }: { page: Page }) {
  return <Console page={page} />;
}
