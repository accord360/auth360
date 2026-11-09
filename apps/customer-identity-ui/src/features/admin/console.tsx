import { publicPath } from "../../lib/base-path";
import { mountPage } from "../../lib/mount-page";
import { useRouter } from "@tanstack/react-router";
import { ManagementConsole } from "@auth360/customer-identity-console";
import { operations } from "../../lib/operations";
import { submitAction } from "../../server/console.functions";
import type { Page } from "../../server/console.server";
import { accessHistoryContent } from "../hosted/access-history";
/** Host boundary: only this app knows server functions and its CSRF session. */
export function AdministratorConsole({ page }: { page: Page }) {
  const router = useRouter();
  return (
    <ManagementConsole
      page={mountPage(page)}
      content={accessHistoryContent(page)}
      routes={{
        admin: publicPath("/admin"),
        customer: publicPath("/identity-directories"),
        native: publicPath("/native"),
      }}
      operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
      submit={(action, body) =>
        submitAction({ data: { id: action.id, params: action.params, body, csrf: page.csrf } })
      }
      refresh={async () => {
        await router.invalidate();
      }}
    />
  );
}
