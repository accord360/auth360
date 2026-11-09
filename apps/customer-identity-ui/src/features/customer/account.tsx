import { publicPath } from "../../lib/base-path";
import { mountPage } from "../../lib/mount-page";
import { useRouter } from "@tanstack/react-router";
import { CustomerWorkspace } from "@auth360/customer-identity-console";
import { operations } from "../../lib/operations";
import { submitAction } from "../../server/console.functions";
import type { Page } from "../../server/console.server";
import { accessHistoryContent } from "../hosted/access-history";
/** Directory-scoped host: credentials and API access remain server-owned. */
export function CustomerConsole({ page }: { page: Page }) {
  const router = useRouter();
  return (
    <CustomerWorkspace
      page={mountPage(page)}
      content={accessHistoryContent(page)}
      routes={{ customer: publicPath("/identity-directories"), native: publicPath("/native") }}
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
