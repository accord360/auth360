import { msg } from "@auth360/ui-localization";
import { publicPath } from "../lib/base-path";
import { workflows, actionNames } from "@auth360/customer-identity-console/workflows";
import { createFileRoute } from "@tanstack/react-router";
import { getPage } from "../server/console.functions";
import { AdministratorConsole } from "../features/admin/console";
import { CustomerConsole } from "../features/customer/account";
export const Route = createFileRoute("/$")({
  loader: ({ location }) =>
    getPage({
      data: {
        path: location.pathname,
        cursor: new URLSearchParams(location.searchStr).get("cursor") ?? undefined,
        query: Object.fromEntries(new URLSearchParams(location.searchStr)),
      },
    }),
  head: ({ loaderData }) => {
    const page = loaderData?.page;
    const name = page
      ? (page.query.action && actionNames[page.query.action]) ||
        (page.selectedProvider ? page.title : workflows[page.operationId]?.title) ||
        page.title
      : msg("pageUnavailable");
    return {
      meta: [
        {
          title: msg("customerIdentityTitleParts", {
            v0: name,
            v1: page?.directoryName ? " · " + page.directoryName : "",
          }),
        },
      ],
    };
  },
  component: Page,
});
function Page() {
  const result = Route.useLoaderData();
  const Console = result.page?.admin ? AdministratorConsole : CustomerConsole;
  return result.page ? (
    <Console key={`${result.page.identity}:${result.page.path}`} page={result.page} />
  ) : (
    <main className="mx-auto max-w-xl p-10">
      <h1 className="text-2xl">{msg("pageUnavailable")}</h1>
      <p role="alert" className="my-5">
        {result.error}
      </p>
      <a href={publicPath("/")}>{msg("returnHome")}</a>
    </main>
  );
}
