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
  component: Page,
});
function Page() {
  const result = Route.useLoaderData();
  const Console = result.page?.admin ? AdministratorConsole : CustomerConsole;
  return result.page ? (
    <Console key={`${result.page.identity}:${result.page.path}`} page={result.page} />
  ) : (
    <main className="mx-auto max-w-xl p-10">
      <h1 className="text-2xl">Page unavailable</h1>
      <p role="alert" className="my-5">
        {result.error}
      </p>
      <a href="/">Return home</a>
    </main>
  );
}
