import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createRouter } from "@tanstack/react-router";
import { createConsoleStore, ConsoleStoreProvider } from "./stores/console-store";
import { routeTree } from "./routeTree.gen";

export function getRouter() {
  // A new router and QueryClient for every SSR request; never share user data.
  const consoleStore = createConsoleStore();
  const queryClient = new QueryClient({
    defaultOptions: { queries: { staleTime: 30_000, retry: false } },
  });
  return createRouter({
    routeTree,
    context: { queryClient },
    scrollRestoration: true,
    defaultPreload: "intent",
    Wrap: ({ children }) => (
      <ConsoleStoreProvider store={consoleStore}>
        <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
      </ConsoleStoreProvider>
    ),
  });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof getRouter>;
  }
}
