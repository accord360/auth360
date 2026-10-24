/** Safe display models; hosts own authentication and transport. */
export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
export interface Action {
  id: string;
  label: string;
  params: Record<string, string>;
  defaults: Record<string, Json>;
  native: boolean;
}
export interface Page {
  title: string;
  operationId: string;
  directoryName?: string;
  directories: { id: string; name: string }[];
  /** Exact hosted callback supplied by the trusted host configuration. */
  providerCallbackUrl?: string;
  appearance?: { mode: "light" | "dark"; palette: "emerald" | "indigo" | "amber" | "slate" };
  protocol?: {
    state: "available" | "unavailable";
    issuer?: string;
    grants: string[];
    tokenEndpoint?: string;
    authorizationEndpoint?: string;
    checks?: { title: string; message: string; href?: string }[];
  };
  overview?: {
    label: string;
    href: string;
    state: "available" | "unavailable" | "forbidden";
    data?: Json;
  }[];
  path: string;
  directory?: string;
  admin: boolean;
  data: Json;
  actions: Action[];
  navigation: { label: string; href: string }[];
  csrf: string;
  identity: string;
  browserCsrf: string;
  providers: { id: string; name: string }[];
  filters: string[];
  query: Record<string, string>;
}
