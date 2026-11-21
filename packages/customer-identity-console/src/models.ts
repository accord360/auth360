import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
/** Safe display models; hosts own authentication and transport. */
export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };
export interface Action {
  id: string;
  label: string;
  params: Record<string, string>;
  defaults: Record<string, Json>;
  native: boolean;
  impact?: string;
  choices?: Record<string, { id: string; name: string }[]>;
}
export interface Page {
  applicationAuthentication?: {
    state: "available" | "unavailable";
    required?: boolean;
    directoryAllows?: boolean;
    revision?: number;
    canEdit?: boolean;
  };
  connectedAppId?: string;
  selectedProvider?: string;
  title: string;
  accountName?: string;
  operationId: string;
  directoryName?: string;
  directories: { id: string; name: string }[];
  /** Exact hosted callback supplied by the trusted host configuration. */
  providerCallbackUrl?: string;
  appearance?: Appearance;
  protocol?: {
    state: "available" | "unavailable";
    issuer?: string;
    grants: string[];
    tokenEndpoint?: string;
    authorizationEndpoint?: string;
    checks?: { title: string; message: string; href?: string }[];
  };
  integrations?: {
    state: "available" | "forbidden" | "unavailable";
    agents: {
      id: string;
      name: string;
      clientId: string;
      enabled: boolean;
      services: { id: string; name: string; scopes: string[]; seconds: number; enabled: boolean }[];
    }[];
  };
  overview?: {
    label: string;
    href: string;
    state: "available" | "unavailable" | "forbidden";
    data?: Json;
  }[];
  themePath?: string;
  path: string;
  directory?: string;
  admin: boolean;
  data: Json;
  actions: Action[];
  navigation: { label: string; href: string }[];
  csrf: string;
  identity: string;
  browserCsrf: string;
  connectionOptions?: { id: string; name: string }[];
  connectionError?: string;
  providers: { id: string; name: string }[];
  filters: string[];
  query: Record<string, string>;
}
