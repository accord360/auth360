import { createContext, useContext, type ReactNode } from "react";
const TextContext = createContext<(value: string) => string>((value) => value);
/** Hosts own catalogs and locale; primitives only accept a text resolver. */
export function UIStrings({
  translate,
  children,
}: {
  translate: (value: string) => string;
  children: ReactNode;
}) {
  return <TextContext.Provider value={translate}>{children}</TextContext.Provider>;
}
export function useUIStrings() {
  return useContext(TextContext);
}
