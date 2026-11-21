import { createContext, useContext, useEffect, type ReactNode } from "react";
import { createStore } from "zustand/vanilla";
import { useStore } from "zustand";
import { z } from "zod";
import type { Palette } from "@/lib/theme";

const preferences = z.object({
  sidebarWidth: z.number().int().min(256).max(400),
  activeRealms: z.record(z.string(), z.string().regex(/^rlm_[A-Za-z0-9_-]+$/)),
});
const storageKey = "auth360-console-preferences";
type ConsoleState = {
  sidebarScroll: Record<string, number>;
  setSidebarScroll: (context: string, top: number) => void;
  sidebarWidth: number;
  preferencesReady: boolean;
  sidebarOpen: boolean;
  unsavedChanges: (() => boolean) | null;
  setUnsavedChanges: (check: (() => boolean) | null) => void;
  activeRealms: Record<string, string>;
  dark: boolean;
  palette: Palette;
  setSidebarWidth: (width: number) => void;
  setSidebarOpen: (open: boolean) => void;
  rememberRealm: (context: string, realmId: string) => void;
  setAppearance: (appearance: { dark?: boolean; palette?: Palette }) => void;
};

// Constructed by getRouter for each SSR request and browser app instance.
export function createConsoleStore() {
  return createStore<ConsoleState>()((set) => ({
    sidebarScroll: {},
    setSidebarScroll: (context, top) =>
      set((state) => ({ sidebarScroll: { ...state.sidebarScroll, [context]: top } })),
    sidebarWidth: 256,
    preferencesReady: false,
    sidebarOpen: true,
    unsavedChanges: null,
    setUnsavedChanges: (unsavedChanges) => set({ unsavedChanges }),
    activeRealms: {},
    dark: false,
    palette: "emerald",
    setSidebarWidth: (width) =>
      set({ sidebarWidth: Math.round(Math.min(400, Math.max(256, width))) }),
    setSidebarOpen: (sidebarOpen) => set({ sidebarOpen }),
    rememberRealm: (context, realmId) =>
      set((state) => ({ activeRealms: { ...state.activeRealms, [context]: realmId } })),
    setAppearance: (appearance) => set(appearance),
  }));
}
type ConsoleStore = ReturnType<typeof createConsoleStore>;
const ConsoleStoreContext = createContext<ConsoleStore | null>(null);
export function ConsoleStoreProvider({
  store,
  children,
}: {
  store: ConsoleStore;
  children: ReactNode;
}) {
  useEffect(() => {
    try {
      const saved = preferences.safeParse(JSON.parse(localStorage.getItem(storageKey) ?? "null"));
      if (saved.success)
        store.setState({
          ...saved.data,
          activeRealms: { ...saved.data.activeRealms, ...store.getState().activeRealms },
        });
    } catch {
      /* Preferences are optional. */
    }
    store.setState({ preferencesReady: true });
    const save = ({ sidebarWidth, activeRealms }: ConsoleState) => {
      document.documentElement.style.setProperty("--console-sidebar-width", `${sidebarWidth}px`);
      try {
        localStorage.setItem(storageKey, JSON.stringify({ sidebarWidth, activeRealms }));
      } catch {
        /* Preferences are optional. */
      }
    };
    save(store.getState());
    return store.subscribe(save);
  }, [store]);
  return <ConsoleStoreContext.Provider value={store}>{children}</ConsoleStoreContext.Provider>;
}
export function useConsoleStore<T>(selector: (state: ConsoleState) => T) {
  const store = useContext(ConsoleStoreContext);
  if (!store) throw new Error("ConsoleStoreProvider is required.");
  return useStore(store, selector);
}
