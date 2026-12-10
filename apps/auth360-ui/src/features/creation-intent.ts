import { msg } from "@auth360/ui-localization";
// Only non-secret form intent lives in this tab; credentials never enter this store.
export type CreationIntent = {
  workspace: string;
  name: string;
  administrator_identifier: string;
  idempotency_key: string;
};
export const intentKey = (workspace: string) => `auth360:create:${workspace}`;
export function readIntent(
  storage: Pick<Storage, "getItem">,
  workspace: string,
): CreationIntent | null {
  const raw = storage.getItem(intentKey(workspace));
  if (!raw) return null;
  const value = JSON.parse(raw) as Partial<CreationIntent>;
  if (
    value.workspace !== workspace ||
    typeof value.name !== "string" ||
    typeof value.administrator_identifier !== "string" ||
    typeof value.idempotency_key !== "string" ||
    !/^[a-f\d-]{36}$/i.test(value.idempotency_key)
  )
    throw new Error(msg("invalidSavedRequest"));
  return value as CreationIntent;
}
export function saveIntent(storage: Pick<Storage, "getItem" | "setItem">, intent: CreationIntent) {
  const prior = readIntent(storage, intent.workspace);
  if (prior && JSON.stringify(prior) !== JSON.stringify(intent))
    throw new Error(msg("resolvePriorRequestBeforeEditing"));
  storage.setItem(intentKey(intent.workspace), JSON.stringify(intent));
}
