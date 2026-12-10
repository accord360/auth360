import { messageRef, msg, localized, fieldLabel } from "@auth360/ui-localization";
import { ViewerInstant, instantDate } from "@auth360/ui-localization/instant";
import { useState, type ReactNode } from "react";
import { ArrowUpRight, ArrowRight, Search } from "lucide-react";
import { CopyValue, Panel, StatusBadge, ActionDialog } from "@auth360/identity-core-ui";
import { EditForm, actionDescription, type Operation, type Submit } from "./form";
import { destructive } from "./workflows";
import type { Action, Json } from "./models";
export const label = (value: string) =>
  value === "authorization_duration_seconds" ? msg("approvalDurationSeconds") : fieldLabel(value);
export const text = (v: unknown): string =>
  v == null
    ? "—"
    : typeof v === "object"
      ? Array.isArray(v)
        ? v.map(text).join(", ")
        : msg("configured")
      : typeof v === "string" || typeof v === "number" || typeof v === "boolean"
        ? String(v)
        : "—";
export const record = (v: unknown) =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, Json>) : {};
export const rowName = (r: Record<string, Json>) =>
  text(r.name ?? r.display_name ?? r.identifier ?? r.user_id ?? r.id ?? msg("record"));
const technical = (key: string) =>
  /(^id$|_id$|revision|issuer|uri|url|fingerprint|thumbprint|public_key)/.test(key);
const titles: Record<string, string> = localized({
  signup_policy: messageRef("registration"),
  has_secret: messageRef("clientSecretConfigured"),
  client_id: messageRef("clientId"),
  kind: messageRef("type"),
  enabled: messageRef("status"),
  identity_directory_id: messageRef("directory"),
  created_at: messageRef("created"),
  expires_at: messageRef("expires"),
  occurred_at_seconds: messageRef("timeYourTimeZone"),
  actor_id: messageRef("actorId"),
  target_id: messageRef("targetId"),
  plane: messageRef("auditAttributionPlane"),
});
export function Value({ value, field }: { value: Json | undefined; field?: string }) {
  if (
    field &&
    /(?:_at|_at_seconds|_until|_until_seconds)$/.test(field) &&
    (typeof value === "string" || typeof value === "number") &&
    instantDate(value)
  )
    return <ViewerInstant value={value} />;
  if (value === null || value === undefined)
    return <span className="text-muted-foreground">—</span>;
  if (field === "plane" && typeof value === "string") {
    const planes: Record<string, string> = {
      administrator: msg("auditPlaneAdministrator"),
      customer: msg("auditPlaneCustomer"),
      protocol: msg("auditPlaneProtocol"),
      federation: msg("auditPlaneFederation"),
    };
    return <span>{planes[value] ?? value}</span>;
  }
  if (value === "invite_only") return <StatusBadge value="invite_only" />;
  if (typeof value === "boolean") return <StatusBadge value={value ? "enabled" : "disabled"} />;
  if (Array.isArray(value))
    return value.length ? (
      <div className="value-list">
        {value.map((v, i) => (
          <span key={i}>
            <Value value={v} field={field} />
          </span>
        ))}
      </div>
    ) : (
      <span className="text-muted-foreground">{msg("none")}</span>
    );
  if (typeof value === "object")
    return (
      <dl className="detail-fields">
        {Object.entries(value)
          .filter(([k]) => !k.startsWith("__"))
          .map(([k, v]) => (
            <div key={k}>
              <dt>{titles[k] ?? label(k)}</dt>
              <dd>
                <Value
                  field={k}
                  value={
                    k === "has_secret" && typeof v === "boolean"
                      ? v
                        ? "Configured"
                        : "Not configured"
                      : v
                  }
                />
              </dd>
            </div>
          ))}
      </dl>
    );
  if (
    ["active", "suspended", "pending", "retired", "open", "closed", "disabled", "revoked"].includes(
      String(value),
    )
  )
    return <StatusBadge value={String(value)} />;
  return <span className="break-words">{String(value)}</span>;
}
/** Creation workflows have an addressable page; short edits retain their dialog. */
export function usesActionPage(action: Action): boolean {
  if (action.id === "agent_binding_create" && action.defaults.expected_revision) return false;
  return (
    !action.native &&
    (/(^|_)create($|_)/.test(action.id) || /client_update|provider_update/.test(action.id))
  );
}
export function ActionControl({
  action,
  target,
  op,
  submit,
  afterSave,
  path,
  nativeBase,
}: {
  action: Action;
  target: string;
  op: Operation;
  submit: Submit;
  afterSave: () => Promise<void>;
  path: string;
  nativeBase: string;
}) {
  const [open, setOpen] = useState(false);
  if (action.native)
    return (
      <a
        className="console-button"
        href={`${nativeBase}/${action.id}?${new URLSearchParams({ ...action.params, ...(action.defaults.expected_revision ? { revision: text(action.defaults.expected_revision) } : {}) })}`}
      >
        {action.label}
        <ArrowUpRight size={14} />
      </a>
    );
  if (usesActionPage(action))
    return (
      <a className="console-button" href={`${path}?action=${action.id}`}>
        {action.label}
        <ArrowRight size={14} />
      </a>
    );
  return (
    <ActionDialog
      label={action.label}
      description={
        action.impact
          ? action.impact
          : destructive(action.id)
            ? msg("confirmDestructiveAction", { v0: action.label.toLowerCase(), v1: target })
            : actionDescription(action)
      }
      open={open}
      onOpenChange={setOpen}
      destructive={destructive(action.id)}
    >
      <EditForm
        action={action}
        op={op}
        onSubmit={submit}
        reloadHref={path}
        onDone={() => {
          setOpen(false);
          void afterSave();
        }}
      />
    </ActionDialog>
  );
}
export function Empty({
  title,
  description,
  icon,
  actions,
}: {
  title: string;
  description: string;
  icon?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <span className="empty-icon">{icon ?? <Search size={25} />}</span>
      <h2>{title}</h2>
      <p>{description}</p>
      {actions && <div className="empty-actions">{actions}</div>}
    </div>
  );
}
export function Collection({
  items,
  columns,
  search,
  clearSearch,
  actionControl,
}: {
  items: Record<string, Json>[];
  columns: string[];
  search: string;
  clearSearch: () => void;
  actionControl: (a: Action, target?: string) => ReactNode;
}) {
  const shown = items.filter((r) =>
    Object.entries(r)
      .filter(([k]) => !k.startsWith("__"))
      .some(([, v]) => text(v).toLowerCase().includes(search.toLowerCase())),
  );
  const available = columns.filter((k) => items.some((r) => r[k] !== undefined));
  const cols = available.length
    ? available
    : Object.keys(items[0])
        .filter((k) => !k.startsWith("__") && k !== "revision")
        .slice(0, 3);
  return shown.length ? (
    <div className="table-scroll">
      <table className="entity-table">
        <thead>
          <tr>
            {cols.map((k) => (
              <th key={k}>{titles[k] ?? label(k)}</th>
            ))}
            <th>
              <span className="sr-only">{msg("actions")}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {shown.map((r, i) => (
            <tr key={text(r.id ?? r.user_id ?? i)}>
              {cols.map((k, j) => (
                <td key={k}>
                  {j === 0 && typeof r.__href === "string" ? (
                    <a className="entity-name" href={r.__href}>
                      <span className="entity-avatar" aria-hidden="true">
                        {rowName(r).slice(0, 1).toUpperCase()}
                      </span>
                      <span>
                        {text(r[k])}
                        <small>{msg("viewDetails")}</small>
                      </span>
                    </a>
                  ) : (
                    <Value
                      field={k}
                      value={
                        k.endsWith("_at_seconds") && typeof r[k] === "number"
                          ? (instantDate(Number(r[k]))?.toISOString() ?? "")
                          : r[k]
                      }
                    />
                  )}
                </td>
              ))}
              <td className="row-actions">
                {typeof r.__href === "string" ? (
                  <a href={r.__href} aria-label={msg("openNamedItem", { v0: rowName(r) })}>
                    <ArrowRight size={17} />
                  </a>
                ) : (
                  Array.isArray(r.__actions) &&
                  (r.__actions as unknown as Action[]).map((a) => actionControl(a, rowName(r)))
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  ) : (
    <Empty
      title={msg("noMatchingResults")}
      description={msg("tryAnotherSearchTermOrClearYourSearch")}
      actions={
        <button type="button" className="console-button" onClick={clearSearch}>
          {"Clear search"}
        </button>
      }
    />
  );
}
export function Detail({ object, kind }: { object: Record<string, Json>; kind: string }) {
  const primary = Object.fromEntries(
      Object.entries(object).filter(([k]) => !technical(k) && !k.startsWith("__")),
    ),
    metadata = Object.fromEntries(Object.entries(object).filter(([k]) => technical(k)));
  return (
    <>
      <Panel
        title={
          kind === "admin_client_read"
            ? msg("applicationConfiguration")
            : kind === "provider_read"
              ? msg("providerConfiguration")
              : msg("details")
        }
      >
        <Value value={primary} />
      </Panel>
      {Object.keys(metadata).length > 0 && (
        <Panel
          title={kind === "admin_client_read" ? msg("integrationDetails") : msg("technicalDetails")}
          description={msg("identifiersAndMetadataForIntegrationsAndSupport")}
        >
          <dl className="detail-fields">
            {Object.entries(metadata).map(([k, v]) => (
              <div key={k}>
                <dt>{titles[k] ?? label(k)}</dt>
                <dd>
                  <Value value={v} field={k} />
                  {typeof v === "string" && <CopyValue value={v} />}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>
      )}
    </>
  );
}
