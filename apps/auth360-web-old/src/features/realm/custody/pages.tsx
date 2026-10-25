import { useState } from "react";
import { useRouter } from "@tanstack/react-router";
import { ConsoleShell } from "@/components/console-shell";
import { Button } from "@auth360/identity-core-ui/components/button";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@auth360/identity-core-ui/components/table";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";
import { realmHref } from "@/lib/client-schema";
import { getCustody, getSecretMetadata, changeSecretLifecycle } from "@/server/custody.functions";
import { activateSigningKey } from "@/server/realm.functions";

export function CustodyPage({ data }: { data: Awaited<ReturnType<typeof getCustody>> }) {
  const scope = { tenantId: data.realm.tenantId, realmId: data.realm.summary.realm.id };
  const base = realmHref(scope);
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  return (
    <ConsoleShell data={data.realm.console}>
      <header className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-3xl font-semibold">Keys and Credentials</h1>
        {data.metadata.secret_storage_available && (
          <Button asChild>
            <a href={`${base}/secrets/new`}>Store Credential</a>
          </Button>
        )}
      </header>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Signing Keys</h2>
        <p className="text-muted-foreground">
          Backend: {data.metadata.signing_backend}. Retiring keys remain available for token
          verification through their overlap window.
        </p>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Key ID</TableHead>
              <TableHead>Backend</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Verification Until</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.metadata.signing_keys.map((key) => (
              <TableRow key={key.id}>
                <TableCell>{key.kid}</TableCell>
                <TableCell>{key.backend_kind}</TableCell>
                <TableCell>{key.status}</TableCell>
                <TableCell>{key.verify_until ?? "While active"}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        <Button
          disabled={pending || data.metadata.signing_backend === "none"}
          onClick={async () => {
            setPending(true);
            setError(null);
            try {
              const result = await activateSigningKey({ data: scope });
              setError(result.error);
              if (!result.error) await router.invalidate();
            } catch {
              setError("Unable to rotate the signing key. Try again.");
            } finally {
              setPending(false);
            }
          }}
        >
          {pending ? "Rotating…" : "Rotate Signing Key"}
        </Button>
        {error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
      </section>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <h2 className="text-xl font-semibold">Stored Credentials</h2>
        {!data.metadata.secret_storage_available && (
          <p>
            Encrypted credential storage is unavailable. Ask your deployment administrator to
            configure production custody.
          </p>
        )}
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Label</TableHead>
              <TableHead>Purpose</TableHead>
              <TableHead>Version</TableHead>
              <TableHead>Status</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.directory.items.map((item) => (
              <TableRow key={item.id}>
                <TableCell>
                  <a
                    className="font-medium underline underline-offset-4"
                    href={`${base}/secrets/${item.id}`}
                  >
                    {item.label}
                  </a>
                </TableCell>
                <TableCell>{item.purpose.replaceAll("_", " ")}</TableCell>
                <TableCell>{item.active_version}</TableCell>
                <TableCell>{item.status}</TableCell>
              </TableRow>
            ))}
            {!data.directory.items.length && (
              <TableRow>
                <TableCell colSpan={4}>No stored credentials.</TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
        {data.directory.next_cursor && (
          <Button asChild variant="outline">
            <a href={`${base}/secrets?cursor=${encodeURIComponent(data.directory.next_cursor)}`}>
              Next Page
            </a>
          </Button>
        )}
      </section>
    </ConsoleShell>
  );
}
export function SecretPage({ data }: { data: Awaited<ReturnType<typeof getSecretMetadata>> }) {
  const scope = { tenantId: data.realm.tenantId, realmId: data.realm.summary.realm.id };
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const act = async (action: "rewrap" | "retire") => {
    setPending(true);
    setError(null);
    try {
      const result = await changeSecretLifecycle({
        data: { ...scope, secretId: data.item.id, revision: data.item.revision, action },
      });
      setError(result.error);
      if (!result.error) await router.invalidate();
    } catch {
      setError("Unable to update this credential. Reload and try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <ConsoleShell data={data.realm.console}>
      <h1 className="text-3xl font-semibold">{data.item.label}</h1>
      <section className="space-y-4 rounded-xl border bg-card p-6">
        <CopyValue value={data.item.id} label="Credential ID" />
        <dl className="grid gap-3">
          <div>
            <dt>Purpose</dt>
            <dd>{data.item.purpose.replaceAll("_", " ")}</dd>
          </div>
          <div>
            <dt>Version</dt>
            <dd>{data.item.active_version}</dd>
          </div>
          <div>
            <dt>Status</dt>
            <dd>{data.item.status}</dd>
          </div>
        </dl>
        <p className="text-muted-foreground">
          Stored values cannot be retrieved from the console. Replacement creates a new version.
          Rewrapping keeps the credential value unchanged.
        </p>
        {data.item.status === "active" && (
          <div className="flex flex-wrap gap-3">
            <Button asChild>
              <a href={`${realmHref(scope)}/secrets/${data.item.id}/replace`}>Replace Credential</a>
            </Button>
            <Button variant="outline" disabled={pending} onClick={() => act("rewrap")}>
              Rewrap Credential
            </Button>
            <Button variant="destructive" disabled={pending} onClick={() => act("retire")}>
              Retire Credential
            </Button>
          </div>
        )}
        {error && (
          <p role="alert" className="text-destructive">
            {error}
          </p>
        )}
      </section>
    </ConsoleShell>
  );
}
