import { NativePlatformShell } from "../features/native-platform-shell";
import type { Appearance } from "@auth360/identity-core-ui/lib/theme";
import { renderToStaticMarkup } from "react-dom/server";
import { CopyValue, Field, FieldLabel, FieldDescription } from "@auth360/identity-core-ui";
import css from "../styles/app.css?url";
export function handoffPage(
  workspace: string,
  password?: string,
  appearance: Appearance = { mode: "light", palette: "emerald" },
) {
  return (
    "<!doctype html>" +
    renderToStaticMarkup(
      <html lang="en" data-theme={appearance.mode} data-palette={appearance.palette}>
        <head>
          <meta charSet="utf-8" />
          <meta name="viewport" content="width=device-width" />
          <title>Initial administrator handoff · Auth360</title>
          <link rel="stylesheet" href={css} />
          <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
        </head>
        <body className="bg-background text-foreground">
          <NativePlatformShell workspace={workspace}>
            <h1 className="text-3xl font-semibold">
              {password ? "Initial administrator password" : "Initial password unavailable"}
            </h1>
            {password ? (
              <>
                <p className="my-6">
                  This password has now been consumed. Save it before leaving this page. Sign in to
                  the independent Customer Identity console and change it there.
                </p>
                <Field>
                  <FieldLabel>One-time password</FieldLabel>
                  <CopyValue native label="Initial administrator password" value={password} />
                  <FieldDescription>
                    Select the value and use your browser’s copy command. It cannot be retrieved
                    again.
                  </FieldDescription>
                </Field>
              </>
            ) : (
              <p className="my-6">
                The password may have expired or already been consumed. It is never regenerated over
                an initialized server. Use the Customer Identity operator recovery procedure.
              </p>
            )}
            <p className="mt-6">
              Workspace roles do not grant product administrator sessions. Keep this credential with
              the intended product administrator.
            </p>
            <a
              className="mt-8 inline-block text-primary underline"
              href={`/workspaces/${workspace}`}
            >
              Return to workspace
            </a>
          </NativePlatformShell>
        </body>
      </html>,
    )
  );
}
