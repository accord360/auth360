import { validationErrors, msg } from "@auth360/ui-localization";
import { useEffect, useRef, useState } from "react";
import { useForm } from "@tanstack/react-form";
import { useNavigate, useRouter } from "@tanstack/react-router";
import { z } from "zod";
import {
  Button,
  Field,
  FieldLabel,
  FieldDescription,
  FieldError,
  Input,
} from "@auth360/identity-core-ui";
import {
  createDeployment,
  type Entitlements,
  type ProvisioningContext,
} from "../server/platform.functions";
import { EntitlementPanel } from "./entitlement-panel";
import { intentKey, readIntent, saveIntent, type CreationIntent } from "./creation-intent";
const fields = () =>
  z.object({
    name: z.string().trim().min(1, msg("enterName")).max(120, msg("useAtMost120Characters")),
    administrator_identifier: z.string().email(msg("enterEmailAddress")).max(320),
  });
export function CreateDeployment({
  workspace,
  workspaceName,
  context,
  entitlements,
}: {
  workspace: string;
  workspaceName: string;
  context: ProvisioningContext | null;
  entitlements: Entitlements | null;
}) {
  const [review, setReview] = useState(false);
  const [intent, setIntent] = useState<CreationIntent | null>(null);
  const submitting = useRef(false);
  const activeIntent = useRef<CreationIntent | null>(null);
  const [resumed, setResumed] = useState(false);
  const [error, setError] = useState("");
  const [forbidden, setForbidden] = useState(false);
  const [conflicted, setConflicted] = useState(false);
  const alert = useRef<HTMLParagraphElement>(null);
  const navigate = useNavigate();
  const router = useRouter();
  const form = useForm({
    defaultValues: { name: "", administrator_identifier: "" },
    validators: { onSubmit: fields() },
    onSubmit: async ({ value }) => {
      if (!review) {
        setReview(true);
        return;
      }
      if (!context || forbidden || (!intent && !entitlements?.can_create)) return;
      if (submitting.current) return;
      submitting.current = true;
      setError("");
      try {
        const request = activeIntent.current ??
          intent ?? {
            workspace,
            name: value.name.trim(),
            administrator_identifier: value.administrator_identifier,
            idempotency_key: crypto.randomUUID(),
          };
        // Persist before sending. If persistence fails, no request has been issued.
        saveIntent(sessionStorage, request);
        activeIntent.current = request;
        setIntent(request);
        const result = await createDeployment({ data: request });
        if (result.ok && result.id) {
          sessionStorage.removeItem(intentKey(workspace));
          activeIntent.current = null;
          await navigate({
            to: "/workspaces/$workspaceId",
            params: { workspaceId: workspace },
            hash: `server-${result.id}`,
          });
        } else {
          setError(result.error);
          setForbidden(result.forbidden);
          setConflicted(result.conflict);
          if (!result.uncertain && !result.forbidden && !result.conflict) {
            sessionStorage.removeItem(intentKey(workspace));
            activeIntent.current = null;
            setIntent(null);
          }
          await router.invalidate();
        }
      } catch {
        setError(msg("acceptanceCouldNotBeConfirmedResumeSameRequestBefore"));
      } finally {
        submitting.current = false;
      }
    },
  });
  useEffect(() => {
    try {
      const saved = readIntent(sessionStorage, workspace);
      if (saved) {
        activeIntent.current = saved;
        setIntent(saved);
        setReview(true);
        form.setFieldValue("name", saved.name);
        form.setFieldValue("administrator_identifier", saved.administrator_identifier);
      }
    } catch {
      setError(msg("savedRequestCouldNotBeReadAskOperator"));
      setForbidden(true);
    }
    setResumed(true);
  }, [workspace, form]);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  useEffect(() => {
    if (review) document.getElementById("creation-review-title")?.focus();
  }, [review]);
  const allowed = Boolean(context && !forbidden && resumed && (intent || entitlements?.can_create));
  return (
    <div className="mx-auto max-w-2xl py-4">
      <a className="text-primary" href={`/workspaces/${workspace}`}>
        {msg("backToWorkspaceLink")}
      </a>
      <h1 className="mt-8 text-3xl font-semibold">{msg("createACustomerIdentityServer")}</h1>
      <section className="mt-4 space-y-3" aria-label={msg("understandYourServer")}>
        <h2 className="font-semibold">{msg("stepUnderstandYourServer")}</h2>
        <p>{msg("separateServerForYourApplicationCustomerAuthenticationWith")}</p>
        {!context ? (
          <p role="status">
            {msg("deploymentConfigurationIsUnavailable")}{" "}
            <button
              className="text-primary underline"
              type="button"
              onClick={() => void router.invalidate()}
            >
              {msg("retryConfiguration")}
            </button>{" "}
            {msg("beforeCreatingServer")}
          </p>
        ) : context.backend === "kubernetes" ? (
          <p>{msg("managedCustomerIdentityServerStoppingOrRetiringIt")}</p>
        ) : (
          <p>
            {msg("localDeveloperEnvironmentServerRunsInRootCompose")}{" "}
            <a
              className="text-primary underline"
              href="https://github.com/awwwkshay-org/auth360/blob/main/infra/platform/README.md"
            >
              {msg("localRuntimeAndResetGuide")}
            </a>
            .
          </p>
        )}
      </section>
      <div className="mt-5">
        <EntitlementPanel summary={entitlements} />
      </div>
      <form
        className="mt-8 space-y-6"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          event.stopPropagation();
          const invalid = fields().safeParse(form.state.values);
          void form.handleSubmit();
          if (!invalid.success)
            document
              .getElementById(
                invalid.error.issues[0]?.path[0] === "name"
                  ? "deployment-name"
                  : "administrator-email",
              )
              ?.focus();
        }}
      >
        <h2 className="font-semibold">
          {review ? msg("stepReviewAndCreate") : msg("stepNameServerAndAdministrator")}
        </h2>
        {!review ? (
          <>
            <form.Field name="name">
              {(field) => (
                <Field>
                  <FieldLabel htmlFor="deployment-name">{msg("serverName")}</FieldLabel>
                  <Input
                    id="deployment-name"
                    value={field.state.value}
                    onChange={(e) => field.handleChange(e.target.value)}
                    onBlur={field.handleBlur}
                    aria-invalid={field.state.meta.errors.length > 0}
                    aria-describedby="deployment-name-help deployment-name-error"
                  />
                  <FieldDescription id="deployment-name-help">
                    {msg("recognizableNameUpTo120CharactersItDoes")}
                  </FieldDescription>
                  <FieldError
                    id="deployment-name-error"
                    errors={validationErrors(field.state.meta.errors)}
                  />
                </Field>
              )}
            </form.Field>
            <form.Field name="administrator_identifier">
              {(field) => (
                <Field>
                  <FieldLabel htmlFor="administrator-email">
                    {msg("productAdministratorEmail")}
                  </FieldLabel>
                  <Input
                    id="administrator-email"
                    type="email"
                    autoComplete="email"
                    value={field.state.value}
                    onChange={(e) => field.handleChange(e.target.value)}
                    onBlur={field.handleBlur}
                    aria-invalid={field.state.meta.errors.length > 0}
                    aria-describedby="administrator-email-help administrator-email-error"
                  />
                  <FieldDescription id="administrator-email-help">
                    {msg("youCanChooseYourselfUsingSeparateProductCredentials")}
                  </FieldDescription>
                  <FieldError
                    id="administrator-email-error"
                    errors={validationErrors(field.state.meta.errors)}
                  />
                </Field>
              )}
            </form.Field>
          </>
        ) : (
          <section className="rounded-lg border p-4" aria-label={msg("reviewServer")}>
            <dl className="space-y-2">
              <dt>{msg("workspace")}</dt>
              <dd>{workspaceName}</dd>
              <dt>{msg("serverName")}</dt>
              <dd>{form.state.values.name}</dd>
              <dt>{msg("initialProductAdministrator")}</dt>
              <dd>{form.state.values.administrator_identifier}</dd>
            </dl>
            <p className="mt-3">{msg("afterReadinessRevealInitialPasswordOnceWithin15")}</p>
            {intent ? (
              <p className="mt-3" role="status">
                {msg("priorSubmissionMayHaveBeenAcceptedResumeIt")}
              </p>
            ) : (
              <Button
                type="button"
                variant="outline"
                className="mt-3"
                onClick={() => setReview(false)}
              >
                {msg("editDetails")}
              </Button>
            )}
          </section>
        )}
        {error && (
          <p ref={alert} tabIndex={-1} role="alert" className="text-destructive">
            {error}
          </p>
        )}
        {intent && conflicted && (
          <section className="rounded-lg border p-4" aria-label={msg("requestChanged")}>
            <p>{msg("conflictingCreationRequestHelp")}</p>
            <a className="text-primary underline" href={`/workspaces/${workspace}`}>
              {msg("reviewExistingServers")}
            </a>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                try {
                  sessionStorage.removeItem(intentKey(workspace));
                  activeIntent.current = null;
                  setIntent(null);
                  setConflicted(false);
                  setReview(false);
                  setError("");
                } catch {
                  setError(msg("savedRequestCouldNotBeReadAskOperator"));
                  setForbidden(true);
                }
              }}
            >
              {msg("startNewCreationRequest")}
            </Button>
          </section>
        )}
        <form.Subscribe selector={(state) => state.isSubmitting}>
          {(pending) => (
            <Button type="submit" disabled={pending || !allowed}>
              {pending
                ? msg("checkingRequest")
                : intent
                  ? msg("resumeSameRequest")
                  : review
                    ? msg("createServer")
                    : msg("reviewServer")}
            </Button>
          )}
        </form.Subscribe>
        <Button type="button" variant="outline" onClick={() => void router.invalidate()}>
          {msg("refreshAvailability")}
        </Button>
      </form>
    </div>
  );
}
