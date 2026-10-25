import { useState } from "react";
import { createFileRoute, redirect } from "@tanstack/react-router";
import { useForm } from "@tanstack/react-form";
import {
  startSignup,
  resendSignup,
  signupInput,
  signupEnvironment,
} from "@/server/signup.functions";
import { Button } from "@auth360/identity-core-ui/components/button";
import { Input } from "@auth360/identity-core-ui/components/input";
import {
  Field,
  FieldLabel,
  FieldError,
  FieldGroup,
} from "@auth360/identity-core-ui/components/field";

export const Route = createFileRoute("/register")({
  loader: async () => {
    const environment = await signupEnvironment();
    if (environment.mode === "standalone")
      throw redirect({ href: "/auth/start?return_to=%2Fconsole" });
    return environment;
  },
  component: Register,
});

function Register() {
  const { local } = Route.useLoaderData();
  const [acceptedEmail, setAcceptedEmail] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [resending, setResending] = useState(false);
  const form = useForm({
    defaultValues: { email: "", display_name: "", tenant_name: "", password: "" },
    validators: { onChange: signupInput },
    onSubmit: async ({ value }) => {
      setMessage(null);
      const result = await startSignup({ data: value });
      if (result.accepted) {
        setAcceptedEmail(value.email);
        form.reset();
      } else setMessage(result.error);
    },
  });
  return (
    <main className="mx-auto my-16 grid max-w-lg gap-6 rounded-xl border bg-card p-8">
      <a className="flex items-center gap-3 font-bold" href="/">
        <img src="/lock.png" alt="" width="30" height="30" />
        Auth360
      </a>
      <h1 className="text-3xl font-semibold">Create Your Account</h1>
      <a href="/auth/federation/management?intent=signup">
        Create an account with an external provider
      </a>
      {acceptedEmail ? (
        <section className="grid gap-5">
          <p role="status">
            Check your email for a verification link.{" "}
            {local
              ? "In local development, the verification link is printed to the API console instead of being emailed."
              : "If signup can proceed, we will send the next steps."}
          </p>
          <Button
            variant="outline"
            disabled={resending}
            onClick={async () => {
              setResending(true);
              try {
                const response = await resendSignup({ data: { email: acceptedEmail } });
                setMessage(
                  response.accepted
                    ? "If signup can proceed, a new link will be sent."
                    : "Unable to resend. Try again.",
                );
              } catch {
                setMessage("Unable to resend. Try again.");
              } finally {
                setResending(false);
              }
            }}
          >
            Resend Verification Email
          </Button>
        </section>
      ) : (
        <form
          className="grid gap-5"
          onSubmit={(event) => {
            event.preventDefault();
            void form
              .handleSubmit()
              .catch(() => setMessage("Unable to submit your signup. Try again."));
          }}
        >
          <FieldGroup>
            {(
              [
                ["display_name", "Your Name", "text", "name"],
                ["email", "Email", "email", "email"],
                ["tenant_name", "Tenant Name", "text", "organization"],
                ["password", "Password", "password", "new-password"],
              ] as const
            ).map(([name, label, type, autoComplete]) => (
              <form.Field key={name} name={name}>
                {(field) => (
                  <Field data-invalid={field.state.meta.errors.length > 0}>
                    <FieldLabel htmlFor={name}>{label}</FieldLabel>
                    <Input
                      id={name}
                      name={name}
                      type={type}
                      autoComplete={autoComplete}
                      value={field.state.value}
                      onBlur={field.handleBlur}
                      onChange={(e) => field.handleChange(e.target.value)}
                      aria-invalid={field.state.meta.errors.length > 0}
                      aria-describedby={
                        field.state.meta.errors.length > 0 ? `${name}-error` : undefined
                      }
                    />
                    <FieldError id={`${name}-error`} errors={field.state.meta.errors} />
                  </Field>
                )}
              </form.Field>
            ))}
          </FieldGroup>
          <form.Subscribe selector={(state) => [state.canSubmit, state.isSubmitting]}>
            {([canSubmit, submitting]) => (
              <Button type="submit" disabled={!canSubmit || submitting}>
                {submitting ? "Creating…" : "Create Account"}
              </Button>
            )}
          </form.Subscribe>
        </form>
      )}
      {message && <p role="status">{message}</p>}
      <a href="/auth/start?return_to=%2Ftenants" className="text-sm text-accent-strong">
        Already Have an Account? Log In
      </a>
    </main>
  );
}
