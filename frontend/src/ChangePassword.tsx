import { type FormEvent, useEffect, useRef, useState } from "react";
import { ApiError, changePassword } from "./api";
import { InputField } from "./InputField";

type Field = "current" | "new" | "confirm";
type FormError = { field?: Field; message: string };

const genericMessage = "Something went wrong. Try again.";

// The server names the failure with a code, so the UI never depends on message wording.
// Each message says what happened and what to do, in plain words.
function toFormError(err: unknown): FormError {
  if (err instanceof ApiError) {
    if (err.code === "current_password_incorrect") {
      return { field: "current", message: "The current password is incorrect." };
    }
    if (err.code === "password_policy") {
      return { field: "new", message: "Use at least 12 characters and no more than 128." };
    }
    if (err.code === "password_unchanged") {
      return { field: "new", message: "Choose a password different from your current one." };
    }
    if (err.status === 429) return { message: "Too many checks are running. Try again in a moment." };
    if (err.status === 0) return { message: err.message };
  }
  return { message: genericMessage };
}

export function ChangePassword({ username, onChanged }: { username: string; onChanged: () => void }) {
  const [error, setError] = useState<FormError | null>(null);
  const [busy, setBusy] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const formRef = useRef<HTMLFormElement>(null);

  // A new screen starts at its heading, so keyboard and screen-reader users are not left at the top of the page.
  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  // After a failure, focus the field that needs fixing.
  useEffect(() => {
    if (error?.field) {
      (formRef.current?.elements.namedItem(error.field) as HTMLInputElement | null)?.focus();
    }
  }, [error]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const next = String(form.get("new") ?? "");
    if (next !== String(form.get("confirm") ?? "")) {
      setError({ field: "confirm", message: "The new passwords do not match." });
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await changePassword(String(form.get("current") ?? ""), next);
      onChanged();
    } catch (err) {
      setError(toFormError(err));
      setBusy(false);
    }
  }

  const fieldError = (field: Field) => (error?.field === field ? error.message : undefined);

  return (
    <main>
      <h1 ref={headingRef} tabIndex={-1}>
        Change your password
      </h1>
      <p>Your administrator set a temporary password. Choose your own to continue.</p>
      <form ref={formRef} onSubmit={submit}>
        {/* Hidden and read-only: it tells password managers which account the new password belongs to. */}
        <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
        <InputField
          id="current"
          label="Current password"
          type="password"
          autoComplete="current-password"
          error={fieldError("current")}
        />
        <InputField
          id="new"
          label="New password"
          type="password"
          autoComplete="new-password"
          hint="Use at least 12 characters."
          error={fieldError("new")}
        />
        <InputField
          id="confirm"
          label="Confirm new password"
          type="password"
          autoComplete="new-password"
          error={fieldError("confirm")}
        />
        {error && !error.field && (
          <p role="alert" className="field-error">
            {error.message}
          </p>
        )}
        <button type="submit" disabled={busy}>
          {busy ? "Changing…" : "Change password"}
        </button>
      </form>
    </main>
  );
}
