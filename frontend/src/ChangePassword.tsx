import { type FormEvent, useState } from "react";
import { ApiError, changePassword } from "./api";

type Field = "current" | "new" | "confirm";
type FormError = { field?: Field; message: string };

const genericMessage = "Something went wrong. Try again.";

// The server names the field with a code, so the UI never depends on message wording.
function toFormError(err: unknown): FormError {
  if (err instanceof ApiError) {
    if (err.code === "current_password_incorrect") return { field: "current", message: err.message };
    if (err.code === "password_policy") return { field: "new", message: err.message };
    if (err.status === 0) return { message: err.message };
  }
  return { message: genericMessage };
}

export function ChangePassword({ onChanged }: { onChanged: () => void }) {
  const [error, setError] = useState<FormError | null>(null);
  const [busy, setBusy] = useState(false);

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
      <h1>Change your password</h1>
      <p>Your administrator set a temporary password. Choose your own to continue.</p>
      <form onSubmit={submit}>
        <PasswordField id="current" label="Current password" autoComplete="current-password" error={fieldError("current")} />
        <PasswordField
          id="new"
          label="New password"
          autoComplete="new-password"
          hint="Use at least 12 characters."
          error={fieldError("new")}
        />
        <PasswordField id="confirm" label="Confirm new password" autoComplete="new-password" error={fieldError("confirm")} />
        {error && !error.field && <p role="alert">{error.message}</p>}
        <button type="submit" disabled={busy}>
          {busy ? "Changing…" : "Change password"}
        </button>
      </form>
    </main>
  );
}

function PasswordField(props: { id: Field; label: string; autoComplete: string; hint?: string; error?: string }) {
  const { id, label, autoComplete, hint, error } = props;
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy = [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        name={id}
        type="password"
        autoComplete={autoComplete}
        required
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
      />
      {hint && (
        <p id={hintId} className="hint">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} className="field-error">
          {error}
        </p>
      )}
    </div>
  );
}
