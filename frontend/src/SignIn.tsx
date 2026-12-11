import { type FormEvent, useEffect, useRef, useState } from "react";
import { type Account, ApiError, login } from "./api";
import { InputField } from "./InputField";

const errorId = "signin-error";

// A refused login names no field, because a field-specific message would reveal which half was wrong.
function toMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 401) return "Invalid username or password.";
  if (err instanceof ApiError && err.status === 429) {
    return "Too many sign-in checks are running. Try again in a moment.";
  }
  if (err instanceof ApiError && err.status === 0) return err.message;
  return "Something went wrong. Try again.";
}

export function SignIn({ onSignedIn }: { onSignedIn: (account: Account) => void }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await login(String(form.get("username") ?? ""), String(form.get("password") ?? "")));
    } catch (err) {
      setError(toMessage(err));
      setBusy(false);
    }
  }

  const describedBy = error ? errorId : undefined;
  return (
    <main>
      <h1 ref={headingRef} tabIndex={-1}>
        Sign in
      </h1>
      <form onSubmit={submit}>
        <InputField id="username" label="Username" type="text" autoComplete="username" describedBy={describedBy} />
        <InputField
          id="password"
          label="Password"
          type="password"
          autoComplete="current-password"
          describedBy={describedBy}
        />
        {error && (
          <p id={errorId} role="alert" className="field-error">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy}>
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
