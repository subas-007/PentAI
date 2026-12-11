import { useEffect, useState } from "react";
import { type Account, ApiError, getMe, logout } from "./api";
import { ChangePassword } from "./ChangePassword";
import { SignIn } from "./SignIn";

type View =
  | { kind: "loading" }
  | { kind: "signed-out" }
  | { kind: "must-change"; account: Account }
  | { kind: "signed-in"; account: Account }
  | { kind: "error"; message: string };

// The one rule for where an account lands: a forced password change comes first.
function viewFor(account: Account): View {
  return account.must_change_password ? { kind: "must-change", account } : { kind: "signed-in", account };
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : "Something went wrong.";
}

export default function App() {
  const [view, setView] = useState<View>({ kind: "loading" });

  useEffect(() => {
    let current = true;
    getMe().then(
      (account) => {
        if (current) setView(viewFor(account));
      },
      (err: unknown) => {
        if (!current) return;
        if (err instanceof ApiError && err.status === 401) {
          setView({ kind: "signed-out" });
          return;
        }
        // An outage is not a sign-out: showing the form would ask for a password for nothing.
        setView({ kind: "error", message: messageOf(err) });
      },
    );
    return () => {
      current = false;
    };
  }, []);

  function signOut() {
    logout().then(
      () => setView({ kind: "signed-out" }),
      (err: unknown) => setView({ kind: "error", message: messageOf(err) }),
    );
  }

  switch (view.kind) {
    case "loading":
      return <p role="status">Loading…</p>;
    case "signed-out":
      return <SignIn onSignedIn={(account) => setView(viewFor(account))} />;
    case "must-change":
      return (
        <ChangePassword
          username={view.account.username}
          onChanged={() => setView({ kind: "signed-in", account: { ...view.account, must_change_password: false } })}
        />
      );
    case "signed-in":
      return (
        <main>
          <p>Signed in as {view.account.username}</p>
          <button type="button" onClick={signOut}>
            Sign out
          </button>
        </main>
      );
    case "error":
      return <p role="alert">{view.message}</p>;
  }
}
