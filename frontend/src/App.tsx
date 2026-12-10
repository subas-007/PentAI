import { useEffect, useState } from "react";
import { type Account, ApiError, getMe } from "./api";
import { SignIn } from "./SignIn";

type View =
  | { kind: "loading" }
  | { kind: "signed-out" }
  | { kind: "signed-in"; account: Account }
  | { kind: "error"; message: string };

export default function App() {
  const [view, setView] = useState<View>({ kind: "loading" });

  useEffect(() => {
    let current = true;
    getMe().then(
      (account) => {
        if (current) setView({ kind: "signed-in", account });
      },
      (err: unknown) => {
        if (!current) return;
        if (err instanceof ApiError && err.status === 401) {
          setView({ kind: "signed-out" });
          return;
        }
        // An outage is not a sign-out: showing the form would ask for a password for nothing.
        setView({ kind: "error", message: err instanceof Error ? err.message : "Something went wrong." });
      },
    );
    return () => {
      current = false;
    };
  }, []);

  switch (view.kind) {
    case "loading":
      return <p role="status">Loading…</p>;
    case "signed-out":
      return <SignIn onSignedIn={(account) => setView({ kind: "signed-in", account })} />;
    case "signed-in":
      return <p>Signed in as {view.account.username}</p>;
    case "error":
      return <p role="alert">{view.message}</p>;
  }
}
