import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("App", () => {
  it("shows a loading state while the session is checked", () => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));

    render(<App />);

    expect(screen.getByRole("status").textContent).toContain("Loading");
  });

  it("shows the sign-in screen when there is no session", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(401, { error: "sign in required" })));

    render(<App />);

    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeTruthy();
  });

  it("shows the signed-in account when the session is valid", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse(200, { username: "admin", must_change_password: false })),
    );

    render(<App />);

    expect(await screen.findByText("Signed in as admin")).toBeTruthy();
  });

  // An outage must not look like a logged-out user, or the user would retype a password for nothing.
  it("shows an error, not the sign-in screen, when the server cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    render(<App />);

    expect((await screen.findByRole("alert")).textContent).toContain("Cannot reach the server");
    expect(screen.queryByRole("heading", { name: "Sign in" })).toBeNull();
  });
});
