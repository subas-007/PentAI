import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { jsonResponse } from "./testUtils";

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

describe("App account states", () => {
  it("asks for a new password before anything else when the account must change it", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(jsonResponse(200, { username: "admin", must_change_password: true })),
    );

    render(<App />);

    expect(await screen.findByRole("heading", { name: "Change your password" })).toBeTruthy();
  });

  it("signs out from the signed-in view and returns to the sign-in screen", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(200, { username: "admin", must_change_password: false }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    render(<App />);

    fireEvent.click(await screen.findByRole("button", { name: "Sign out" }));

    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeTruthy();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/auth/logout", expect.objectContaining({ method: "POST" }));
  });
});
