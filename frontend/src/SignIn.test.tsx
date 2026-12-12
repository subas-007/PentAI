import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SignIn } from "./SignIn";
import { jsonResponse } from "./testUtils";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function signIn(username: string, password: string) {
  fireEvent.change(screen.getByLabelText("Username"), { target: { value: username } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: password } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

describe("SignIn", () => {
  it("moves focus to its heading when it appears", () => {
    render(<SignIn onSignedIn={() => {}} />);

    expect(document.activeElement).toBe(screen.getByRole("heading", { name: "Sign in" }));
  });

  // A refusal names no field, because a field-specific message would reveal which half was wrong.
  it("says the credentials are wrong, and links that message to both fields", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(401, { error: "invalid username or password" })));
    render(<SignIn onSignedIn={() => {}} />);

    signIn("admin", "wrong password here");

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Invalid username or password.");
    expect(screen.getByLabelText("Username").getAttribute("aria-describedby")).toBe(alert.id);
    expect(screen.getByLabelText("Password").getAttribute("aria-describedby")).toBe(alert.id);
  });
});

describe("SignIn busy server", () => {
  it("asks the user to wait when too many sign-in checks are running", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(429, { error: "busy", code: "busy" })));
    render(<SignIn onSignedIn={() => {}} />);

    signIn("admin", "correct horse battery");

    expect((await screen.findByRole("alert")).textContent).toContain("Too many sign-in checks are running");
  });
});
