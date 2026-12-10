import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ChangePassword } from "./ChangePassword";
import { jsonResponse } from "./testUtils";

function fillAndSubmit(current: string, next: string, confirm: string) {
  fireEvent.change(screen.getByLabelText("Current password"), { target: { value: current } });
  fireEvent.change(screen.getByLabelText("New password"), { target: { value: next } });
  fireEvent.change(screen.getByLabelText("Confirm new password"), { target: { value: confirm } });
  fireEvent.click(screen.getByRole("button", { name: "Change password" }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ChangePassword", () => {
  it("refuses a confirmation that does not match, without calling the server", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    render(<ChangePassword onChanged={() => {}} />);

    fillAndSubmit("current one", "a fresh passphrase 2026", "a different passphrase 2026");

    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Confirm new password").getAttribute("aria-invalid")).toBe("true");
  });

  it("marks the current password field when the server says it is wrong", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(400, { error: "current password is incorrect", code: "current_password_incorrect" }),
      ),
    );
    render(<ChangePassword onChanged={() => {}} />);

    fillAndSubmit("not the current one", "a fresh passphrase 2026", "a fresh passphrase 2026");

    await waitFor(() =>
      expect(screen.getByLabelText("Current password").getAttribute("aria-invalid")).toBe("true"),
    );
    expect(screen.getByText("current password is incorrect")).toBeTruthy();
  });

  it("marks the new password field when the policy refuses it", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(400, { error: "password does not meet the policy: must be 12 to 128 bytes", code: "password_policy" }),
      ),
    );
    render(<ChangePassword onChanged={() => {}} />);

    fillAndSubmit("correct horse battery", "short", "short");

    await waitFor(() => expect(screen.getByLabelText("New password").getAttribute("aria-invalid")).toBe("true"));
    expect(screen.getByText("password does not meet the policy: must be 12 to 128 bytes")).toBeTruthy();
  });

  // A server fault must not leak its text to the user, so a generic message is shown.
  it("shows a generic message for a server fault", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(500, { error: "internal error" })));
    render(<ChangePassword onChanged={() => {}} />);

    fillAndSubmit("correct horse battery", "a fresh passphrase 2026", "a fresh passphrase 2026");

    expect((await screen.findByRole("alert")).textContent).toContain("Something went wrong");
  });

  it("calls onChanged once the password has changed", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(204)));
    const onChanged = vi.fn();
    render(<ChangePassword onChanged={onChanged} />);

    fillAndSubmit("correct horse battery", "a fresh passphrase 2026", "a fresh passphrase 2026");

    await waitFor(() => expect(onChanged).toHaveBeenCalledTimes(1));
  });

  it("disables the submit button while the change is in flight", async () => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
    render(<ChangePassword onChanged={() => {}} />);

    fillAndSubmit("correct horse battery", "a fresh passphrase 2026", "a fresh passphrase 2026");

    const busy = await screen.findByRole("button", { name: /Changing/ });
    expect((busy as HTMLButtonElement).disabled).toBe(true);
  });
});
