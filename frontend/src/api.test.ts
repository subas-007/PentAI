import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, getMe, login } from "./api";

function jsonResponse(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("api client", () => {
  it("sends the session cookie with every request", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse(200, { username: "admin", must_change_password: false }));
    vi.stubGlobal("fetch", fetchMock);

    await getMe();

    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/auth/me",
      expect.objectContaining({ credentials: "same-origin" }),
    );
  });

  it("posts the credentials as JSON and returns the account", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse(200, { username: "admin", must_change_password: true }));
    vi.stubGlobal("fetch", fetchMock);

    const account = await login("admin", "correct horse battery");

    const [, init] = fetchMock.mock.calls[0];
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({ username: "admin", password: "correct horse battery" });
    expect(account).toEqual({ username: "admin", must_change_password: true });
  });

  it("maps a 401 to an ApiError that carries the server's message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse(401, { error: "sign in required" })));

    const err = await getMe().catch((e: unknown) => e);

    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 401, message: "sign in required" });
  });

  it("keeps the machine-readable code from a 403", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(403, { error: "password change required", code: "must_change_password" }),
      ),
    );

    const err = await getMe().catch((e: unknown) => e);

    expect(err).toMatchObject({ status: 403, code: "must_change_password" });
  });

  it("reports an unreachable server as status 0 with a plain message", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    const err = await getMe().catch((e: unknown) => e);

    expect(err).toMatchObject({ status: 0 });
    expect((err as Error).message).toContain("Cannot reach the server");
  });

  // A proxy or crash can return an HTML error page. The client must not show it.
  it("uses a generic message when an error body is not JSON", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>oops</html>", { status: 500 })));

    const err = await getMe().catch((e: unknown) => e);

    expect(err).toMatchObject({ status: 500, message: "Something went wrong." });
  });
});
