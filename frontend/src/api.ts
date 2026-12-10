// Typed client for the PentAGI REST API. Every request carries the session
// cookie. Errors keep the server's message and any machine-readable code, and
// never show a raw body, which may be an HTML error page.

export type Account = { username: string; must_change_password: boolean };

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

type ErrorBody = { error?: unknown; code?: unknown };

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Check your connection and try again.");
  }

  if (!res.ok) {
    const data = (await res.json().catch(() => ({}))) as ErrorBody;
    throw new ApiError(
      res.status,
      typeof data.error === "string" ? data.error : "Something went wrong.",
      typeof data.code === "string" ? data.code : undefined,
    );
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export function getMe(): Promise<Account> {
  return request<Account>("GET", "/api/v1/auth/me");
}

export function login(username: string, password: string): Promise<Account> {
  return request<Account>("POST", "/api/v1/auth/login", { username, password });
}

export function changePassword(current: string, next: string): Promise<void> {
  return request<void>("POST", "/api/v1/auth/password", { current, new: next });
}

export function logout(): Promise<void> {
  return request<void>("POST", "/api/v1/auth/logout");
}
