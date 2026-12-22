import { isNonEmpty } from "./strings";
/** Browser-visible settings served by the dashboard host, not the build. */
declare global {
  interface Window {
    __GATEWAY_CONFIG__?: {
      apiUrl?: string;
      approvalsUrl?: string;
      discordReceiver?: string;
      discordSetupUrl?: string;
    };
  }
}
export const runtime = window.__GATEWAY_CONFIG__ ?? {};
export const APPROVALS_URL =
  runtime.approvalsUrl === "" ? undefined : runtime.approvalsUrl;
export const API_URL = runtime.apiUrl ?? "http://localhost:3001";

class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (!headers.has("content-type"))
    headers.set("content-type", "application/json");
  const res = await fetch(`${API_URL}${path}`, {
    credentials: "include",
    ...init,
    headers,
  });
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = (await res.json()) as { error?: string };
      if (isNonEmpty(body.error)) message = body.error;
    } catch {
      // non-json error body
    }
    throw new ApiError(res.status, message);
  }
  return res.json() as Promise<T>;
}
