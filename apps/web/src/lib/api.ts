import type { z } from "zod";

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

async function request(path: string, init?: RequestInit): Promise<unknown> {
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
      const body: unknown = await res.json();
      if (isObject(body) && typeof body.error === "string" && body.error !== "")
        message = body.error;
    } catch {
      // non-json error body
    }
    throw new ApiError(res.status, message);
  }
  const body: unknown = await res.json();
  return body;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/** Call the API and return the untrusted JSON body. */
export const api = request;

/** Call the API and validate the JSON body against `schema`. */
export async function apiTyped<S extends z.ZodType>(
  path: string,
  schema: S,
  init?: RequestInit,
): Promise<z.output<S>> {
  return schema.parse(await request(path, init));
}
