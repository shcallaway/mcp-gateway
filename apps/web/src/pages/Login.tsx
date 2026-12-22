import { AuthScreen, Button, ActionMessage } from "@shcallaway/gui";
import { useEffect, useState } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import { z } from "zod";

import { apiTyped } from "../lib/api";
import {
  pendingAuthorizationURL,
  signInWithOIDC,
  useSession,
} from "../lib/auth";
import { isNonEmpty } from "../lib/strings";

export function Login() {
  const { data: session, isPending } = useSession();
  const [params] = useSearchParams();
  const resumeURL =
    pendingAuthorizationURL(params.toString()) ??
    (params.get("returnTo") === "approver-clients"
      ? `${window.location.origin}/approver-clients`
      : null);
  const [error, setError] = useState<string | null>(
    isNonEmpty(params.get("error")) ? "Sign-in failed. Try again." : null,
  );
  const [redirecting, setRedirecting] = useState(false);

  const [oidcLabel, setOIDCLabel] = useState<string | null>();
  const [providerId, setProviderId] = useState<string | null>(null);
  useEffect(() => {
    let active = true;
    void apiTyped(
      "/api/public-config",
      z.object({
        oidcLabel: z.string().nullable(),
        oidcProviderId: z.string().nullable().optional(),
      }),
    )
      .then((publicConfig) => {
        if (!active) return;
        setOIDCLabel(publicConfig.oidcLabel);
        setProviderId(publicConfig.oidcProviderId ?? null);
      })
      .catch(() => {
        if (active)
          setError("Could not load sign-in configuration. Reload to retry.");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!isPending && session && isNonEmpty(resumeURL))
      window.location.assign(resumeURL);
  }, [isPending, session, resumeURL]);

  if (!isPending && session && !isNonEmpty(resumeURL))
    return <Navigate to="/" replace />;

  async function oidcSignIn() {
    if (!isNonEmpty(providerId)) return;
    setError(null);
    setRedirecting(true);
    const result = await signInWithOIDC(providerId, resumeURL ?? undefined);
    if (result.error) {
      setRedirecting(false);
      setError(result.error.message ?? "Sign-in failed");
    }
  }

  return (
    <AuthScreen
      title="MCP Gateway"
      description="One connection to all your MCP servers."
    >
      {isNonEmpty(oidcLabel) && (
        <Button
          loading={redirecting}
          disabled={redirecting}
          onClick={() => void oidcSignIn()}
          className="w-full"
        >
          {redirecting ? "Redirecting…" : oidcLabel}
        </Button>
      )}
      {oidcLabel === null && (
        <ActionMessage tone="error">
          Dashboard sign-in is not configured.
        </ActionMessage>
      )}
      <ActionMessage tone="error" className="mt-3">
        {error}
      </ActionMessage>
    </AuthScreen>
  );
}
