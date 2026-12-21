import {
  AppAccountMenu,
  AppFrame,
  AppHeaderBrand,
  Badge,
  LoadingState,
} from "@shcallaway/gui";
import {
  KeyRound,
  Server,
  Settings as SettingsIcon,
} from "@shcallaway/gui/icons";
import {
  Link,
  matchPath,
  Navigate,
  NavLink,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { signOut, useSession } from "./lib/auth";
import { attentionRows, useUpstreams } from "./lib/upstreams";
import { ApproverClients } from "./pages/ApproverClients";
import { Login } from "./pages/Login";
import { OAuthConsent } from "./pages/OAuthConsent";
import { Settings } from "./pages/Settings";
import { Tokens } from "./pages/Tokens";
import { Upstreams } from "./pages/Upstreams";

const NAV = [
  { to: "/", label: "Servers", end: true, icon: <Server /> },
  { to: "/tokens", label: "Access tokens", end: false, icon: <KeyRound /> },
  { to: "/settings", label: "Settings", end: false, icon: <SettingsIcon /> },
] as const;

function AlertCount({ count }: { count: number }) {
  return (
    <Badge
      tone="danger"
      size="sm"
      className="tabular-nums"
      title={`${count} connection${count === 1 ? " needs" : "s need"} attention`}
    >
      {count}
      <span className="sr-only">
        {" "}
        {count === 1 ? "connection needs" : "connections need"} attention
      </span>
    </Badge>
  );
}

function Shell() {
  const { data: session, isPending } = useSession();
  const { data: upstreams } = useUpstreams({ enabled: Boolean(session) });
  const { pathname } = useLocation();
  const alerts = attentionRows(upstreams).length;
  if (isPending) return <LoadingState className="min-h-dvh" />;
  if (!session)
    return (
      <Navigate
        to={
          pathname === "/approver-clients"
            ? "/login?returnTo=approver-clients"
            : "/login"
        }
        replace
      />
    );

  return (
    <AppFrame
      frame="data"
      brand={
        <AppHeaderBrand asChild>
          <Link to="/">MCP Gateway</Link>
        </AppHeaderBrand>
      }
      nav={NAV.map((item) => ({
        ...item,
        badge:
          item.to === "/" && alerts > 0 ? (
            <AlertCount count={alerts} />
          ) : undefined,
      }))}
      navPlacement="sidebar"
      linkAs={NavLink}
      isActive={(item) =>
        item.to !== undefined &&
        matchPath(
          { path: item.to, end: item.end ?? false },
          pathname === "/approver-clients" ? "/settings" : pathname,
        ) !== null
      }
      mobileNavTitle="MCP Gateway"
      account={
        <AppAccountMenu
          label={session.user.email}
          onSignOut={() => void signOut()}
        />
      }
    >
      <Outlet />
    </AppFrame>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/oauth/consent" element={<OAuthConsent />} />
      <Route element={<Shell />}>
        <Route path="/" element={<Upstreams />} />
        <Route path="/tokens" element={<Tokens />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="/approver-clients" element={<ApproverClients />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
