/**
 * The gateway's version, read from apps/api/package.json so the MCP server
 * identity and changelog share one source of truth instead of a hardcode.
 */
import pkg from "../package.json";

export const VERSION: string = pkg.version;
