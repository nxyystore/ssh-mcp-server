import { createRequire } from "node:module";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const require = createRequire(import.meta.url);

/**
 * Read the version from package.json so package.json stays the single source of
 * truth. Resolves the same from src/ during development and dist/ once bundled.
 */
function packageVersion(): string {
  try {
    const pkg = require("../package.json") as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

/**
 * The MCP server instance. Tools are registered on this object by later modules.
 */
export const server = new McpServer({
  name: "SSH MCP Server",
  version: packageVersion(),
});
