import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

/**
 * The MCP server instance. Tools are registered on this object by later modules.
 */
export const server = new McpServer({
    name: "SSH MCP Server",
    version: "0.2.2",
});
