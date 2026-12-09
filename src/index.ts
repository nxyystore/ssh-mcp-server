#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { server } from "./server.js";
import { registerConnectTools } from "./tools/connect.js";
import { registerExecTools } from "./tools/exec.js";
import { registerShellTools } from "./tools/shell.js";
import { registerSFTPTools } from "./tools/sftp.js";
import { registerServiceTools } from "./tools/services.js";
import { registerDockerTools } from "./tools/docker.js";
// Registers the job tools at module load (idempotent).
import "./tools/jobs.js";
// Registers the status tools at module load (idempotent).
import "./tools/status.js";

// Register every tool group on the shared server before the transport connects,
// so the initial tools/list response already includes all of them.
// Call each register function exactly once: only connect.ts is idempotent, and
// the others would throw on duplicate tool names.
registerConnectTools();
registerExecTools();
registerShellTools();
registerSFTPTools();
registerServiceTools();
registerDockerTools();

async function main(): Promise<void> {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    // stdout is reserved for the MCP protocol; log to stderr only.
    console.error("[ssh-mcp-server] started on stdio");
}

main().catch((err: unknown) => {
    console.error("[ssh-mcp-server] fatal:", err);
    process.exit(1);
});
