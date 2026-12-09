import { z } from "zod";
import { server } from "../server.js";
import { shellManager } from "../shell-session.js";
import { checkPolicy, RiskTier } from "../policy.js";
import { startAudit, logBlocked } from "../audit.js";

type ToolResult = {
    content: { type: "text"; text: string }[];
    isError?: boolean;
};

const ok = (data: unknown): ToolResult => ({
    content: [{ type: "text", text: JSON.stringify(data) }],
});
const fail = (e: unknown): ToolResult => ({
    content: [
        { type: "text", text: e instanceof Error ? e.message : String(e) },
    ],
    isError: true,
});

export function registerShellTools(): void {
    server.registerTool(
        "ssh_shell_start",
        {
            description:
                "Start an interactive PTY shell on an SSH session. State (cd, env vars) persists between sends.",
            inputSchema: { sessionId: z.string().describe("SSH session ID") },
        },
        async ({ sessionId }) => {
            try {
                return ok({
                    shellId: await shellManager.startShell(sessionId),
                });
            } catch (e) {
                return fail(e);
            }
        },
    );

    server.registerTool(
        "ssh_shell_send",
        {
            description:
                "Send input to an interactive shell (like typing). A trailing newline is appended if missing.",
            inputSchema: {
                shellId: z.string().describe("Shell ID"),
                input: z.string().describe("Text to type"),
                allowDangerous: z
                    .boolean()
                    .optional()
                    .describe("Confirm sending input classified as dangerous"),
            },
        },
        async ({ shellId, input, allowDangerous }) => {
            const auditId = `shell:${shellId}`;
            const policy = checkPolicy(input, { allowDangerous });
            if (!policy.allowed) {
                logBlocked(auditId, input, policy.tier);
                return fail(
                    policy.tier === RiskTier.BLOCKED
                        ? `ssh_shell_send refused: input is blocked by policy${policy.reason ? ` (${policy.reason})` : ""}`
                        : `ssh_shell_send refused: ${policy.reason ?? "dangerous input"}. Re-send with allowDangerous: true to confirm.`,
                );
            }
            const done = startAudit(auditId, input, policy.tier);
            try {
                await shellManager.sendToShell(
                    shellId,
                    input.endsWith("\n") ? input : input + "\n",
                );
                done();
                return ok({ sent: true });
            } catch (e) {
                done(null);
                return fail(e);
            }
        },
    );

    server.registerTool(
        "ssh_shell_read",
        {
            description:
                "Read output accumulated from an interactive shell since the last read (clears the buffer).",
            inputSchema: { shellId: z.string().describe("Shell ID") },
        },
        async ({ shellId }) => {
            try {
                return ok({ output: shellManager.readFromShell(shellId) });
            } catch (e) {
                return fail(e);
            }
        },
    );

    server.registerTool(
        "ssh_shell_close",
        {
            description: "Close an interactive shell.",
            inputSchema: { shellId: z.string().describe("Shell ID") },
        },
        async ({ shellId }) => {
            try {
                shellManager.closeShell(shellId);
                return ok({ closed: true });
            } catch (e) {
                return fail(e);
            }
        },
    );
}
