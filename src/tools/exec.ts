import { z } from "zod";
import { server } from "../server.js";
import { sessionManager } from "../session-manager.js";
import type { ExecResult } from "../types.js";
import { checkPolicy, RiskTier } from "../policy.js";
import { startAudit, logBlocked } from "../audit.js";

export const DEFAULT_EXEC_TIMEOUT_MS = 30000;

/** Zod raw shape for the ssh_exec tool input. */
export const execInputSchema = {
    sessionId: z.string().min(1).describe("ID of an existing SSH session"),
    command: z
        .string()
        .refine((c) => c.trim().length > 0, {
            message: "command must not be empty",
        })
        .describe("Shell command to run on the remote host"),
    timeout: z
        .number()
        .int()
        .positive()
        .optional()
        .default(DEFAULT_EXEC_TIMEOUT_MS)
        .describe("Timeout in milliseconds (default 30000)"),
    allowDangerous: z
        .boolean()
        .optional()
        .describe("Confirm execution of a command classified as dangerous"),
};

export interface ExecToolResult extends ExecResult {
    timedOut: boolean;
}

/**
 * Run a command on an existing session, failing after `timeout` ms.
 * On timeout the remote command is NOT cancelled: this only stops waiting for it.
 * Any output produced before the timeout is not returned.
 */
export async function runExecWithTimeout(
    sessionId: string,
    command: string,
    timeout: number = DEFAULT_EXEC_TIMEOUT_MS,
): Promise<ExecToolResult> {
    const execPromise = sessionManager.exec(sessionId, command);
    // Prevent an unhandled rejection if the command fails after we already timed out.
    execPromise.catch(() => undefined);

    let timer: NodeJS.Timeout | undefined;
    const timeoutPromise = new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), timeout);
    });

    try {
        const winner = await Promise.race([execPromise, timeoutPromise]);
        if (winner === "timeout") {
            return { stdout: "", stderr: "", exitCode: null, timedOut: true };
        }
        return { ...winner, timedOut: false };
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}

export function registerExecTools(): void {
    server.tool(
        "ssh_exec",
        "Execute a command on an existing SSH session and return stdout, stderr, exitCode and timedOut.",
        execInputSchema,
        async ({ sessionId, command, timeout, allowDangerous }) => {
            const policy = checkPolicy(command, { allowDangerous });
            if (!policy.allowed) {
                logBlocked(sessionId, command, policy.tier);
                const msg =
                    policy.tier === RiskTier.BLOCKED
                        ? `ssh_exec refused: command is blocked by policy${policy.reason ? ` (${policy.reason})` : ""}`
                        : `ssh_exec refused: ${policy.reason ?? "dangerous command"}. Re-run with allowDangerous: true to confirm.`;
                return {
                    content: [{ type: "text" as const, text: msg }],
                    isError: true,
                };
            }
            const done = startAudit(sessionId, command, policy.tier);
            try {
                const result = await runExecWithTimeout(
                    sessionId,
                    command,
                    timeout,
                );
                done(result.exitCode);
                return {
                    content: [
                        { type: "text" as const, text: JSON.stringify(result) },
                    ],
                    structuredContent: { ...result },
                };
            } catch (err) {
                done(null);
                const message =
                    err instanceof Error ? err.message : String(err);
                return {
                    content: [
                        {
                            type: "text" as const,
                            text: `ssh_exec failed: ${message}`,
                        },
                    ],
                    isError: true,
                };
            }
        },
    );
}
