import { z } from "zod";
import { server } from "../server.js";
import { sessionManager } from "../session-manager.js";
import { validateHost, validateUsername } from "../validation.js";
import { defaultHostKeyPolicy } from "../known-hosts.js";

/** Text content result for MCP tool responses. */
function textResult(data: unknown) {
    return {
        content: [
            { type: "text" as const, text: JSON.stringify(data, null, 2) },
        ],
    };
}

/** Error result for MCP tool responses (reported to the caller, not thrown). */
function errorResult(message: string) {
    return {
        content: [{ type: "text" as const, text: message }],
        isError: true,
    };
}

const nonBlank = (label: string) =>
    z
        .string()
        .min(1, `${label} must not be empty`)
        .refine((s) => s.trim().length > 0, `${label} must not be blank`);

/** Raw shape for ssh_connect (MCP tools take a raw Zod shape). */
export const connectInputShape = {
    host: nonBlank("host").refine(
        (h) => validateHost(h),
        "host is not a valid hostname or IP address",
    ),
    port: z
        .number()
        .int("port must be an integer")
        .min(1, "port must be between 1 and 65535")
        .max(65535, "port must be between 1 and 65535")
        .optional(),
    username: z
        .string()
        .optional()
        .refine(
            (u) => u === undefined || validateUsername(u),
            "username contains invalid characters",
        ),
    password: z.string().optional(),
    privateKey: z.string().optional(),
    passphrase: z.string().optional(),
    hostKeyPolicy: z
        .enum(["strict", "warn", "off"])
        .optional()
        .describe(
            "Known-hosts verification: strict fails on an unknown key, warn allows it and logs the fingerprint, off skips the check. Defaults to SSH_HOST_KEY_POLICY or warn",
        ),
};

/** Raw shape for ssh_disconnect. */
export const disconnectInputShape = {
    sessionId: nonBlank("sessionId"),
};

/**
 * Register the SSH connection management tools on the shared MCP server.
 * Safe to call more than once: already-registered tools are skipped.
 */
let registered = false;
export function registerConnectTools(): void {
    if (registered) return;
    registered = true;

    server.tool(
        "ssh_connect",
        "Open an SSH connection. host may be a ~/.ssh/config alias; HostName, User, Port, IdentityFile and ProxyCommand are applied, and explicit arguments win. Authenticates with password, privateKey (inline PEM or file contents), a config IdentityFile, or the local SSH agent. Verifies the server key against ~/.ssh/known_hosts. Returns a sessionId for use with other ssh_* tools.",
        connectInputShape,
        async (args) => {
            const {
                host,
                port,
                username,
                password,
                privateKey,
                passphrase,
                hostKeyPolicy,
            } = args;
            try {
                const info = await sessionManager.connect({
                    host,
                    port,
                    username,
                    password,
                    privateKey,
                    passphrase,
                    hostKeyPolicy,
                });
                return textResult({
                    sessionId: info.id,
                    host: info.host,
                    port: info.port,
                    username: info.username,
                    hostKey: {
                        fingerprint: info.hostKey.fingerprint,
                        known: info.hostKey.matched,
                        revoked: info.hostKey.revoked,
                        policy: hostKeyPolicy ?? defaultHostKeyPolicy(),
                        reason: info.hostKey.reason,
                    },
                    message: `Connected to ${info.host}:${info.port}`,
                });
            } catch (err) {
                return errorResult(
                    err instanceof Error ? err.message : String(err),
                );
            }
        },
    );

    server.tool(
        "ssh_disconnect",
        "Close an SSH session and any shells attached to it.",
        disconnectInputShape,
        async ({ sessionId }) => {
            try {
                await sessionManager.disconnect(sessionId);
                return textResult({
                    sessionId,
                    message: `Disconnected session ${sessionId}`,
                });
            } catch (err) {
                return errorResult(
                    err instanceof Error ? err.message : String(err),
                );
            }
        },
    );

    server.tool(
        "ssh_list_sessions",
        "List currently active SSH sessions.",
        {},
        async () => {
            const sessions = sessionManager.listSessions().map((s) => ({
                sessionId: s.id,
                host: s.host,
                port: s.port,
                username: s.username,
                connectedAt: s.connectedAt.toISOString(),
            }));
            return textResult({ count: sessions.length, sessions });
        },
    );
}

registerConnectTools();
