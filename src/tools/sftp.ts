import { z } from "zod";
import { server } from "../server.js";
import { DEFAULT_MAX_READ_BYTES, sftpManager } from "../sftp-manager.js";
import { checkFilePolicy, RiskTier, type FileAction } from "../policy.js";
import { logBlocked, startAudit } from "../audit.js";

const sessionId = z.string().min(1).describe("ID of an existing SSH session");
const path = z
    .string()
    .min(1)
    .refine((p) => !p.includes("\0"), {
        message: "path must not contain NUL bytes",
    })
    .describe("Remote path");
const allowDangerous = z
    .boolean()
    .optional()
    .describe("Confirm a destructive operation (required for ssh_file_delete)");

interface Call {
    sessionId: string;
    action: FileAction;
    path: string;
    allowDangerous?: boolean;
}

/**
 * Run an SFTP operation behind the policy engine: classify, audit, then execute.
 * Every result, including a refusal, ends up in the audit log.
 */
async function run(
    name: string,
    call: Call,
    fn: () => Promise<Record<string, unknown>>,
) {
    const policy = checkFilePolicy(call.action, call.path, {
        allowDangerous: call.allowDangerous,
    });
    if (!policy.allowed) {
        logBlocked(call.sessionId, `${name} ${call.path}`, policy.tier);
        const hint =
            policy.tier === RiskTier.DANGEROUS
                ? " Re-run with allowDangerous: true to confirm."
                : "";
        return {
            content: [
                {
                    type: "text" as const,
                    text: `${name} refused: ${policy.reason ?? "blocked by policy"}.${hint}`,
                },
            ],
            isError: true,
        };
    }

    const done = startAudit(call.sessionId, `${name} ${call.path}`, policy.tier);
    try {
        const result = await fn();
        done(0);
        return {
            content: [{ type: "text" as const, text: JSON.stringify(result) }],
            structuredContent: result,
        };
    } catch (err) {
        done(null);
        const message = err instanceof Error ? err.message : String(err);
        return {
            content: [
                { type: "text" as const, text: `${name} failed: ${message}` },
            ],
            isError: true,
        };
    }
}

export function registerSFTPTools(): void {
    server.tool(
        "ssh_file_read",
        "Read a remote file over SFTP. Returns content, size and truncated.",
        {
            sessionId,
            path,
            maxBytes: z
                .number()
                .int()
                .positive()
                .optional()
                .default(DEFAULT_MAX_READ_BYTES)
                .describe("Maximum bytes to read (default 1MB)"),
        },
        ({ sessionId, path, maxBytes }) =>
            run(
                "ssh_file_read",
                { sessionId, action: "read", path },
                async () => ({
                    ...(await sftpManager.readFileDetailed(
                        sessionId,
                        path,
                        maxBytes,
                    )),
                }),
            ),
    );

    server.tool(
        "ssh_file_write",
        "Write a remote file over SFTP, backing up an existing file first by default.",
        {
            sessionId,
            path,
            content: z.string().describe("File content (UTF-8)"),
            backup: z
                .boolean()
                .optional()
                .default(true)
                .describe("Back up an existing file first (default true)"),
        },
        ({ sessionId, path, content, backup }) =>
            run("ssh_file_write", { sessionId, action: "write", path }, async () => {
                const { backupPath } = await sftpManager.writeFile(
                    sessionId,
                    path,
                    content,
                    backup,
                );
                return backupPath !== undefined
                    ? { written: true, backupPath }
                    : { written: true };
            }),
    );

    server.tool(
        "ssh_file_list",
        "List a remote directory.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run(
                "ssh_file_list",
                { sessionId, action: "list", path },
                async () => ({
                    entries: await sftpManager.listDir(sessionId, path),
                }),
            ),
    );

    server.tool(
        "ssh_file_stat",
        "Get info about a remote path. Returns exists, size, modified, isDirectory.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run(
                "ssh_file_stat",
                { sessionId, action: "stat", path },
                async () => {
                    if (!(await sftpManager.exists(sessionId, path)))
                        return { exists: false };
                    return {
                        exists: true,
                        ...(await sftpManager.stat(sessionId, path)),
                    };
                },
            ),
    );

    server.tool(
        "ssh_file_delete",
        "Delete a remote file. Requires allowDangerous: true; root paths are always refused.",
        { sessionId, path, allowDangerous },
        ({ sessionId, path, allowDangerous }) =>
            run(
                "ssh_file_delete",
                { sessionId, action: "delete", path, allowDangerous },
                async () => {
                    await sftpManager.unlink(sessionId, path);
                    return { deleted: true };
                },
            ),
    );

    server.tool(
        "ssh_mkdir",
        "Create a remote directory.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run("ssh_mkdir", { sessionId, action: "mkdir", path }, async () => {
                await sftpManager.mkdir(sessionId, path);
                return { created: true };
            }),
    );
}
