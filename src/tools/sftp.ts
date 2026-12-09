import { z } from "zod";
import { server } from "../server.js";
import { DEFAULT_MAX_READ_BYTES, sftpManager } from "../sftp-manager.js";

const sessionId = z.string().min(1).describe("ID of an existing SSH session");
const path = z
    .string()
    .min(1)
    .refine((p) => !p.includes("\0"), {
        message: "path must not contain NUL bytes",
    })
    .describe("Remote path");

async function run(name: string, fn: () => Promise<Record<string, unknown>>) {
    try {
        const result = await fn();
        return {
            content: [{ type: "text" as const, text: JSON.stringify(result) }],
            structuredContent: result,
        };
    } catch (err) {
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
            run("ssh_file_read", async () => ({
                ...(await sftpManager.readFileDetailed(
                    sessionId,
                    path,
                    maxBytes,
                )),
            })),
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
            run("ssh_file_write", async () => {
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
            run("ssh_file_list", async () => ({
                entries: await sftpManager.listDir(sessionId, path),
            })),
    );

    server.tool(
        "ssh_file_stat",
        "Get info about a remote path. Returns exists, size, modified, isDirectory.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run("ssh_file_stat", async () => {
                if (!(await sftpManager.exists(sessionId, path)))
                    return { exists: false };
                return {
                    exists: true,
                    ...(await sftpManager.stat(sessionId, path)),
                };
            }),
    );

    server.tool(
        "ssh_file_delete",
        "Delete a remote file.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run("ssh_file_delete", async () => {
                await sftpManager.unlink(sessionId, path);
                return { deleted: true };
            }),
    );

    server.tool(
        "ssh_mkdir",
        "Create a remote directory.",
        { sessionId, path },
        ({ sessionId, path }) =>
            run("ssh_mkdir", async () => {
                await sftpManager.mkdir(sessionId, path);
                return { created: true };
            }),
    );
}
