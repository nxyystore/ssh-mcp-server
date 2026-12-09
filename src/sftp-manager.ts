import type { SFTPWrapper, Stats } from "ssh2";
import { sessionManager } from "./session-manager.js";

export const DEFAULT_MAX_READ_BYTES = 1024 * 1024;

export interface DirEntry {
    name: string;
    type: "file" | "directory" | "link";
    size: number;
    modified: Date;
}

export interface ReadResult {
    content: string;
    size: number;
    truncated: boolean;
}

function toError(err: unknown): Error {
    return err instanceof Error ? err : new Error(String(err));
}

export class SFTPManager {
    // Keyed by the ssh2 Client so a dropped/reconnected session never reuses a stale channel.
    private readonly cache = new WeakMap<object, Promise<SFTPWrapper>>();

    private getSFTP(sessionId: string): Promise<SFTPWrapper> {
        const session = sessionManager.getSession(sessionId);
        if (!session)
            return Promise.reject(new Error(`Session not found: ${sessionId}`));

        const existing = this.cache.get(session.client);
        if (existing) return existing;

        const created = new Promise<SFTPWrapper>((resolve, reject) => {
            session.client.sftp((err, sftp) => {
                if (err) {
                    reject(err);
                    return;
                }
                const drop = () => {
                    if (this.cache.get(session.client) === created)
                        this.cache.delete(session.client);
                };
                sftp.on("close", drop);
                sftp.on("end", drop);
                sftp.on("error", drop);
                resolve(sftp);
            });
        });
        this.cache.set(session.client, created);
        created.catch(() => {
            if (this.cache.get(session.client) === created)
                this.cache.delete(session.client);
        });
        return created;
    }

    private async stats(sessionId: string, remotePath: string): Promise<Stats> {
        const sftp = await this.getSFTP(sessionId);
        return new Promise<Stats>((resolve, reject) => {
            sftp.stat(remotePath, (err, s) => (err ? reject(err) : resolve(s)));
        });
    }

    /** Read up to maxBytes of a file, reporting the full size and whether it was truncated. */
    async readFileDetailed(
        sessionId: string,
        remotePath: string,
        maxBytes: number = DEFAULT_MAX_READ_BYTES,
    ): Promise<ReadResult> {
        const sftp = await this.getSFTP(sessionId);
        const st = await this.stats(sessionId, remotePath);
        if (st.isDirectory()) throw new Error(`Is a directory: ${remotePath}`);
        const size = st.size;
        const limit = Math.min(size, maxBytes);
        if (limit <= 0) return { content: "", size, truncated: false };

        const content = await new Promise<string>((resolve, reject) => {
            const chunks: Buffer[] = [];
            const stream = sftp.createReadStream(remotePath, {
                start: 0,
                end: limit - 1,
            });
            stream.on("data", (c: Buffer) => chunks.push(c));
            stream.on("error", (e: unknown) => reject(toError(e)));
            stream.on("end", () =>
                resolve(Buffer.concat(chunks).toString("utf8")),
            );
        });
        return { content, size, truncated: size > maxBytes };
    }

    async readFile(
        sessionId: string,
        remotePath: string,
        maxBytes: number = DEFAULT_MAX_READ_BYTES,
    ): Promise<string> {
        return (await this.readFileDetailed(sessionId, remotePath, maxBytes))
            .content;
    }

    private async writeBuffer(
        sftp: SFTPWrapper,
        remotePath: string,
        data: Buffer,
    ): Promise<void> {
        await new Promise<void>((resolve, reject) => {
            const ws = sftp.createWriteStream(remotePath);
            ws.on("error", (e: unknown) => reject(toError(e)));
            ws.on("close", () => resolve());
            ws.end(data);
        });
    }

    private async readBuffer(
        sftp: SFTPWrapper,
        remotePath: string,
    ): Promise<Buffer> {
        return new Promise<Buffer>((resolve, reject) => {
            const chunks: Buffer[] = [];
            const rs = sftp.createReadStream(remotePath);
            rs.on("data", (c: Buffer) => chunks.push(c));
            rs.on("error", (e: unknown) => reject(toError(e)));
            rs.on("end", () => resolve(Buffer.concat(chunks)));
        });
    }

    /** Write a file. If it already exists and `backup` is true, copy it to `<path>.bak.<timestamp>` first. */
    async writeFile(
        sessionId: string,
        remotePath: string,
        content: string,
        backup = true,
    ): Promise<{ backupPath?: string }> {
        const sftp = await this.getSFTP(sessionId);
        let backupPath: string | undefined;

        if (backup && (await this.exists(sessionId, remotePath))) {
            const st = await this.stats(sessionId, remotePath);
            if (st.isDirectory())
                throw new Error(`Is a directory: ${remotePath}`);
            backupPath = `${remotePath}.bak.${new Date().toISOString().replace(/[:.]/g, "-")}`;
            await this.writeBuffer(
                sftp,
                backupPath,
                await this.readBuffer(sftp, remotePath),
            );
        }

        await this.writeBuffer(sftp, remotePath, Buffer.from(content, "utf8"));
        return backupPath !== undefined ? { backupPath } : {};
    }

    async listDir(sessionId: string, remotePath: string): Promise<DirEntry[]> {
        const sftp = await this.getSFTP(sessionId);
        return new Promise<DirEntry[]>((resolve, reject) => {
            sftp.readdir(remotePath, (err, list) => {
                if (err) {
                    reject(err);
                    return;
                }
                resolve(
                    list.map((item) => {
                        const a = item.attrs;
                        const type = a.isDirectory()
                            ? "directory"
                            : a.isSymbolicLink()
                              ? "link"
                              : "file";
                        return {
                            name: item.filename,
                            type,
                            size: a.size,
                            modified: new Date(a.mtime * 1000),
                        };
                    }),
                );
            });
        });
    }

    async exists(sessionId: string, remotePath: string): Promise<boolean> {
        const sftp = await this.getSFTP(sessionId);
        return new Promise<boolean>((resolve, reject) => {
            sftp.stat(remotePath, (err) => {
                if (!err) {
                    resolve(true);
                    return;
                }
                // SFTP status code 2 = NO_SUCH_FILE
                if ((err as { code?: number }).code === 2) resolve(false);
                else reject(err);
            });
        });
    }

    async stat(
        sessionId: string,
        remotePath: string,
    ): Promise<{ size: number; modified: Date; isDirectory: boolean }> {
        const s = await this.stats(sessionId, remotePath);
        return {
            size: s.size,
            modified: new Date(s.mtime * 1000),
            isDirectory: s.isDirectory(),
        };
    }

    async unlink(sessionId: string, remotePath: string): Promise<void> {
        const sftp = await this.getSFTP(sessionId);
        return new Promise<void>((resolve, reject) => {
            sftp.unlink(remotePath, (err) => (err ? reject(err) : resolve()));
        });
    }

    async mkdir(sessionId: string, remotePath: string): Promise<void> {
        const sftp = await this.getSFTP(sessionId);
        return new Promise<void>((resolve, reject) => {
            sftp.mkdir(remotePath, (err) => (err ? reject(err) : resolve()));
        });
    }
}

export const sftpManager = new SFTPManager();
