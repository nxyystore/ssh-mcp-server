import { randomUUID } from "node:crypto";
import { sessionManager } from "./session-manager.js";
import type { ShellSession } from "./types.js";

/** Keep the tail of the buffer so a chatty shell cannot grow without bound. */
const MAX_BUFFER_CHARS = 256 * 1024;
const TRUNCATION_MARKER = "[ssh-mcp-server] earlier output dropped\n";

function appendBounded(current: string, chunk: string): string {
    const next = current + chunk;
    if (next.length <= MAX_BUFFER_CHARS) return next;
    return TRUNCATION_MARKER + next.slice(next.length - MAX_BUFFER_CHARS);
}

export class ShellManager {
    /** Open an interactive PTY shell on an SSH session; returns the shell ID. */
    startShell(sshSessionId: string): Promise<string> {
        const session = sessionManager.getSession(sshSessionId);
        if (!session)
            return Promise.reject(
                new Error(`Session not found: ${sshSessionId}`),
            );

        return new Promise<string>((resolve, reject) => {
            session.client.shell({ term: "xterm" }, (err, stream) => {
                if (err) {
                    reject(err);
                    return;
                }
                const id = randomUUID();
                const shell: ShellSession = {
                    id,
                    sshSessionId,
                    stream,
                    buffer: "",
                };
                stream.on("data", (d: Buffer) => {
                    shell.buffer = appendBounded(shell.buffer, d.toString("utf8"));
                });
                stream.stderr.on("data", (d: Buffer) => {
                    shell.buffer = appendBounded(shell.buffer, d.toString("utf8"));
                });
                stream.on("close", () => {
                    sessionManager.shellSessions.delete(id);
                });
                stream.on("error", () => {
                    sessionManager.shellSessions.delete(id);
                });
                sessionManager.shellSessions.set(id, shell);
                resolve(id);
            });
        });
    }

    private getShell(shellId: string): ShellSession {
        const shell = sessionManager.shellSessions.get(shellId);
        if (!shell) throw new Error(`Shell not found: ${shellId}`);
        return shell;
    }

    sendToShell(shellId: string, input: string): Promise<void> {
        return new Promise<void>((resolve, reject) => {
            let shell: ShellSession;
            try {
                shell = this.getShell(shellId);
            } catch (e) {
                reject(e);
                return;
            }
            shell.stream.write(input, (err?: Error | null) =>
                err ? reject(err) : resolve(),
            );
        });
    }

    /** Return accumulated output and clear the buffer. */
    readFromShell(shellId: string): string {
        const shell = this.getShell(shellId);
        const out = shell.buffer;
        shell.buffer = "";
        return out;
    }

    closeShell(shellId: string): void {
        const shell = this.getShell(shellId);
        sessionManager.shellSessions.delete(shellId);
        try {
            shell.stream.end();
        } catch {
            // ignore
        }
    }
}

export const shellManager = new ShellManager();
