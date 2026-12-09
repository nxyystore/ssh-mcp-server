import { randomUUID } from "node:crypto";
import type { ClientChannel } from "ssh2";
import { sessionManager } from "./session-manager.js";

/** Per-stream cap so a long-running job cannot grow without bound. */
const MAX_JOB_OUTPUT_CHARS = 1024 * 1024;
const TRUNCATION_MARKER = "[ssh-mcp-server] earlier output dropped\n";

function appendBounded(current: string, chunk: string): string {
    const next = current + chunk;
    if (next.length <= MAX_JOB_OUTPUT_CHARS) return next;
    return TRUNCATION_MARKER + next.slice(next.length - MAX_JOB_OUTPUT_CHARS);
}

export interface Job {
    id: string;
    sessionId: string;
    command: string;
    status: "running" | "completed" | "failed" | "killed";
    stdout: string;
    stderr: string;
    exitCode: number | null;
    startedAt: Date;
    completedAt?: Date;
    stream?: ClientChannel; // For killing
}

export class JobManager {
    private jobs = new Map<string, Job>();

    /** Start a command in the background and return the job ID. */
    startJob(sessionId: string, command: string): Promise<string> {
        const session = sessionManager.getSession(sessionId);
        if (!session)
            return Promise.reject(new Error(`Session not found: ${sessionId}`));

        return new Promise<string>((resolve, reject) => {
            session.client.exec(command, (err, stream) => {
                if (err) {
                    reject(err);
                    return;
                }
                const job: Job = {
                    id: randomUUID(),
                    sessionId,
                    command,
                    status: "running",
                    stdout: "",
                    stderr: "",
                    exitCode: null,
                    startedAt: new Date(),
                    stream,
                };
                this.jobs.set(job.id, job);

                const finish = (status: Job["status"]): void => {
                    if (job.status !== "running") return;
                    job.status = status;
                    job.completedAt = new Date();
                    delete job.stream;
                };

                stream.on("exit", (code: number | null) => {
                    if (typeof code === "number") job.exitCode = code;
                });
                stream.on("data", (d: Buffer) => {
                    job.stdout = appendBounded(job.stdout, d.toString("utf8"));
                });
                stream.stderr.on("data", (d: Buffer) => {
                    job.stderr = appendBounded(job.stderr, d.toString("utf8"));
                });
                stream.on("error", (e: Error) => {
                    job.stderr += `\n[stream error] ${e.message}`;
                    finish("failed");
                });
                stream.on("close", (code?: number | null) => {
                    if (job.exitCode === null && typeof code === "number")
                        job.exitCode = code;
                    finish(job.exitCode === 0 ? "completed" : "failed");
                });

                resolve(job.id);
            });
        });
    }

    getJob(jobId: string): Job | undefined {
        return this.jobs.get(jobId);
    }

    listJobs(sessionId?: string): Job[] {
        const all = [...this.jobs.values()];
        return sessionId === undefined
            ? all
            : all.filter((j) => j.sessionId === sessionId);
    }

    readOutput(jobId: string): {
        stdout: string;
        stderr: string;
        complete: boolean;
    } {
        const job = this.jobs.get(jobId);
        if (!job) throw new Error(`Job not found: ${jobId}`);
        return {
            stdout: job.stdout,
            stderr: job.stderr,
            complete: job.status !== "running",
        };
    }

    async killJob(jobId: string): Promise<void> {
        const job = this.jobs.get(jobId);
        if (!job) throw new Error(`Job not found: ${jobId}`);
        if (job.status !== "running")
            throw new Error(`Job is not running (status: ${job.status})`);
        const stream = job.stream;
        // Mark killed first so the close handler doesn't overwrite the status.
        job.status = "killed";
        job.completedAt = new Date();
        delete job.stream;
        if (stream) {
            try {
                stream.signal("KILL");
            } catch {
                // server may not support signals; fall through to closing the channel
            }
            try {
                stream.close();
            } catch {
                // ignore
            }
        }
    }
}

export const jobManager = new JobManager();
