import { z } from "zod";
import { server } from "../server.js";
import { jobManager } from "../job-manager.js";
import type { Job } from "../job-manager.js";
import { checkPolicy, RiskTier } from "../policy.js";
import { startAudit, logBlocked } from "../audit.js";

function ok(data: Record<string, unknown>) {
    return {
        content: [{ type: "text" as const, text: JSON.stringify(data) }],
        structuredContent: data,
    };
}

function fail(tool: string, err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
        content: [
            { type: "text" as const, text: `${tool} failed: ${message}` },
        ],
        isError: true,
    };
}

function tailLines(text: string, n: number): string {
    if (n <= 0) return "";
    const lines = text.split("\n");
    // Ignore the empty piece after a trailing newline when counting.
    const hasTrailing = lines[lines.length - 1] === "";
    const effective = hasTrailing ? lines.length - 1 : lines.length;
    if (effective <= n) return text;
    return (
        lines.slice(effective - n, effective).join("\n") +
        (hasTrailing ? "\n" : "")
    );
}

function summarize(job: Job) {
    return {
        jobId: job.id,
        sessionId: job.sessionId,
        command: job.command,
        status: job.status,
        exitCode: job.exitCode,
        startedAt: job.startedAt.toISOString(),
        completedAt: job.completedAt?.toISOString() ?? null,
    };
}

let registered = false;

export function registerJobTools(): void {
    if (registered) return;
    registered = true;

    server.tool(
        "ssh_job_start",
        "Start a long-running command in the background on an existing session. Returns a jobId.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            command: z
                .string()
                .refine((c) => c.trim().length > 0, {
                    message: "command must not be empty",
                })
                .describe("Shell command to run in the background"),
            allowDangerous: z
                .boolean()
                .optional()
                .describe(
                    "Confirm execution of a command classified as dangerous",
                ),
        },
        async ({ sessionId, command, allowDangerous }) => {
            const policy = checkPolicy(command, { allowDangerous });
            if (!policy.allowed) {
                logBlocked(sessionId, command, policy.tier);
                return fail(
                    "ssh_job_start",
                    new Error(
                        policy.tier === RiskTier.BLOCKED
                            ? `command is blocked by policy${policy.reason ? ` (${policy.reason})` : ""}`
                            : `${policy.reason ?? "dangerous command"}. Re-run with allowDangerous: true to confirm.`,
                    ),
                );
            }
            const done = startAudit(sessionId, command, policy.tier);
            try {
                const jobId = await jobManager.startJob(sessionId, command);
                // Audit completion once the job leaves the running state.
                const timer = setInterval(() => {
                    const job = jobManager.getJob(jobId);
                    if (!job || job.status !== "running") {
                        clearInterval(timer);
                        done(job?.exitCode ?? null);
                    }
                }, 500);
                timer.unref();
                return ok({ jobId, status: "running" });
            } catch (err) {
                done(null);
                return fail("ssh_job_start", err);
            }
        },
    );

    server.tool(
        "ssh_job_status",
        "Get the status of a background job.",
        { jobId: z.string().min(1).describe("Job ID from ssh_job_start") },
        async ({ jobId }) => {
            const job = jobManager.getJob(jobId);
            if (!job)
                return fail(
                    "ssh_job_status",
                    new Error(`Job not found: ${jobId}`),
                );
            return ok({
                status: job.status,
                exitCode: job.exitCode,
                startedAt: job.startedAt.toISOString(),
                completedAt: job.completedAt?.toISOString() ?? null,
                outputLength: job.stdout.length + job.stderr.length,
            });
        },
    );

    server.tool(
        "ssh_job_output",
        "Read accumulated output of a background job (works while it is still running).",
        {
            jobId: z.string().min(1).describe("Job ID from ssh_job_start"),
            tail: z
                .number()
                .int()
                .positive()
                .optional()
                .describe("Only return the last N lines of each stream"),
        },
        async ({ jobId, tail }) => {
            try {
                const out = jobManager.readOutput(jobId);
                if (tail !== undefined) {
                    out.stdout = tailLines(out.stdout, tail);
                    out.stderr = tailLines(out.stderr, tail);
                }
                return ok({ ...out });
            } catch (err) {
                return fail("ssh_job_output", err);
            }
        },
    );

    server.tool(
        "ssh_job_kill",
        "Kill a running background job.",
        { jobId: z.string().min(1).describe("Job ID from ssh_job_start") },
        async ({ jobId }) => {
            try {
                await jobManager.killJob(jobId);
                return ok({ killed: true });
            } catch (err) {
                return fail("ssh_job_kill", err);
            }
        },
    );

    server.tool(
        "ssh_job_list",
        "List background jobs, optionally filtered by session.",
        {
            sessionId: z
                .string()
                .optional()
                .describe("Only list jobs for this session"),
        },
        async ({ sessionId }) => {
            const jobs = jobManager.listJobs(sessionId).map(summarize);
            return ok({ jobs });
        },
    );
}

registerJobTools();
