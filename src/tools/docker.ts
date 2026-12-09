import { z } from "zod";
import { server } from "../server.js";
import { sessionManager } from "../session-manager.js";
import { checkPolicy, RiskTier } from "../policy.js";
import { logBlocked, startAudit } from "../audit.js";
import type { ExecResult } from "../types.js";

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const MAX_CONTAINER_LENGTH = 255;
// Docker names: letters, digits, `_`, `.`, `-`. The first character must be
// alphanumeric so a name can never be read as a command-line flag.
const CONTAINER_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
// Duration (`10m`) or timestamp (`2026-01-01T00:00:00Z`). No spaces or quotes.
const SINCE = /^[A-Za-z0-9][A-Za-z0-9:.+-]{0,63}$/;
const MAX_PATH_LENGTH = 4096;

/** True when `name` is a valid container name or ID. */
export function validateContainerName(name: string): boolean {
    return (
        typeof name === "string" &&
        name.length <= MAX_CONTAINER_LENGTH &&
        CONTAINER_NAME.test(name)
    );
}

const containerSchema = z
    .string()
    .refine(validateContainerName, {
        message:
            "container must be a name or ID of letters, digits, '-', '_' or '.'",
    })
    .describe("Container name or ID");

const composePathSchema = z
    .string()
    .min(1)
    .max(MAX_PATH_LENGTH)
    .refine((p) => !/[\0\r\n]/.test(p), {
        message: "path must not contain NUL or newline characters",
    })
    .describe("Path to a compose file (passed to docker compose -f)");

/** Single-quote a value for a POSIX shell. */
function shellQuote(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}

// ---------------------------------------------------------------------------
// Policy + execution
// ---------------------------------------------------------------------------

const RANK: Record<RiskTier, number> = {
    [RiskTier.SAFE]: 0,
    [RiskTier.MUTATING]: 1,
    [RiskTier.DANGEROUS]: 2,
    [RiskTier.BLOCKED]: 3,
};

interface Gate {
    allowed: boolean;
    tier: RiskTier;
    reason: string;
}

/**
 * Classify a docker command with the policy engine, raised to at least
 * `minTier`. The floor exists because policy.ts reads the first non-flag word
 * after `docker compose`, so `docker compose -f <file> down` classifies as
 * MUTATING; the floor keeps compose down at DANGEROUS.
 */
function gate(
    command: string,
    minTier: RiskTier,
    allowDangerous: boolean,
    floorReason: string,
): Gate {
    const decision = checkPolicy(command, { allowDangerous });
    const escalated = RANK[minTier] > RANK[decision.tier];
    const tier = escalated ? minTier : decision.tier;
    const reason = escalated
        ? floorReason
        : (decision.reason ?? `${tier} command`);

    if (tier === RiskTier.BLOCKED) return { allowed: false, tier, reason };
    if (tier === RiskTier.DANGEROUS && !allowDangerous) {
        return {
            allowed: false,
            tier,
            reason: `${reason} (requires confirmation: allowDangerous)`,
        };
    }
    return { allowed: true, tier, reason };
}

/**
 * Check policy, run `command` on the session, audit it, and return the result.
 * Throws if the command is denied, fails to run, or exits non-zero.
 */
async function execDocker(
    sessionId: string,
    command: string,
    minTier: RiskTier,
    allowDangerous: boolean,
    floorReason = "docker command is destructive",
): Promise<ExecResult> {
    const g = gate(command, minTier, allowDangerous, floorReason);
    if (!g.allowed) {
        logBlocked(sessionId, command, g.tier);
        throw new Error(`blocked by policy: ${g.reason}`);
    }

    const finish = startAudit(sessionId, command, g.tier);
    let result: ExecResult;
    try {
        result = await sessionManager.exec(sessionId, command);
    } catch (err) {
        finish(null);
        throw err;
    }
    finish(result.exitCode);

    if (result.exitCode !== 0) {
        const detail = result.stderr.trim() || result.stdout.trim();
        throw new Error(
            `docker exited with code ${result.exitCode ?? "unknown"}${detail ? `: ${detail}` : ""}`,
        );
    }
    return result;
}

/** Combine stdout and stderr; docker writes progress output to stderr. */
function combinedOutput(result: ExecResult): string {
    return [result.stdout, result.stderr]
        .filter((s) => s.trim().length > 0)
        .join("\n")
        .trim();
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

export interface ContainerSummary {
    id: string;
    name: string;
    image: string;
    status: string;
    ports: string;
}

/** Parse `docker ps --format '{{json .}}'` output (one JSON object per line). */
export function parsePsOutput(stdout: string): ContainerSummary[] {
    return stdout
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0)
        .map((line) => {
            const j = JSON.parse(line) as Record<string, unknown>;
            const str = (v: unknown) => (typeof v === "string" ? v : "");
            return {
                id: str(j.ID),
                name: str(j.Names),
                image: str(j.Image),
                status: str(j.Status),
                ports: str(j.Ports),
            };
        });
}

async function dockerPs(sessionId: string, all: boolean) {
    const command = `docker ps${all ? " --all" : ""} --format '{{json .}}'`;
    const result = await execDocker(sessionId, command, RiskTier.SAFE, false);
    return { containers: parsePsOutput(result.stdout) };
}

async function dockerLogs(
    sessionId: string,
    container: string,
    tail: number,
    since?: string,
) {
    let command = `docker logs ${container} --tail ${tail}`;
    if (since !== undefined) command += ` --since ${shellQuote(since)}`;
    const result = await execDocker(sessionId, command, RiskTier.SAFE, false);
    return { logs: combinedOutput(result) };
}

async function dockerRestart(sessionId: string, container: string) {
    await execDocker(
        sessionId,
        `docker restart ${container}`,
        RiskTier.MUTATING,
        false,
    );
    return { restarted: true };
}

async function dockerStop(
    sessionId: string,
    container: string,
    allowDangerous: boolean,
) {
    await execDocker(
        sessionId,
        `docker stop ${container}`,
        RiskTier.DANGEROUS,
        allowDangerous,
        "docker stop halts a running container",
    );
    return { stopped: true };
}

async function dockerStart(sessionId: string, container: string) {
    await execDocker(
        sessionId,
        `docker start ${container}`,
        RiskTier.MUTATING,
        false,
    );
    return { started: true };
}

async function composeUp(sessionId: string, path: string, detach: boolean) {
    const command = `docker compose -f ${shellQuote(path)} up${detach ? " -d" : ""}`;
    const result = await execDocker(
        sessionId,
        command,
        RiskTier.MUTATING,
        false,
    );
    return { started: true, output: combinedOutput(result) };
}

async function composeDown(
    sessionId: string,
    path: string,
    allowDangerous: boolean,
) {
    await execDocker(
        sessionId,
        `docker compose -f ${shellQuote(path)} down`,
        RiskTier.DANGEROUS,
        allowDangerous,
        "docker compose down stops and removes the stack",
    );
    return { stopped: true };
}

// ---------------------------------------------------------------------------
// MCP registration
// ---------------------------------------------------------------------------

type ToolReply = {
    content: { type: "text"; text: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
};

function reply(data: Record<string, unknown>): ToolReply {
    return {
        content: [{ type: "text" as const, text: JSON.stringify(data) }],
        structuredContent: data,
    };
}

async function handle(
    toolName: string,
    fn: () => Promise<Record<string, unknown>>,
): Promise<ToolReply> {
    try {
        return reply(await fn());
    } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return {
            content: [
                {
                    type: "text" as const,
                    text: `${toolName} failed: ${message}`,
                },
            ],
            isError: true,
        };
    }
}

export function registerDockerTools(): void {
    server.tool(
        "ssh_docker_ps",
        "List Docker containers on an SSH session. Returns id, name, image, status and ports for each container.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            all: z
                .boolean()
                .default(false)
                .describe("Include stopped containers (default false)"),
        },
        async ({ sessionId, all }) =>
            handle("ssh_docker_ps", () => dockerPs(sessionId, all)),
    );

    server.tool(
        "ssh_docker_logs",
        "Get the logs of a Docker container. Returns the last `tail` lines, optionally only those since a duration (e.g. '10m') or timestamp.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            container: containerSchema,
            tail: z
                .number()
                .int()
                .min(0)
                .default(100)
                .describe(
                    "Number of lines from the end of the logs (default 100)",
                ),
            since: z
                .string()
                .regex(SINCE, {
                    message:
                        "since must be a duration like '10m' or a timestamp",
                })
                .optional()
                .describe("Only return logs since this duration or timestamp"),
        },
        async ({ sessionId, container, tail, since }) =>
            handle("ssh_docker_logs", () =>
                dockerLogs(sessionId, container, tail, since),
            ),
    );

    server.tool(
        "ssh_docker_restart",
        "Restart a Docker container. Mutating operation, checked against the command policy and audit-logged.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            container: containerSchema,
        },
        async ({ sessionId, container }) =>
            handle("ssh_docker_restart", () =>
                dockerRestart(sessionId, container),
            ),
    );

    server.tool(
        "ssh_docker_stop",
        "Stop a running Docker container. Dangerous operation: refused unless allowDangerous is true. Audit-logged.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            container: containerSchema,
            allowDangerous: z
                .boolean()
                .default(false)
                .describe(
                    "Confirm a dangerous operation (required to stop a container)",
                ),
        },
        async ({ sessionId, container, allowDangerous }) =>
            handle("ssh_docker_stop", () =>
                dockerStop(sessionId, container, allowDangerous),
            ),
    );

    server.tool(
        "ssh_docker_start",
        "Start a stopped Docker container. Mutating operation, checked against the command policy.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            container: containerSchema,
        },
        async ({ sessionId, container }) =>
            handle("ssh_docker_start", () => dockerStart(sessionId, container)),
    );

    server.tool(
        "ssh_docker_compose_up",
        "Start Docker Compose services from a compose file (docker compose -f <path> up). Mutating operation; audit-logged.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            path: composePathSchema,
            detach: z
                .boolean()
                .default(true)
                .describe(
                    "Run in the background with -d (default true). Foreground mode has no timeout and can hang the session.",
                ),
        },
        async ({ sessionId, path, detach }) =>
            handle("ssh_docker_compose_up", () =>
                composeUp(sessionId, path, detach),
            ),
    );

    server.tool(
        "ssh_docker_compose_down",
        "Stop and remove Docker Compose services (docker compose -f <path> down). Dangerous operation: refused unless allowDangerous is true. Audit-logged.",
        {
            sessionId: z
                .string()
                .min(1)
                .describe("ID of an existing SSH session"),
            path: composePathSchema,
            allowDangerous: z
                .boolean()
                .default(false)
                .describe(
                    "Confirm a dangerous operation (required to bring services down)",
                ),
        },
        async ({ sessionId, path, allowDangerous }) =>
            handle("ssh_docker_compose_down", () =>
                composeDown(sessionId, path, allowDangerous),
            ),
    );
}
