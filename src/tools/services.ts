import { z } from "zod";
import { server } from "../server.js";
import { sessionManager } from "../session-manager.js";
import { checkPolicy, RiskTier } from "../policy.js";
import { logAudit, startAudit } from "../audit.js";
import type { ExecResult } from "../types.js";

/** Delay before re-checking a unit after a restart. */
export const RESTART_VERIFY_DELAY_MS = 2000;
export const DEFAULT_LOG_LINES = 100;
const MAX_LOG_LINES = 10000;
const MAX_SINCE_LENGTH = 100;

const SERVICE_NAME_RE = /^[A-Za-z0-9._@-]+$/;

/** Returns an error message if the unit name is unsafe, otherwise null. */
export function validateServiceName(name: string): string | null {
    if (name.length === 0 || name.length > 256)
        return "serviceName must be 1-256 characters";
    if (!SERVICE_NAME_RE.test(name)) {
        return "serviceName may contain only letters, digits, '.', '_', '@' and '-'";
    }
    // A leading '-' would be parsed by systemctl/journalctl as an option.
    if (name.startsWith("-")) return "serviceName must not start with '-'";
    return null;
}

function assertServiceName(name: string): void {
    const err = validateServiceName(name);
    if (err) throw new Error(err);
}

const TIER_RANK: Record<RiskTier, number> = {
    [RiskTier.SAFE]: 0,
    [RiskTier.MUTATING]: 1,
    [RiskTier.DANGEROUS]: 2,
    [RiskTier.BLOCKED]: 3,
};

/** POSIX single-quote a value so it is passed to the remote shell as one literal word. */
function shellQuote(value: string): string {
    return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Run a command through the policy engine and the audit log.
 * Denied commands are logged (allowed: false) and never sent.
 * `maxTier` fails closed: a command the classifier rates above it is refused.
 */
async function runAudited(
    sessionId: string,
    command: string,
    opts: { maxTier: RiskTier; allowDangerous?: boolean },
): Promise<ExecResult> {
    const decision = checkPolicy(command, {
        allowDangerous: opts.allowDangerous,
    });
    const overTier = TIER_RANK[decision.tier] > TIER_RANK[opts.maxTier];
    if (!decision.allowed || overTier) {
        logAudit({
            timestamp: new Date(),
            sessionId,
            command,
            tier: decision.tier,
            allowed: false,
        });
        const reason = !decision.allowed
            ? (decision.reason ?? "not allowed by policy")
            : `classified as ${decision.tier}, above allowed tier ${opts.maxTier}`;
        throw new Error(`policy denied "${command}": ${reason}`);
    }

    const finish = startAudit(sessionId, command, decision.tier);
    let result: ExecResult;
    try {
        result = await sessionManager.exec(sessionId, command);
    } catch (err) {
        finish(null);
        throw err;
    }
    finish(result.exitCode);
    return result;
}

/** Like runAudited, but throws when the command exits non-zero. */
async function runOrThrow(
    action: string,
    sessionId: string,
    command: string,
    opts: { maxTier: RiskTier; allowDangerous?: boolean },
): Promise<ExecResult> {
    const result = await runAudited(sessionId, command, opts);
    if (result.exitCode !== 0) {
        const detail = (result.stderr || result.stdout).trim();
        throw new Error(
            `${action} failed (exit ${result.exitCode}): ${detail}`,
        );
    }
    return result;
}

export type ServiceStatusResult = {
    active: boolean;
    status: string;
    description: string;
    pid?: number;
    memory?: string;
    output: string;
};

/** Parse the human-readable output of `systemctl status`. */
export function parseServiceStatus(
    output: string,
): Omit<ServiceStatusResult, "output"> {
    const activeLine = output.match(/^\s*Active:\s+(.*)$/m);
    const status = activeLine ? activeLine[1].trim() : "";
    const header = output.match(/^\W*\s*(\S+\.\w+)\s+-\s+(.+)$/m);
    const pidMatch = output.match(/^\s*Main PID:\s+(\d+)/m);
    const memMatch = output.match(/^\s*Memory:\s+(\S+)/m);

    const result: Omit<ServiceStatusResult, "output"> = {
        active: /^active\b/.test(status),
        status,
        description: header ? header[2].trim() : "",
    };
    if (pidMatch) result.pid = Number(pidMatch[1]);
    if (memMatch) result.memory = memMatch[1];
    return result;
}

async function getServiceStatus(
    sessionId: string,
    serviceName: string,
): Promise<ServiceStatusResult> {
    assertServiceName(serviceName);
    // systemctl status exits non-zero for inactive units; that is a normal answer, not an error.
    const result = await runAudited(
        sessionId,
        `systemctl status ${serviceName} --no-pager`,
        {
            maxTier: RiskTier.SAFE,
        },
    );
    const output = [result.stdout, result.stderr]
        .filter((s) => s.length > 0)
        .join("\n")
        .trimEnd();
    return { ...parseServiceStatus(output), output };
}

export async function startService(
    sessionId: string,
    serviceName: string,
): Promise<{ started: true }> {
    assertServiceName(serviceName);
    await runOrThrow("start", sessionId, `systemctl start ${serviceName}`, {
        maxTier: RiskTier.MUTATING,
    });
    return { started: true };
}

export async function stopService(
    sessionId: string,
    serviceName: string,
    allowDangerous: boolean,
): Promise<{ stopped: true }> {
    assertServiceName(serviceName);
    await runOrThrow("stop", sessionId, `systemctl stop ${serviceName}`, {
        maxTier: RiskTier.DANGEROUS,
        allowDangerous,
    });
    return { stopped: true };
}

export type RestartResult = {
    restarted: true;
    verified?: boolean;
    status?: string;
};

export async function restartService(
    sessionId: string,
    serviceName: string,
    verify: boolean,
): Promise<RestartResult> {
    assertServiceName(serviceName);
    await runOrThrow("restart", sessionId, `systemctl restart ${serviceName}`, {
        maxTier: RiskTier.MUTATING,
    });
    if (!verify) return { restarted: true };

    await new Promise<void>((resolve) =>
        setTimeout(resolve, RESTART_VERIFY_DELAY_MS),
    );
    const st = await getServiceStatus(sessionId, serviceName);
    return { restarted: true, verified: st.active, status: st.status };
}

export async function getServiceLogs(
    sessionId: string,
    serviceName: string,
    lines: number,
    since?: string,
): Promise<{ logs: string }> {
    assertServiceName(serviceName);
    let command = `journalctl -u ${serviceName} -n ${lines} --no-pager`;
    if (since !== undefined) command += ` --since ${shellQuote(since)}`;
    const result = await runOrThrow("logs", sessionId, command, {
        maxTier: RiskTier.SAFE,
    });
    return { logs: result.stdout };
}

// ---------------------------------------------------------------------------
// MCP tool registration
// ---------------------------------------------------------------------------

const sessionIdSchema = z
    .string()
    .min(1)
    .describe("ID of an existing SSH session");

const serviceNameSchema = z
    .string()
    .refine((n) => validateServiceName(n) === null, {
        message:
            "invalid serviceName: use letters, digits, '.', '_', '@' or '-' (must not start with '-')",
    })
    .describe("systemd unit name, e.g. nginx or nginx.service");

const statusInputSchema = {
    sessionId: sessionIdSchema,
    serviceName: serviceNameSchema,
};

const restartInputSchema = {
    sessionId: sessionIdSchema,
    serviceName: serviceNameSchema,
    verify: z
        .boolean()
        .optional()
        .default(true)
        .describe(
            "After restarting, wait 2 seconds and check the unit is active (default true)",
        ),
};

const stopInputSchema = {
    sessionId: sessionIdSchema,
    serviceName: serviceNameSchema,
    allowDangerous: z
        .boolean()
        .optional()
        .default(false)
        .describe(
            "Must be true to stop a service (stopping is classified DANGEROUS)",
        ),
};

const startInputSchema = {
    sessionId: sessionIdSchema,
    serviceName: serviceNameSchema,
};

const logsInputSchema = {
    sessionId: sessionIdSchema,
    serviceName: serviceNameSchema,
    lines: z
        .number()
        .int()
        .min(1)
        .max(MAX_LOG_LINES)
        .optional()
        .default(DEFAULT_LOG_LINES)
        .describe("Number of log lines to return (default 100)"),
    since: z
        .string()
        .min(1)
        .max(MAX_SINCE_LENGTH)
        .refine((s) => !/[\u0000-\u001f\u007f]/.test(s), {
            message: "since must not contain control characters",
        })
        .optional()
        .describe(
            'Only logs after this time, e.g. "1h ago" or "2026-11-29 10:00"',
        ),
};

/** Run a tool body and wrap the result in MCP content, or an error result. */
async function respond(
    name: string,
    fn: () => Promise<Record<string, unknown>>,
) {
    try {
        const data = await fn();
        return {
            content: [{ type: "text" as const, text: JSON.stringify(data) }],
            structuredContent: { ...data },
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

let registered = false;

/** Register the systemd service tools on the shared server. Safe to call more than once. */
export function registerServiceTools(): void {
    if (registered) return;
    registered = true;

    server.tool(
        "ssh_service_status",
        "Get the systemd status of a service: active state, description, pid, memory and raw output.",
        statusInputSchema,
        async ({ sessionId, serviceName }) =>
            respond("ssh_service_status", () =>
                getServiceStatus(sessionId, serviceName),
            ),
    );

    server.tool(
        "ssh_service_restart",
        "Restart a systemd service (mutating). With verify (default true), waits 2 seconds and reports whether it is active.",
        restartInputSchema,
        async ({ sessionId, serviceName, verify }) =>
            respond("ssh_service_restart", () =>
                restartService(sessionId, serviceName, verify),
            ),
    );

    server.tool(
        "ssh_service_stop",
        "Stop a systemd service. Classified DANGEROUS: refused unless allowDangerous is true.",
        stopInputSchema,
        async ({ sessionId, serviceName, allowDangerous }) =>
            respond("ssh_service_stop", () =>
                stopService(sessionId, serviceName, allowDangerous),
            ),
    );

    server.tool(
        "ssh_service_start",
        "Start a systemd service (mutating).",
        startInputSchema,
        async ({ sessionId, serviceName }) =>
            respond("ssh_service_start", () =>
                startService(sessionId, serviceName),
            ),
    );

    server.tool(
        "ssh_service_logs",
        'Get recent journal logs for a systemd service, optionally since a time such as "1h ago".',
        logsInputSchema,
        async ({ sessionId, serviceName, lines, since }) =>
            respond("ssh_service_logs", () =>
                getServiceLogs(sessionId, serviceName, lines, since),
            ),
    );
}
