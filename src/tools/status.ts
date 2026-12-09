import { z } from "zod";
import { server } from "../server.js";
import { sessionManager } from "../session-manager.js";
import { checkPolicy } from "../policy.js";
import type { ExecResult } from "../types.js";

/** Per-command timeout so one hung command cannot stall the whole snapshot. */
const STATUS_COMMAND_TIMEOUT_MS = 15000;

export interface ServerStatus {
    os: string;
    uptime: string;
    load: { one: number; five: number; fifteen: number };
    memory: {
        totalMB: number;
        usedMB: number;
        freeMB: number;
        percentUsed: number;
    };
    disks: Array<{
        mount: string;
        size: string;
        used: string;
        available: string;
        percentUsed: number;
    }>;
    failedServices: string[];
    dockerContainers?: Array<{ name: string; status: string }>;
    loggedInUsers: string[];
    /** Notes about sections that could not be collected (missing command, failed command, ...). */
    warnings?: string[];
}

/** Read-only commands only; every one must classify as SAFE under the policy engine. */
const COMMANDS = {
    uname: "uname -a",
    uptime: "uptime",
    free: "free -m",
    df: "df -h",
    failed: "systemctl list-units --failed --no-pager --no-legend",
    docker: "docker ps --format '{{.Names}}\\t{{.Status}}'",
    who: "who",
} as const;

/** Zod raw shape for the ssh_server_status tool input. */
export const serverStatusInputSchema = {
    sessionId: z.string().min(1).describe("ID of an existing SSH session"),
};

/** Run one command, failing if policy rejects it or it takes too long. */
async function runStatusCommand(
    sessionId: string,
    command: string,
): Promise<ExecResult> {
    const verdict = checkPolicy(command);
    if (!verdict.allowed) {
        throw new Error(
            `policy rejected status command "${command}": ${verdict.reason ?? verdict.tier}`,
        );
    }
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(
            () =>
                reject(
                    new Error(`timed out after ${STATUS_COMMAND_TIMEOUT_MS}ms`),
                ),
            STATUS_COMMAND_TIMEOUT_MS,
        );
    });
    try {
        return await Promise.race([
            sessionManager.exec(sessionId, command),
            timeout,
        ]);
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}

function lines(text: string): string[] {
    return text
        .split(/\r?\n/)
        .map((l) => l.trimEnd())
        .filter((l) => l.trim().length > 0);
}

function parseNumber(value: string | undefined): number {
    const n = Number.parseFloat(value ?? "");
    return Number.isFinite(n) ? n : 0;
}

function parsePercent(value: string | undefined): number {
    return parseNumber((value ?? "").replace("%", ""));
}

/** `uname -a` output, trimmed. */
export function parseUname(stdout: string): string {
    return lines(stdout)[0]?.trim() ?? "";
}

/**
 * `uptime` output, e.g.
 *   " 20:24:01 up 3 days,  4:12,  2 users,  load average: 0.10, 0.05, 0.01"
 * Returns the uptime phrase ("3 days,  4:12") and the three load averages.
 * Also accepts the "load averages: 1.23 1.45 1.67" form used by BSD/macOS.
 */
export function parseUptime(stdout: string): {
    uptime: string;
    load: { one: number; five: number; fifteen: number };
} {
    const text = lines(stdout)[0] ?? "";

    const loadMatch = text.match(/load averages?:\s*([\d.,\s]+)$/i);
    const loads = loadMatch
        ? loadMatch[1]
              .trim()
              .split(/[,\s]+/)
              .filter(Boolean)
        : [];
    const load = {
        one: parseNumber(loads[0]),
        five: parseNumber(loads[1]),
        fifteen: parseNumber(loads[2]),
    };

    // Phrase between "up " and the user count (or the load average, if no user count).
    let uptime = "";
    const upMatch = text.match(
        /\bup\s+(.*?)(?:,\s*\d+\s+users?\b|,\s*load averages?:|$)/i,
    );
    if (upMatch) uptime = upMatch[1].replace(/,\s*$/, "").trim();

    return { uptime, load };
}

/** `free -m` output: totals from the "Mem:" row. */
export function parseMemory(stdout: string): ServerStatus["memory"] {
    const memLine = lines(stdout).find((l) => /^Mem:/i.test(l.trim()));
    if (!memLine) throw new Error("no Mem: row in free output");
    const [, total, used, free] = memLine.trim().split(/\s+/);
    const totalMB = parseNumber(total);
    const usedMB = parseNumber(used);
    const percentUsed =
        totalMB > 0 ? Math.round((usedMB / totalMB) * 1000) / 10 : 0;
    return { totalMB, usedMB, freeMB: parseNumber(free), percentUsed };
}

/**
 * `df -h` output. Long filesystem names make procps put the numbers on the
 * following line, so a row with only one field is joined with the next line.
 */
export function parseDisks(stdout: string): ServerStatus["disks"] {
    const rows = lines(stdout).slice(1); // drop header
    const disks: ServerStatus["disks"] = [];
    let pending = "";
    for (const raw of rows) {
        const line = pending ? `${pending} ${raw.trim()}` : raw.trim();
        const fields = line.split(/\s+/);
        if (fields.length < 6) {
            pending = line;
            continue;
        }
        pending = "";
        // fields: filesystem size used avail use% mount...  (mount may contain spaces)
        const [, size, used, available, usePercent, ...mountParts] = fields;
        disks.push({
            mount: mountParts.join(" "),
            size,
            used,
            available,
            percentUsed: parsePercent(usePercent),
        });
    }
    return disks;
}

/** `systemctl list-units --failed --no-legend` output: one unit name per line. */
export function parseFailedServices(stdout: string): string[] {
    const units: string[] = [];
    for (const line of lines(stdout)) {
        // Some systemd versions prefix failed units with a bullet.
        const first = line.replace(/^[\s●*]+/, "").split(/\s+/)[0] ?? "";
        // Skip summary lines such as "0 loaded units listed."
        if (/\.[A-Za-z]+$/.test(first)) units.push(first);
    }
    return units;
}

/** `docker ps --format '{{.Names}}\t{{.Status}}'` output. */
export function parseDockerContainers(
    stdout: string,
): Array<{ name: string; status: string }> {
    return lines(stdout).map((line) => {
        const [name, ...rest] = line.split("\t");
        return { name: name.trim(), status: rest.join("\t").trim() };
    });
}

/** `who` output: unique login names (first column). */
export function parseLoggedInUsers(stdout: string): string[] {
    const users = new Set<string>();
    for (const line of lines(stdout)) {
        const name = line.trim().split(/\s+/)[0];
        if (name) users.add(name);
    }
    return [...users];
}

/**
 * Collect a comprehensive status snapshot of the remote host in one call.
 * Each section is collected independently: a failing section adds a warning
 * and leaves its field empty instead of failing the whole snapshot.
 */
export async function collectServerStatus(
    sessionId: string,
): Promise<ServerStatus> {
    if (!sessionManager.getSession(sessionId)) {
        throw new Error(`Session not found: ${sessionId}`);
    }

    const entries = Object.entries(COMMANDS) as Array<
        [keyof typeof COMMANDS, string]
    >;
    const settled = await Promise.allSettled(
        entries.map(([, cmd]) => runStatusCommand(sessionId, cmd)),
    );
    const results = new Map<
        keyof typeof COMMANDS,
        PromiseSettledResult<ExecResult>
    >();
    entries.forEach(([key], i) => results.set(key, settled[i]));

    const warnings: string[] = [];

    /** Stdout of a command, or undefined (and a warning) if it failed. */
    const stdoutOf = (key: keyof typeof COMMANDS): string | undefined => {
        const r = results.get(key)!;
        if (r.status === "rejected") {
            warnings.push(
                `${key}: ${r.reason instanceof Error ? r.reason.message : String(r.reason)}`,
            );
            return undefined;
        }
        if (r.value.exitCode !== 0) {
            warnings.push(
                `${key}: exit code ${r.value.exitCode}${r.value.stderr.trim() ? `: ${r.value.stderr.trim()}` : ""}`,
            );
            return undefined;
        }
        return r.value.stdout;
    };

    const run = <T>(
        key: keyof typeof COMMANDS,
        parse: (s: string) => T,
        fallback: T,
    ): T => {
        const out = stdoutOf(key);
        if (out === undefined) return fallback;
        try {
            return parse(out);
        } catch (err) {
            warnings.push(
                `${key}: could not parse output: ${err instanceof Error ? err.message : String(err)}`,
            );
            return fallback;
        }
    };

    const uptimeParts = run("uptime", parseUptime, {
        uptime: "",
        load: { one: 0, five: 0, fifteen: 0 },
    });
    const memory = run("free", parseMemory, {
        totalMB: 0,
        usedMB: 0,
        freeMB: 0,
        percentUsed: 0,
    });

    const status: ServerStatus = {
        os: run("uname", parseUname, ""),
        uptime: uptimeParts.uptime,
        load: uptimeParts.load,
        memory,
        disks: run("df", parseDisks, []),
        failedServices: run("failed", parseFailedServices, []),
        loggedInUsers: run("who", parseLoggedInUsers, []),
    };

    // Docker is optional: exit 127 means it is not installed, so omit the field silently.
    const dockerResult = results.get("docker")!;
    if (
        dockerResult.status === "fulfilled" &&
        dockerResult.value.exitCode === 127
    ) {
        // not installed: leave dockerContainers undefined
    } else {
        const dockerOut = stdoutOf("docker");
        if (dockerOut !== undefined)
            status.dockerContainers = run("docker", parseDockerContainers, []);
    }

    if (warnings.length > 0) status.warnings = warnings;
    return status;
}

let registered = false;

/**
 * Register the status tools on the shared server.
 * Safe to call more than once: already-registered tools are skipped.
 */
export function registerStatusTools(): void {
    if (registered) return;
    registered = true;

    server.tool(
        "ssh_server_status",
        "Get a comprehensive read-only status snapshot of the remote server in one call: OS, uptime, load averages, memory, disk usage, failed systemd services, docker containers (if docker is installed) and logged-in users.",
        serverStatusInputSchema,
        async ({ sessionId }) => {
            try {
                const status = await collectServerStatus(sessionId);
                return {
                    content: [
                        { type: "text" as const, text: JSON.stringify(status) },
                    ],
                    structuredContent: { ...status },
                };
            } catch (err) {
                const message =
                    err instanceof Error ? err.message : String(err);
                return {
                    content: [
                        {
                            type: "text" as const,
                            text: `ssh_server_status failed: ${message}`,
                        },
                    ],
                    isError: true,
                };
            }
        },
    );
}

registerStatusTools();
