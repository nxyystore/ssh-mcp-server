import { RiskTier } from "./policy.js";

export interface AuditEntry {
    timestamp: Date;
    sessionId: string;
    command: string;
    tier: RiskTier;
    allowed: boolean;
    exitCode?: number | null;
    durationMs?: number;
}

/** Write one audit entry to stderr as a single JSON line. */
export function logAudit(entry: AuditEntry): void {
    const line = JSON.stringify({
        timestamp: entry.timestamp.toISOString(),
        sessionId: entry.sessionId,
        command: entry.command,
        tier: entry.tier,
        allowed: entry.allowed,
        exitCode: entry.exitCode ?? null,
        durationMs: entry.durationMs ?? null,
    });
    process.stderr.write(line + "\n");
}

/** Log a command that was rejected by policy (never executed). */
export function logBlocked(
    sessionId: string,
    command: string,
    tier: RiskTier,
): void {
    logAudit({
        timestamp: new Date(),
        sessionId,
        command,
        tier,
        allowed: false,
    });
}

/**
 * Start timing an allowed command. Call the returned function once the command
 * finishes to write the audit entry with exit code and duration.
 */
export function startAudit(
    sessionId: string,
    command: string,
    tier: RiskTier,
): (exitCode?: number | null) => void {
    const timestamp = new Date();
    const started = Date.now();
    return (exitCode) =>
        logAudit({
            timestamp,
            sessionId,
            command,
            tier,
            allowed: true,
            exitCode,
            durationMs: Date.now() - started,
        });
}
