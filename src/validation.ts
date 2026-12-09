/**
 * Input validation helpers shared by the SSH tools.
 *
 * The validators are conservative allowlists: anything that is not clearly a
 * well-formed host, port or username is rejected before it reaches ssh2.
 */

const MAX_HOST_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;
const MAX_USERNAME_LENGTH = 255;

const HOSTNAME_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6 = /^[0-9A-Fa-f:.]+$/;
// Letters, digits and a few punctuation characters that appear in real login
// names (including DOMAIN\user and user@domain forms). Everything else,
// including whitespace, quotes, shell metacharacters and control characters,
// is rejected.
const USERNAME_ALLOWED = /^[A-Za-z0-9._@\\$-]+$/;

/** Returns true for loopback names and addresses (localhost, *.localhost, 127.0.0.0/8, ::1, 0.0.0.0). */
export function isLocalhost(host: string): boolean {
    const h = host
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, "");
    if (h === "localhost" || h.endsWith(".localhost")) return true;
    if (h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
    if (h === "0.0.0.0") return true;
    const m = IPV4.exec(h);
    return m !== null && Number(m[1]) === 127;
}

function isValidIPv4(host: string): boolean {
    const m = IPV4.exec(host);
    if (!m) return false;
    return m.slice(1).every((octet) => Number(octet) <= 255);
}

function isValidIPv6(host: string): boolean {
    // Structural check only; ssh2 / the OS resolver does the authoritative parse.
    return host.includes(":") && host.split(":").length >= 3 && IPV6.test(host);
}

function isValidHostname(host: string): boolean {
    if (host.length > MAX_HOST_LENGTH) return false;
    const labels = host.split(".");
    return labels.every(
        (label) =>
            label.length <= MAX_LABEL_LENGTH && HOSTNAME_LABEL.test(label),
    );
}

/**
 * Validate an SSH target host: a hostname, IPv4 or IPv6 literal.
 *
 * Rejects empty/blank values, whitespace and shell/URL metacharacters, and
 * malformed hostnames or IP literals. Loopback addresses are accepted by
 * default; pass `{ allowLocalhost: false }` to reject them.
 */
export function validateHost(
    host: string,
    options: { allowLocalhost?: boolean } = {},
): boolean {
    if (typeof host !== "string") return false;
    const h = host.trim();
    if (h.length === 0 || h !== host) return false;

    if (options.allowLocalhost === false && isLocalhost(h)) return false;

    if (h.includes(":") || (h.startsWith("[") && h.endsWith("]"))) {
        return isValidIPv6(h.replace(/^\[|\]$/g, ""));
    }
    if (/^\d+(\.\d+){3}$/.test(h)) return isValidIPv4(h);
    return isValidHostname(h);
}

/** Validate a TCP port: an integer from 1 to 65535. */
export function validatePort(port: number): boolean {
    return Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Validate an SSH username. Rejects empty/blank values, values longer than
 * 255 characters, leading dashes (which could be read as option flags), and
 * any character outside letters, digits, `. _ @ \ $ -`.
 */
export function validateUsername(username: string): boolean {
    if (typeof username !== "string") return false;
    if (username.trim().length === 0) return false;
    if (username.length > MAX_USERNAME_LENGTH) return false;
    if (username.startsWith("-")) return false;
    return USERNAME_ALLOWED.test(username);
}

/**
 * Basic command check before execution. Returns the command unchanged so it can
 * be used inline (`ssh.exec(sanitizeCommand(cmd))`).
 *
 * Throws if the command is not a string, is empty or blank, or contains a NUL
 * byte (which cannot be passed safely to a remote shell). The command text is
 * not logged, since it may contain secrets; only its length is written to stderr
 * (stdout is reserved for the MCP protocol).
 */
export function sanitizeCommand(command: string): string {
    if (typeof command !== "string") {
        throw new Error("command must be a string");
    }
    if (command.trim().length === 0) {
        throw new Error("command must not be empty");
    }
    if (command.includes("\0")) {
        throw new Error("command must not contain NUL bytes");
    }
    console.error(
        `[ssh-mcp-server] command received (${command.length} chars)`,
    );
    return command;
}
