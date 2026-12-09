import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const DEFAULT_PORT = 22;

/** A resolved connection target: config keywords applied, tokens expanded. */
export interface ResolvedSshTarget {
    host: string;
    port: number;
    username: string;
    identityFiles: string[];
    proxyCommand: string | null;
}

interface Stanza {
    patterns: string[];
    values: Map<string, string[]>;
}

interface TargetInput {
    host: string;
    port?: number;
    username?: string;
}

function configPath(): string {
    return process.env.SSH_CONFIG ?? join(homedir(), ".ssh", "config");
}

function splitLine(line: string): { keyword: string; value: string } | null {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) return null;
    const match = /^([^\s=]+)\s*(?:=\s*|\s+)?(.*)$/.exec(trimmed);
    if (!match) return null;
    const keyword = match[1] ?? "";
    let value = (match[2] ?? "").trim();
    if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) {
        value = value.slice(1, -1);
    }
    return { keyword, value };
}

/**
 * Split an ssh_config into stanzas. The first stanza holds the global section
 * (lines before any Host keyword) and always matches.
 */
export function parseSshConfig(text: string): Stanza[] {
    const global: Stanza = { patterns: ["*"], values: new Map() };
    const stanzas: Stanza[] = [global];
    let current = global;
    for (const raw of text.split(/\r?\n/)) {
        const entry = splitLine(raw);
        if (!entry) continue;
        const keyword = entry.keyword.toLowerCase();
        if (keyword === "host") {
            const patterns = entry.value
                .split(/\s+/)
                .filter((p) => p.length > 0);
            current = {
                patterns: patterns.length > 0 ? patterns : ["*"],
                values: new Map(),
            };
            stanzas.push(current);
            continue;
        }
        const list = current.values.get(keyword) ?? [];
        list.push(entry.value);
        current.values.set(keyword, list);
    }
    return stanzas;
}

function wildcardMatch(pattern: string, host: string): boolean {
    const rx = pattern
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*/g, ".*")
        .replace(/\?/g, ".");
    return new RegExp(`^${rx}$`, "i").test(host);
}

function matches(stanza: Stanza, host: string): boolean {
    let hit = false;
    for (const pattern of stanza.patterns) {
        if (pattern.startsWith("!")) {
            if (wildcardMatch(pattern.slice(1), host)) return false;
            continue;
        }
        if (wildcardMatch(pattern, host)) hit = true;
    }
    return hit;
}

/** First value wins, like OpenSSH. */
function firstValue(
    stanzas: Stanza[],
    host: string,
    key: string,
): string | null {
    for (const stanza of stanzas) {
        if (!matches(stanza, host)) continue;
        const value = stanza.values.get(key)?.[0];
        if (value !== undefined && value.length > 0) return value;
    }
    return null;
}

/** Keyword may appear once per matching stanza (IdentityFile does). */
function allValues(stanzas: Stanza[], host: string, key: string): string[] {
    const out: string[] = [];
    for (const stanza of stanzas) {
        if (!matches(stanza, host)) continue;
        for (const value of stanza.values.get(key) ?? []) out.push(value);
    }
    return out;
}

function expand(
    value: string,
    tokens: { host: string; port: number; username: string },
): string {
    const home = homedir();
    let out = value.replace(/%%/g, "\u0000");
    out = out
        .replace(/%h/g, tokens.host)
        .replace(/%p/g, String(tokens.port))
        .replace(/%r/g, tokens.username)
        .replace(/%d/g, home);
    out = out.replace(/\u0000/g, "%");
    if (out === "~") return home;
    if (out.startsWith("~/") || out.startsWith("~\\"))
        return join(home, out.slice(2));
    return out;
}

function defaultUsername(): string {
    return process.env.USER ?? process.env.USERNAME ?? "";
}

/**
 * Resolve a host (name, alias or address) through ~/.ssh/config.
 * Explicit arguments win over config values.
 */
export function resolveSshTarget(input: TargetInput): ResolvedSshTarget {
    let stanzas: Stanza[] = [{ patterns: ["*"], values: new Map() }];
    try {
        stanzas = parseSshConfig(readFileSync(configPath(), "utf8"));
    } catch {
        // No config file is a normal case.
    }

    const alias = input.host.trim();
    const hostname = firstValue(stanzas, alias, "hostname") ?? alias;
    const configPort = Number.parseInt(
        firstValue(stanzas, alias, "port") ?? "",
        10,
    );
    const port =
        input.port ??
        (Number.isInteger(configPort) && configPort > 0
            ? configPort
            : DEFAULT_PORT);
    const username =
        input.username?.trim() ||
        firstValue(stanzas, alias, "user") ||
        defaultUsername();

    const tokens = { host: hostname, port, username };
    const identityFiles = allValues(stanzas, alias, "identityfile")
        .map((value) => expand(value, tokens))
        .filter((value) => value.length > 0);

    const rawProxy = firstValue(stanzas, alias, "proxycommand");
    const proxyCommand =
        rawProxy === null ||
        rawProxy.toLowerCase() === "none" ||
        rawProxy.length === 0
            ? null
            : expand(rawProxy, tokens);

    return { host: hostname, port, username, identityFiles, proxyCommand };
}

/** The local agent socket, including the Windows OpenSSH named pipe. */
export function agentSocket(): string | null {
    const env = process.env.SSH_AUTH_SOCK;
    if (env && env.length > 0) return env;
    if (process.platform === "win32") return "\\\\.\\pipe\\openssh-ssh-agent";
    return null;
}
