import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * Host key verification against an OpenSSH known_hosts file.
 *
 * Supports the entry forms OpenSSH writes: plain hostnames, `[host]:port` for
 * non-standard ports, wildcard patterns, `!` negations, and hashed `|1|` host
 * fields. `@revoked` entries always fail verification.
 */

export type HostKeyPolicy = "strict" | "warn" | "off";

export interface HostKeyResult {
  /** True when the connection may proceed under the active policy. */
  ok: boolean;
  /** True when the server key exactly matches a known_hosts entry. */
  matched: boolean;
  /** True when the server key is listed under @revoked. */
  revoked: boolean;
  /** OpenSSH-style fingerprint, e.g. SHA256:abc… */
  fingerprint: string;
  /** Human-readable explanation, for logs and tool output. */
  reason: string;
}

interface KnownHostEntry {
  /** Raw host field: `example.com`, `[example.com]:2222`, `*.example.com`, `|1|…`. */
  hostField: string;
  keyType: string;
  key: Buffer;
  revoked: boolean;
}

export function knownHostsPath(): string {
  const fromEnv = process.env.SSH_KNOWN_HOSTS;
  if (fromEnv !== undefined && fromEnv.length > 0) return fromEnv;
  return join(homedir(), ".ssh", "known_hosts");
}

/** SHA256 fingerprint in the format `ssh-keygen -lf` prints. */
export function keyFingerprint(key: Buffer): string {
  const digest = createHash("sha256").update(key).digest("base64");
  return `SHA256:${digest.replace(/=+$/, "")}`;
}

/** Read the key type (`ssh-ed25519`, `ssh-rsa`, …) out of an SSH public key blob. */
function keyTypeOf(key: Buffer): string | null {
  if (key.length < 4) return null;
  const length = key.readUInt32BE(0);
  if (length <= 0 || length > 64 || 4 + length > key.length) return null;
  return key.subarray(4, 4 + length).toString("ascii");
}

function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

function wildcardMatch(pattern: string, name: string): boolean {
  const rx = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${rx}$`, "i").test(name);
}

/** Check a `|1|salt|hash` host field from a hashed known_hosts file. */
function hashedMatch(field: string, name: string): boolean {
  const parts = field.split("|");
  if (parts.length !== 4 || parts[1] !== "1") return false;
  const salt = Buffer.from(parts[2] ?? "", "base64");
  const expected = Buffer.from(parts[3] ?? "", "base64");
  const actual = createHmac("sha1", salt).update(name).digest();
  return safeEqual(actual, expected);
}

function matchesPattern(field: string, names: string[]): boolean {
  if (field.startsWith("|")) return names.some((n) => hashedMatch(field, n));
  const patterns = field.split(",");
  let hit = false;
  for (const pattern of patterns) {
    if (pattern.startsWith("!")) {
      if (names.some((n) => wildcardMatch(pattern.slice(1), n))) return false;
      continue;
    }
    if (names.some((n) => wildcardMatch(pattern, n))) hit = true;
  }
  return hit;
}

/** Parse known_hosts text into entries; malformed lines are ignored. */
export function parseKnownHosts(text: string): KnownHostEntry[] {
  const entries: KnownHostEntry[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const fields = line.split(/\s+/);
    let revoked = false;
    if (fields[0]?.startsWith("@")) {
      const marker = fields.shift()?.toLowerCase();
      if (marker !== "@revoked") continue;
      revoked = true;
    }
    const [hostField, keyType, key] = fields;
    if (hostField === undefined || keyType === undefined || key === undefined)
      continue;
    if (!/^(ssh-|ecdsa-|sk-)/.test(keyType)) continue;
    const decoded = Buffer.from(key, "base64");
    if (decoded.length === 0) continue;
    entries.push({ hostField, keyType, key: decoded, revoked });
  }
  return entries;
}

function readKnownHosts(path: string): KnownHostEntry[] {
  try {
    return parseKnownHosts(readFileSync(path, "utf8"));
  } catch {
    return [];
  }
}

/** Candidate names a known_hosts entry could use for this host and port. */
function lookupNames(host: string, port: number): string[] {
  return port === 22 ? [host] : [`[${host}]:${port}`];
}

/**
 * Verify a server host key. `policy` decides what an unknown key means:
 * `strict` fails the connection, `warn` allows it, `off` skips the lookup.
 */
export function verifyHostKey(options: {
  host: string;
  port: number;
  key: Buffer;
  policy: HostKeyPolicy;
  knownHostsFile?: string;
}): HostKeyResult {
  const { host, port, key, policy } = options;
  const fingerprint = keyFingerprint(key);
  const names = lookupNames(host, port);

  if (policy === "off") {
    return {
      ok: true,
      matched: false,
      revoked: false,
      fingerprint,
      reason: "host key verification is disabled",
    };
  }

  const entries = readKnownHosts(options.knownHostsFile ?? knownHostsPath());
  const type = keyTypeOf(key);
  const relevant = entries.filter(
    (entry) =>
      (type === null || entry.keyType === type) &&
      matchesPattern(entry.hostField, names),
  );

  if (relevant.some((entry) => entry.revoked)) {
    return {
      ok: false,
      matched: false,
      revoked: true,
      fingerprint,
      reason: `host key ${fingerprint} for ${host}:${port} is marked @revoked`,
    };
  }

  const matched = relevant.some(
    (entry) => entry.keyType === type && safeEqual(entry.key, key),
  );
  if (matched) {
    return {
      ok: true,
      matched: true,
      revoked: false,
      fingerprint,
      reason: `host key ${fingerprint} matches known_hosts`,
    };
  }

  const knownHost = relevant.length > 0;
  const detail = knownHost
    ? `host key mismatch for ${host}:${port} (${fingerprint})`
    : `${host}:${port} is not in known_hosts (${fingerprint})`;
  return {
    ok: policy !== "strict",
    matched: false,
    revoked: false,
    fingerprint,
    reason: policy === "strict" ? `host key verification failed: ${detail}` : detail,
  };
}

/** Default policy for new connections: SSH_HOST_KEY_POLICY, else `warn`. */
export function defaultHostKeyPolicy(): HostKeyPolicy {
  const raw = (process.env.SSH_HOST_KEY_POLICY ?? "").toLowerCase();
  return raw === "strict" || raw === "off" || raw === "warn" ? raw : "warn";
}
