import { randomUUID } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { Client } from "ssh2";
import type { ConnectConfig } from "ssh2";
import type {
  ExecResult,
  SSHSession,
  SSHSessionConfig,
  ShellSession,
} from "./types.js";
import { agentSocket, resolveSshTarget } from "./ssh-config.js";
import { spawnProxyCommand } from "./proxy-command.js";
import {
  defaultHostKeyPolicy,
  verifyHostKey,
  type HostKeyResult,
} from "./known-hosts.js";

export interface SessionSummary {
  id: string;
  host: string;
  port: number;
  username: string;
  connectedAt: Date;
}

/** Everything ssh_connect reports back to the client after a successful dial. */
export interface ConnectInfo {
  id: string;
  host: string;
  port: number;
  username: string;
  hostKey: HostKeyResult;
}

const READY_TIMEOUT_MS = 20000;
/** Per-stream cap so one chatty command cannot exhaust process memory. */
const MAX_OUTPUT_CHARS = 1024 * 1024;

export interface ResolvedAuth {
  privateKey?: string;
  agent?: string;
}

/** Pick the first readable private key from the config, plus the local agent. */
function readAuthKeys(config: SSHSessionConfig, identityFiles: string[]): ResolvedAuth {
  const auth: ResolvedAuth = {};
  for (const file of identityFiles) {
    if (file.endsWith(".pub")) continue;
    try {
      if (!statSync(file).isFile()) continue;
      auth.privateKey = readFileSync(file, "utf8");
      break;
    } catch {
      // Unreadable identity files are skipped; the agent may still have the key.
    }
  }
  if (config.password === undefined && auth.privateKey === undefined) {
    const socket = agentSocket();
    if (socket !== null) auth.agent = socket;
  }
  return auth;
}

export class SessionManager {
  readonly sessions = new Map<string, SSHSession>();
  readonly shellSessions = new Map<string, ShellSession>();

  /** Open a connection and return its session ID plus the host key outcome. */
  connect(input: SSHSessionConfig): Promise<ConnectInfo> {
    const target = resolveSshTarget({
      host: input.host,
      port: input.port,
      username: input.username,
    });
    const config: SSHSessionConfig = {
      ...input,
      host: target.host,
      port: target.port,
      username: target.username,
    };
    const hostKeyPolicy = config.hostKeyPolicy ?? defaultHostKeyPolicy();

    return new Promise<ConnectInfo>((resolve, reject) => {
      const client = new Client();
      const id = randomUUID();
      let settled = false;
      let hostKey: HostKeyResult | undefined;

      const connectConfig: ConnectConfig = {
        host: target.host,
        port: target.port,
        username: target.username,
        keepaliveInterval: 30000,
        keepaliveCountMax: 3,
        readyTimeout: READY_TIMEOUT_MS,
        hostVerifier: (key: Buffer) => {
          hostKey = verifyHostKey({
            host: target.host,
            port: target.port,
            key,
            policy: hostKeyPolicy,
          });
          if (!hostKey.matched) {
            console.error(`[ssh-mcp-server] ${hostKey.reason}`);
          }
          return hostKey.ok;
        },
      };
      if (config.password !== undefined) connectConfig.password = config.password;
      const key = config.privateKey;
      const auth = readAuthKeys(config, target.identityFiles);
      const privateKey = key ?? auth.privateKey;
      if (privateKey !== undefined) {
        connectConfig.privateKey = privateKey;
        if (config.passphrase !== undefined) connectConfig.passphrase = config.passphrase;
      }
      if (auth.agent !== undefined) connectConfig.agent = auth.agent;
      if (
        config.password === undefined &&
        privateKey === undefined &&
        auth.agent === undefined
      ) {
        reject(
          new Error(
            `No password, privateKey, identity file, or SSH agent available for ${target.username}@${target.host}`,
          ),
        );
        return;
      }
      if (target.proxyCommand !== null) {
        connectConfig.sock = spawnProxyCommand(target.proxyCommand);
      }

      client.on("ready", () => {
        if (settled) return;
        settled = true;
        const now = new Date();
        this.sessions.set(id, {
          id,
          config,
          client,
          connectedAt: now,
          lastUsedAt: now,
        });
        resolve({
          id,
          host: target.host,
          port: target.port,
          username: target.username,
          hostKey: hostKey ?? {
            ok: true,
            matched: false,
            revoked: false,
            fingerprint: "",
            reason: "host key was not presented",
          },
        });
      });

      client.on("error", (err) => {
        if (!settled) {
          settled = true;
          client.end();
          const detail =
            hostKey !== undefined && !hostKey.ok ? ` (${hostKey.reason})` : "";
          reject(
            new Error(
              `SSH connection to ${target.host}:${target.port} failed: ${err.message}${detail}`,
            ),
          );
          return;
        }
        // Post-connect error: drop the session (a 'close' event usually follows).
        this.cleanup(id);
      });

      client.on("close", () => {
        if (!settled) {
          settled = true;
          reject(
            new Error(
              `SSH connection to ${target.host}:${target.port} closed before ready`,
            ),
          );
        }
        this.cleanup(id);
      });

      try {
        client.connect(connectConfig);
      } catch (err) {
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /** Close a session and any shells attached to it. */
  async disconnect(sessionId: string): Promise<void> {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    this.cleanup(sessionId);
    session.client.end();
  }

  getSession(sessionId: string): SSHSession | undefined {
    const session = this.sessions.get(sessionId);
    if (session) session.lastUsedAt = new Date();
    return session;
  }

  listSessions(): SessionSummary[] {
    return [...this.sessions.values()].map((s) => ({
      id: s.id,
      host: s.config.host,
      port: s.config.port ?? 22,
      username: s.config.username ?? "",
      connectedAt: s.connectedAt,
    }));
  }

  exec(sessionId: string, command: string): Promise<ExecResult> {
    const session = this.getSession(sessionId);
    if (!session) return Promise.reject(new Error(`Session not found: ${sessionId}`));

    return new Promise<ExecResult>((resolve, reject) => {
      session.client.exec(command, (err, stream) => {
        if (err) {
          reject(err);
          return;
        }
        let stdout = "";
        let stderr = "";
        let exitCode: number | null = null;
        let truncated = false;
        const append = (current: string, chunk: Buffer): string => {
          if (current.length >= MAX_OUTPUT_CHARS) {
            truncated = true;
            return current;
          }
          const next = current + chunk.toString("utf8");
          if (next.length > MAX_OUTPUT_CHARS) {
            truncated = true;
            return next.slice(0, MAX_OUTPUT_CHARS);
          }
          return next;
        };
        stream.on("exit", (code: number | null) => {
          exitCode = code;
        });
        stream.on("data", (d: Buffer) => {
          stdout = append(stdout, d);
        });
        stream.stderr.on("data", (d: Buffer) => {
          stderr = append(stderr, d);
        });
        stream.on("error", reject);
        stream.on("close", (code?: number | null) => {
          if (exitCode === null && typeof code === "number") exitCode = code;
          session.lastUsedAt = new Date();
          resolve(
            truncated
              ? { stdout, stderr, exitCode, truncated: true }
              : { stdout, stderr, exitCode },
          );
        });
      });
    });
  }

  /** Remove a session and its shells from the maps (idempotent). */
  private cleanup(sessionId: string): void {
    for (const [shellId, shell] of this.shellSessions) {
      if (shell.sshSessionId === sessionId) {
        try {
          shell.stream.end();
        } catch {
          // ignore
        }
        this.shellSessions.delete(shellId);
      }
    }
    this.sessions.delete(sessionId);
  }
}

export const sessionManager = new SessionManager();
