import type { Client, ClientChannel } from "ssh2";

/** Configuration needed to open an SSH connection. */
export interface SSHSessionConfig {
  host: string;
  /** Defaults to the config file's Port, then 22. */
  port?: number;
  /** Defaults to the config file's User, then the local account name. */
  username?: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
}

/** A live (or previously live) SSH connection managed by the server. */
export interface SSHSession {
  id: string;
  config: SSHSessionConfig;
  client: Client;
  connectedAt: Date;
  lastUsedAt: Date;
}

/** Result of running a single command over SSH. */
export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number | null;
}

/** An interactive PTY shell opened on an existing SSH session. */
export interface ShellSession {
  id: string;
  sshSessionId: string;
  stream: ClientChannel;
  buffer: string;
}
