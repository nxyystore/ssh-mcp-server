<div align="center">

# ssh-mcp-server

**SSH access for AI agents through the Model Context Protocol**

[![npm](https://img.shields.io/npm/v/@nxyy/ssh-mcp?style=flat-square)](https://www.npmjs.com/package/@nxyy/ssh-mcp)
[![license](https://img.shields.io/github/license/nxyystore/ssh-mcp-server?style=flat-square)](LICENSE)
[![node](https://img.shields.io/node/v/@nxyy/ssh-mcp?style=flat-square)](package.json)

[Installation](#installation) · [Configuration](#configuration) · [Tools](#tools) · [Security](#security)

</div>

---

An MCP server that lets AI agents connect to remote hosts over SSH. Run commands, manage files, control services and containers, and monitor server health through a persistent connection.

## Features

- Persistent sessions: connect once, run many commands without reconnecting
- State preservation: shell environment and working directory persist between calls
- Host key verification: server keys are checked against `known_hosts` before a session opens
- Policy enforcement: commands are classified by risk, destructive operations require confirmation
- Audit logging: operations logged to stderr as JSON

## Installation

### npm (recommended)

```sh
bunx --bun @nxyy/ssh-mcp
```

Or install globally:

```sh
bun install -g @nxyy/ssh-mcp
ssh-mcp-server
```

### From source

Requires [Bun](https://bun.sh) for building.

```sh
git clone https://github.com/nxyystore/ssh-mcp-server.git
cd ssh-mcp-server
bun install
bun run build
node dist/index.js
```

## Configuration

### Claude Code

```sh
claude mcp add ssh -- npx @nxyy/ssh-mcp
```

Or with a local build:

```sh
claude mcp add ssh -- node /path/to/ssh-mcp-server/dist/index.js
```

### MCP config file

```json
{
  "mcpServers": {
    "ssh": {
      "command": "bunx --bun",
      "args": ["@nxyy/ssh-mcp"]
    }
  }
}
```

### SSH config

The server reads `~/.ssh/config`, so `ssh_connect` accepts a `Host` alias and applies `HostName`, `User`, `Port`, `IdentityFile` and `ProxyCommand`. First matching value wins, `*`/`?` patterns and `!` negations work, and `%h`/`%p`/`%r`/`%d` tokens are expanded. Explicit arguments always win over the file.

```json
{ "host": "barred" }
```

Set `SSH_CONFIG` to point at a different file.

### SSH agent

Without a password or key, the server uses your SSH agent (`SSH_AUTH_SOCK`, or the Windows OpenSSH pipe `\\.\pipe\openssh-ssh-agent`). Pass the socket explicitly if needed:

```json
{
  "mcpServers": {
    "ssh": {
      "command": "bunx --bun",
      "args": ["@nxyy/ssh-mcp"],
      "env": { "SSH_AUTH_SOCK": "/path/to/agent.sock" }
    }
  }
}
```

### Host key verification

Server keys are checked against `~/.ssh/known_hosts` (or `SSH_KNOWN_HOSTS`). Plain, `[host]:port`, wildcard and hashed `|1|` entries are supported, and `@revoked` entries always refuse the connection.

`ssh_connect` takes `hostKeyPolicy`:

| Policy | Unknown key | Typical use |
|--------|-------------|-------------|
| `strict` | Connection fails | Production hosts |
| `warn` | Connects, logs the fingerprint to stderr | Default |
| `off` | Connects, no lookup | Throwaway labs |

Set `SSH_HOST_KEY_POLICY` to change the default. Every connection reports the server fingerprint and whether it was found in `known_hosts`, so a first-time host is visible rather than silent.

## Architecture

```mermaid
flowchart LR
    subgraph Client
        A[MCP Client]
    end

    subgraph Server[ssh-mcp-server]
        direction TB
        T[Tools]
        T --> P[policy.ts]
        T --> AU[audit.ts]
        T --> V[validation.ts]
        T --> SM[session-manager.ts]
        SM --> SS[shell-session.ts]
        SM --> JM[job-manager.ts]
        SM --> SF[sftp-manager.ts]
        SM --> KH[known-hosts.ts]
    end

    subgraph Remote
        H[Remote Hosts]
    end

    A <-->|stdio| T
    SM <-->|SSH| H
```

## Tools

32 tools across 7 categories.

### Connection

| Tool | Description |
|------|-------------|
| `ssh_connect` | Open session by host or config alias; password, key, identity file or agent auth; verifies the host key |
| `ssh_disconnect` | Close session |
| `ssh_list_sessions` | List active sessions |

### Execution

| Tool | Description |
|------|-------------|
| `ssh_exec` | Run command, return stdout/stderr/exitCode |
| `ssh_shell_start` | Open interactive PTY shell |
| `ssh_shell_send` | Send input to shell |
| `ssh_shell_read` | Read shell output |
| `ssh_shell_close` | Close shell |

### Background Jobs

| Tool | Description |
|------|-------------|
| `ssh_job_start` | Start long-running command |
| `ssh_job_status` | Check job state |
| `ssh_job_output` | Read job output |
| `ssh_job_kill` | Kill running job |
| `ssh_job_list` | List jobs |

### Files (SFTP)

| Tool | Description |
|------|-------------|
| `ssh_file_read` | Read file contents |
| `ssh_file_write` | Write file with auto-backup |
| `ssh_file_list` | List directory |
| `ssh_file_stat` | Get file metadata |
| `ssh_file_delete` | Delete file (requires `allowDangerous`; root paths refused) |
| `ssh_mkdir` | Create directory |

### Status

| Tool | Description |
|------|-------------|
| `ssh_server_status` | System snapshot: OS, load, memory, disk, services, containers |

### Services (systemd)

| Tool | Risk | Description |
|------|------|-------------|
| `ssh_service_status` | safe | Show unit state |
| `ssh_service_start` | mutating | Start unit |
| `ssh_service_restart` | mutating | Restart with verification |
| `ssh_service_stop` | dangerous | Stop unit (requires `allowDangerous`) |
| `ssh_service_logs` | safe | Read journal entries |

### Docker

| Tool | Risk | Description |
|------|------|-------------|
| `ssh_docker_ps` | safe | List containers |
| `ssh_docker_logs` | safe | Container logs |
| `ssh_docker_start` | mutating | Start container |
| `ssh_docker_restart` | mutating | Restart container |
| `ssh_docker_stop` | dangerous | Stop container (requires `allowDangerous`) |
| `ssh_docker_compose_up` | mutating | Start compose stack |
| `ssh_docker_compose_down` | dangerous | Stop compose stack (requires `allowDangerous`) |

## Security

### Risk tiers

Commands are classified before execution:

| Tier | Behavior | Examples |
|------|----------|----------|
| `safe` | Runs | `ls`, `cat`, `docker ps`, `systemctl status` |
| `mutating` | Runs | `mv`, `cp`, `docker start`, `systemctl restart` |
| `dangerous` | Requires `allowDangerous: true` | `rm -rf`, `kill -9`, `docker stop` |
| `blocked` | Always refused | `shutdown`, `reboot`, `rm -rf /`, `mkfs` |

### Policy coverage

| Tools | Policy | Audit |
|-------|--------|-------|
| `ssh_exec`, `ssh_shell_*`, `ssh_job_*` | Yes | Yes |
| `ssh_service_*`, `ssh_docker_*` | Yes | Yes |
| `ssh_server_status` | Yes | No |
| `ssh_file_read`, `ssh_file_list`, `ssh_file_stat` | Yes (safe) | Yes |
| `ssh_file_write`, `ssh_mkdir` | Yes (mutating) | Yes |
| `ssh_file_delete` | Yes (dangerous, needs `allowDangerous`) | Yes |
| `ssh_connect`, `ssh_disconnect`, `ssh_list_sessions` | n/a | n/a |

> [!NOTE]
> `ssh_exec`, shell and job commands are classified and audited, but they still run in a real shell. Command text is never logged, only its length. Use a restricted account.

### Audit format

```json
{"timestamp":"...","sessionId":"...","command":"systemctl restart nginx","tier":"mutating","allowed":true,"exitCode":0,"durationMs":412}
```

### Limitations

- Credentials in memory: passwords/keys kept for session lifetime
- Timeouts do not cancel remote commands: use jobs for long work
- Session output is capped at 1 MB per stream (256 KB for shells); older data is dropped
- Sessions lost on restart

### Recommendations

1. Use a dedicated non-root account with limited sudo
2. Set `hostKeyPolicy: "strict"` (or `SSH_HOST_KEY_POLICY=strict`) once hosts are in `known_hosts`
3. Enable confirmation prompts in your MCP client
4. Prefer key authentication with passphrase
5. Keep `allowDangerous` off unless necessary
6. Review audit logs after agent sessions

## Development

```sh
bun install          # install dependencies
bun run build        # bundle to dist/index.js
bun test             # run the policy/validation/known-hosts tests
bun run typecheck    # type-check with tsc
bun run start        # run server
```

## License

[MIT](LICENSE)
