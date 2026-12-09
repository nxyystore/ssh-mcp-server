/**
 * Command policy engine: classifies shell commands into risk tiers.
 *
 * The classifier is deliberately conservative. A compound command (pipes,
 * `;`, `&&`, `||`, subshells, backticks) takes the tier of its most risky
 * part, and unknown commands are treated as at least MUTATING.
 */

export enum RiskTier {
    SAFE = "safe",
    MUTATING = "mutating",
    DANGEROUS = "dangerous",
    BLOCKED = "blocked",
}

export interface Classification {
    tier: RiskTier;
    reason?: string;
}

const ORDER: Record<RiskTier, number> = {
    [RiskTier.SAFE]: 0,
    [RiskTier.MUTATING]: 1,
    [RiskTier.DANGEROUS]: 2,
    [RiskTier.BLOCKED]: 3,
};

function worst(a: Classification, b: Classification): Classification {
    return ORDER[b.tier] > ORDER[a.tier] ? b : a;
}

const safe = (reason?: string): Classification => ({
    tier: RiskTier.SAFE,
    reason,
});
const mut = (reason: string): Classification => ({
    tier: RiskTier.MUTATING,
    reason,
});
const danger = (reason: string): Classification => ({
    tier: RiskTier.DANGEROUS,
    reason,
});
const blocked = (reason: string): Classification => ({
    tier: RiskTier.BLOCKED,
    reason,
});

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

interface Segment {
    tokens: string[];
    /** Unquoted redirect targets (`> file`, `>> file`, `2> file`). */
    redirects: string[];
}

interface Parsed {
    segments: Segment[];
    /** Nested command strings from $(...), `...`, <(...), >(...). */
    nested: string[];
    /** Segment was connected to the next one by a pipe. */
    pipedInto: boolean[];
}

/** Find index of the `)` matching the `(` whose content starts at `start`. */
function matchParen(s: string, start: number): number {
    let depth = 1;
    let quote: string | null = null;
    for (let i = start; i < s.length; i++) {
        const c = s[i];
        if (c === "\\" && quote !== "'") {
            i++;
            continue;
        }
        if (quote) {
            if (c === quote) quote = null;
            continue;
        }
        if (c === "'" || c === '"') quote = c;
        else if (c === "(") depth++;
        else if (c === ")" && --depth === 0) return i;
    }
    return s.length;
}

function parse(command: string): Parsed {
    const segments: Segment[] = [];
    const pipedInto: boolean[] = [];
    const nested: string[] = [];

    let tokens: string[] = [];
    let redirects: string[] = [];
    let word = "";
    let inWord = false;
    let redirectNext = false;

    const endWord = () => {
        if (!inWord) return;
        if (redirectNext) {
            redirects.push(word);
            redirectNext = false;
        } else {
            tokens.push(word);
        }
        word = "";
        inWord = false;
    };
    const endSegment = (piped: boolean) => {
        endWord();
        redirectNext = false;
        if (tokens.length || redirects.length) {
            segments.push({ tokens, redirects });
            pipedInto.push(piped);
        }
        tokens = [];
        redirects = [];
    };

    let quote: string | null = null;
    for (let i = 0; i < command.length; i++) {
        const c = command[i];

        if (c === "\\" && quote !== "'") {
            if (i + 1 < command.length) {
                if (command[i + 1] !== "\n") {
                    word += command[i + 1];
                    inWord = true;
                }
                i++;
            }
            continue;
        }

        // Command substitution is live outside quotes and inside double quotes.
        if (quote !== "'") {
            if (c === "$" && command[i + 1] === "(") {
                const end = matchParen(command, i + 2);
                nested.push(command.slice(i + 2, end));
                word += "$(…)";
                inWord = true;
                i = end;
                continue;
            }
            if (c === "`") {
                const end = command.indexOf("`", i + 1);
                const stop = end === -1 ? command.length : end;
                nested.push(command.slice(i + 1, stop));
                word += "`…`";
                inWord = true;
                i = stop;
                continue;
            }
        }

        if (quote) {
            if (c === quote) quote = null;
            else word += c;
            continue;
        }

        if (c === "'" || c === '"') {
            quote = c;
            inWord = true;
            continue;
        }

        if ((c === "<" || c === ">") && command[i + 1] === "(") {
            const end = matchParen(command, i + 2);
            nested.push(command.slice(i + 2, end));
            word += "<(…)";
            inWord = true;
            i = end;
            continue;
        }

        if (c === ">") {
            // Redirect: drop a pure-digit fd prefix such as the `2` in `2>`.
            if (inWord && /^\d+$/.test(word)) {
                word = "";
                inWord = false;
            } else {
                endWord();
            }
            while (command[i + 1] === ">" || command[i + 1] === "|") i++;
            if (command[i + 1] === "&") {
                // `>&2`, `2>&1`: fd duplication, not a file write.
                i++;
                while (/[\d-]/.test(command[i + 1] ?? "")) i++;
                continue;
            }
            redirectNext = true;
            continue;
        }

        if (c === "<") {
            // Input redirect (or here-doc/here-string); the target is read-only.
            endWord();
            while (command[i + 1] === "<") i++;
            redirectNext = false;
            // swallow the following word as an input file
            let j = i + 1;
            while (command[j] === " " || command[j] === "\t") j++;
            i = j - 1;
            continue;
        }

        if (c === ";" || c === "\n") {
            endSegment(false);
            continue;
        }
        if (c === "&") {
            endSegment(false);
            if (command[i + 1] === "&") i++;
            continue;
        }
        if (c === "|") {
            const piped = command[i + 1] !== "|";
            if (!piped) i++;
            endSegment(piped);
            continue;
        }
        if (c === "(" || c === ")" || c === "{" || c === "}") {
            // grouping: treat as a separator (bare `{`/`}` only when standalone)
            if (c === "(" || c === ")" || !inWord) {
                if (c === "(" || c === ")") endSegment(false);
                else endWord();
                continue;
            }
        }

        if (c === " " || c === "\t" || c === "\r") {
            endWord();
            continue;
        }

        word += c;
        inWord = true;
    }
    endSegment(false);

    return { segments, nested, pipedInto };
}

// ---------------------------------------------------------------------------
// Classification helpers
// ---------------------------------------------------------------------------

const SAFE_COMMANDS = new Set([
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ps",
    "top",
    "htop",
    "df",
    "du",
    "free",
    "uptime",
    "whoami",
    "pwd",
    "echo",
    "printf",
    "wc",
    "stat",
    "file",
    "which",
    "whereis",
    "type",
    "id",
    "groups",
    "who",
    "w",
    "date",
    "hostname",
    "uname",
    "less",
    "more",
    "tree",
    "lsof",
    "netstat",
    "ss",
    "cd",
    "true",
    "false",
    "test",
    "[",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "cut",
    "tr",
    "uniq",
    "diff",
    "cmp",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "lscpu",
    "lsblk",
    "vmstat",
    "iostat",
    "nproc",
    "env",
    "printenv",
    "journalctl",
    "history",
    "column",
    "nl",
    "tac",
    "rev",
    "seq",
    "sleep",
    "locale",
    "arch",
    "ping",
    "dig",
    "nslookup",
    "host",
    "getent",
    "last",
    "lastlog",
    "jq",
]);

const ALWAYS_MUTATING = new Set([
    "mv",
    "cp",
    "mkdir",
    "touch",
    "tee",
    "ln",
    "install",
    "rmdir",
    "mktemp",
    "curl",
    "wget",
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "tar",
    "unzip",
    "zip",
    "gzip",
    "gunzip",
    "bzip2",
    "xz",
    "patch",
    "make",
    "export",
    "unset",
    "source",
    ".",
    "alias",
    "set",
    "kill",
    "nohup",
    "screen",
    "tmux",
    "at",
    "ip",
    "ifconfig",
    "sysctl",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "php",
    "bun",
    "deno",
    "cargo",
    "go",
    "gcc",
    "g++",
    "tsc",
    "ln",
    "chmod",
    "sort",
    "sed",
    "awk",
    "gawk",
    "find",
    "git",
    "docker",
    "systemctl",
    "service",
    "apt",
    "apt-get",
    "yum",
    "dnf",
    "pip",
    "pip3",
    "npm",
    "npx",
    "yarn",
    "pnpm",
    "brew",
    "apk",
    "pacman",
    "snap",
]);

const ALWAYS_DANGEROUS: Record<string, string> = {
    sudo: "privilege escalation",
    doas: "privilege escalation",
    su: "privilege escalation",
    pkill: "kills processes by pattern",
    killall: "kills processes by name",
    chown: "changes file ownership",
    chgrp: "changes file group ownership",
    truncate: "truncates files",
    shred: "destroys file contents",
    wipefs: "wipes filesystem signatures",
    fdisk: "partition editing",
    sfdisk: "partition editing",
    parted: "partition editing",
    gdisk: "partition editing",
    mount: "mounts filesystems",
    umount: "unmounts filesystems",
    iptables: "firewall changes",
    ip6tables: "firewall changes",
    nft: "firewall changes",
    ufw: "firewall changes",
    crontab: "modifies scheduled jobs",
    useradd: "user account changes",
    userdel: "user account changes",
    usermod: "user account changes",
    groupadd: "group changes",
    groupdel: "group changes",
    passwd: "password changes",
    visudo: "sudoers changes",
    eval: "evaluates arbitrary strings as code",
    exec: "replaces the shell process",
    swapoff: "disables swap",
    losetup: "block device changes",
    cryptsetup: "disk encryption changes",
    lvremove: "removes logical volumes",
    vgremove: "removes volume groups",
    pvremove: "removes physical volumes",
    history_clear: "clears history",
};

const BLOCKED_COMMANDS = new Set([
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "telinit",
]);

const SHELLS = new Set([
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
]);

/** Commands that run another command given as their arguments. */
const WRAPPERS = new Set([
    "env",
    "nohup",
    "time",
    "nice",
    "ionice",
    "timeout",
    "watch",
    "command",
    "builtin",
    "stdbuf",
    "setsid",
    "xargs",
    "strace",
    "ltrace",
    "chroot",
    "unbuffer",
    "script",
    "parallel",
    "flock",
]);

const SYSTEM_PATH =
    /^\/+(\*|\.|\.\.)?$|^\/\*$|^~\/?\*?$|^\$HOME\/?\*?$|^\/(bin|boot|dev|etc|lib|lib64|proc|root|sbin|sys|usr|var|home)\/?(\*)?$/;
const ROOT_PATH = /^(\/+(\*|\.|\.\.)?|\/\*|~\/?\*?|\$HOME\/?\*?)$/;
const RAW_DEVICE = /^\/dev\/(sd|hd|vd|xvd|nvme|mmcblk|md|dm-|loop|disk|mapper)/;
const HARMLESS_REDIRECT =
    /^(\/dev\/(null|stdout|stderr|stdin|tty)|\/proc\/self\/fd\/\d+)$/;

function basename(cmd: string): string {
    const stripped = cmd.replace(/\/+$/, "");
    const idx = stripped.lastIndexOf("/");
    return (idx >= 0 ? stripped.slice(idx + 1) : stripped).toLowerCase();
}

function flagsOf(args: string[]): {
    short: string;
    long: Set<string>;
    positional: string[];
} {
    let short = "";
    const long = new Set<string>();
    const positional: string[] = [];
    let endOfFlags = false;
    for (const a of args) {
        if (!endOfFlags && a === "--") {
            endOfFlags = true;
        } else if (!endOfFlags && a.startsWith("--")) {
            long.add(a.split("=")[0]);
        } else if (!endOfFlags && /^-[^-\d]/.test(a)) {
            short += a.slice(1);
        } else {
            positional.push(a);
        }
    }
    return { short, long, positional };
}

function classifyRm(args: string[]): Classification {
    const { short, long, positional } = flagsOf(args);
    const recursive = /[rR]/.test(short) || long.has("--recursive");
    if (long.has("--no-preserve-root")) return blocked("rm --no-preserve-root");
    if (recursive) {
        if (positional.some((p) => ROOT_PATH.test(p))) {
            return blocked("recursive rm of filesystem root or home");
        }
        if (positional.some((p) => SYSTEM_PATH.test(p))) {
            return blocked("recursive rm of a top-level system directory");
        }
        const force = short.includes("f") || long.has("--force");
        return danger(
            force ? "rm -rf is destructive" : "recursive rm is destructive",
        );
    }
    return mut("rm removes files");
}

function classifyKill(args: string[]): Classification {
    const { short, long } = flagsOf(args);
    const sig = args.find((a) => /^-(9|KILL|SIGKILL|s)$/i.test(a));
    if (sig || /9/.test(short) || long.has("--signal")) {
        // `-s TERM` is the only gentle form of -s; be conservative otherwise.
        const idx = args.indexOf("-s");
        if (
            !(
                idx >= 0 &&
                /^(TERM|HUP|INT|SIGTERM|SIGHUP|SIGINT|15|1|2)$/i.test(
                    args[idx + 1] ?? "",
                )
            )
        ) {
            return danger("kill -9 forcibly terminates processes");
        }
    }
    return mut("kill signals a process");
}

function classifyGit(args: string[]): Classification {
    const sub = args.find((a) => !a.startsWith("-")) ?? "";
    const rest = args.slice(args.indexOf(sub) + 1);
    const { short, long } = flagsOf(rest);
    switch (sub) {
        case "status":
        case "log":
        case "diff":
        case "show":
        case "ls-files":
        case "blame":
        case "describe":
        case "rev-parse":
        case "shortlog":
        case "grep":
        case "ls-remote":
        case "reflog":
        case "whatchanged":
        case "cat-file":
        case "tag":
            return /^(tag)$/.test(sub) && rest.some((a) => !a.startsWith("-"))
                ? mut("git tag creates a tag")
                : safe();
        case "branch":
        case "remote":
        case "config":
        case "stash":
            return rest.some(
                (a) => !a.startsWith("-") || /^-[dDmMcC]$/.test(a),
            ) && !(sub === "remote" && rest.length === 1 && rest[0] === "-v")
                ? /D|d/.test(short)
                    ? danger(`git ${sub} deletes data`)
                    : mut(`git ${sub} modifies repo state`)
                : safe();
        case "push":
            return long.has("--force") ||
                long.has("--force-with-lease") ||
                /f/.test(short) ||
                rest.some(
                    (a) => a.startsWith("+") || a === "--delete" || a === "-d",
                )
                ? danger("git push --force/delete rewrites remote history")
                : mut("git push modifies remote");
        case "reset":
            return long.has("--hard")
                ? danger("git reset --hard discards changes")
                : mut("git reset");
        case "clean":
            return danger("git clean deletes untracked files");
        case "checkout":
        case "restore":
            return rest.includes("--") || long.has("--force") || /f/.test(short)
                ? danger(`git ${sub} may discard changes`)
                : mut(`git ${sub} modifies working tree`);
        default:
            return mut(`git ${sub || "(unknown)"} may modify state`);
    }
}

function classifyDocker(args: string[]): Classification {
    const sub = args.find((a) => !a.startsWith("-")) ?? "";
    const rest = args.slice(args.indexOf(sub) + 1);
    const next = rest.find((a) => !a.startsWith("-")) ?? "";
    if (
        sub === "compose" ||
        sub === "container" ||
        sub === "image" ||
        sub === "volume" ||
        sub === "network" ||
        sub === "system"
    ) {
        if (
            /^(ls|ps|logs|inspect|top|stats|config|images|history|df|info|events)$/.test(
                next,
            )
        )
            return safe();
        if (/^(rm|stop|kill|down|prune|rmi|remove)$/.test(next))
            return danger(`docker ${sub} ${next} is destructive`);
        return mut(`docker ${sub} ${next}`.trim());
    }
    switch (sub) {
        case "ps":
        case "logs":
        case "images":
        case "inspect":
        case "info":
        case "version":
        case "stats":
        case "top":
        case "port":
        case "diff":
        case "history":
        case "events":
            return safe();
        case "rm":
        case "stop":
        case "kill":
        case "rmi":
        case "prune":
        case "down":
            return danger(`docker ${sub} is destructive`);
        default:
            return mut(`docker ${sub || "(unknown)"} changes container state`);
    }
}

function classifySystemctl(args: string[]): Classification {
    const sub = args.find((a) => !a.startsWith("-")) ?? "";
    if (/^(poweroff|reboot|halt|kexec|suspend|hibernate)$/.test(sub))
        return blocked(`systemctl ${sub} powers off the host`);
    if (
        /^(status|is-active|is-enabled|is-failed|list-units|list-unit-files|list-timers|list-sockets|show|cat|get-default|--version)$/.test(
            sub,
        )
    )
        return safe();
    if (
        /^(stop|disable|mask|kill|isolate|set-default|emergency|rescue)$/.test(
            sub,
        )
    )
        return danger(`systemctl ${sub} stops or disables services`);
    return mut(`systemctl ${sub || "(unknown)"} changes service state`);
}

function classifyPackageManager(name: string, args: string[]): Classification {
    const sub = args.find((a) => !a.startsWith("-")) ?? "";
    if (
        /^(remove|purge|uninstall|autoremove|erase|rm|un|unlink|delete|del)$/.test(
            sub,
        )
    ) {
        return danger(`${name} ${sub} removes packages`);
    }
    if (
        /^(list|ls|search|show|info|view|outdated|why|audit|config|--version|version|help|policy|depends|list-installed|query|root|bin|prefix)$/.test(
            sub,
        )
    ) {
        return safe();
    }
    return mut(`${name} ${sub || "(unknown)"} changes installed software`);
}

function classifyChmod(args: string[]): Classification {
    const { short, positional } = flagsOf(args);
    const mode = positional[0] ?? "";
    if (
        /^0?[0-7]?777$/.test(mode) ||
        /^a[+=]rwx$/.test(mode) ||
        (/^[ugo]*[+=]rwx$/.test(mode) &&
            /[ao]/.test(mode.split(/[+=]/)[0] || "a"))
    ) {
        return danger("world-writable permissions");
    }
    if (
        short.includes("R") &&
        positional.slice(1).some((p) => SYSTEM_PATH.test(p))
    ) {
        return danger("recursive chmod on a system directory");
    }
    return mut("chmod changes permissions");
}

function classifyFind(args: string[]): Classification {
    let result: Classification = safe();
    for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (a === "-delete") return danger("find -delete removes files");
        if (/^-(exec|execdir|ok|okdir)$/.test(a)) {
            let end = args.findIndex(
                (x, j) => j > i && (x === ";" || x === "+"),
            );
            if (end === -1) end = args.length;
            const inner = classifyTokens(args.slice(i + 1, end));
            result = worst(
                result,
                ORDER[inner.tier] > ORDER[RiskTier.MUTATING]
                    ? inner
                    : mut("find -exec runs commands"),
            );
            i = end;
        } else if (/^-(fprint|fprintf|fprint0|fls)$/.test(a)) {
            result = worst(result, mut("find writes output to a file"));
        }
    }
    return result;
}

function classifyTokens(tokens: string[], depth = 0): Classification {
    if (depth > 8) return danger("command nesting too deep to analyse");
    // Skip leading VAR=value assignments.
    let i = 0;
    while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) i++;
    const assigned = i > 0;
    if (i >= tokens.length)
        return assigned ? mut("variable assignment") : safe();

    const raw = tokens[i];
    const args = tokens.slice(i + 1);

    if (/[$`]/.test(raw) || (/^~/.test(raw) && false)) {
        return danger("command name is computed at runtime");
    }

    const cmd = basename(raw);
    const { short, long } = flagsOf(args);

    if (BLOCKED_COMMANDS.has(cmd))
        return blocked(`${cmd} would take the host down`);
    if (cmd.startsWith("mkfs")) return blocked("mkfs formats a filesystem");
    if (cmd === "dd") {
        return args.some((a) => /^(if|of)=/.test(a))
            ? args.some((a) => /^if=/.test(a))
                ? blocked("dd if= can overwrite devices")
                : danger("dd of= can overwrite data")
            : danger("dd");
    }
    if (cmd === "init" && /^[06]$/.test(args[0] ?? ""))
        return blocked("init changes runlevel to halt/reboot");
    if (cmd === "rm") return classifyRm(args);

    if (ALWAYS_DANGEROUS[cmd]) {
        let result = danger(ALWAYS_DANGEROUS[cmd]);
        if (cmd === "sudo" || cmd === "doas" || cmd === "su") {
            // Anything after the wrapper may be the real command (options such as
            // `-u user` make the offset ambiguous, so try every offset).
            for (let k = 1; k < tokens.length - i; k++) {
                const inner = classifyTokens(tokens.slice(i + k), depth + 1);
                if (inner.tier === RiskTier.BLOCKED)
                    result = worst(result, inner);
            }
        }
        return result;
    }

    if (SHELLS.has(cmd)) {
        const c = args.findIndex((a) => /^-[a-z]*c[a-z]*$/.test(a));
        if (c >= 0 && args[c + 1] !== undefined) {
            return worst(
                danger("runs a nested shell command"),
                classifyCommand(args[c + 1]),
            );
        }
        return danger("runs a shell or script");
    }

    if (WRAPPERS.has(cmd)) {
        let result =
            cmd === "env" &&
            args.every((a) => a.startsWith("-") || /^[A-Za-z_]\w*=/.test(a)) &&
            !args.some(
                (a) => /^[A-Za-z_]\w*=/.test(a) === false && !a.startsWith("-"),
            )
                ? safe()
                : mut(`${cmd} runs another command`);
        for (let k = 0; k < args.length; k++) {
            if (
                args[k].startsWith("-") ||
                /^[A-Za-z_]\w*=/.test(args[k]) ||
                /^\d+[smhd]?$/.test(args[k])
            )
                continue;
            result = worst(result, classifyTokens(args.slice(k), depth + 1));
            break;
        }
        return result;
    }

    switch (cmd) {
        case "kill":
            return classifyKill(args);
        case "chmod":
            return classifyChmod(args);
        case "git":
            return classifyGit(args);
        case "docker":
        case "podman":
        case "docker-compose":
            return classifyDocker(
                cmd === "docker-compose" ? ["compose", ...args] : args,
            );
        case "systemctl":
        case "service": {
            if (cmd === "service") {
                const act = args[1] ?? "";
                if (act === "status") return safe();
                if (/^(stop|disable|kill)$/.test(act))
                    return danger(`service ${act} stops a service`);
                return mut("service changes service state");
            }
            return classifySystemctl(args);
        }
        case "apt":
        case "apt-get":
        case "yum":
        case "dnf":
        case "pip":
        case "pip3":
        case "npm":
        case "yarn":
        case "pnpm":
        case "brew":
        case "apk":
        case "pacman":
        case "snap": {
            return classifyPackageManager(cmd, args);
        }
        case "npx":
        case "bunx":
            return mut("npx runs downloaded code");
        case "find":
            return classifyFind(args);
        case "sed":
            return /i/.test(short) || long.has("--in-place")
                ? mut("sed -i edits files in place")
                : safe();
        case "sort":
            return short.includes("o") || long.has("--output")
                ? mut("sort -o writes a file")
                : safe();
        case "awk":
        case "gawk":
            return args.some((a) =>
                /system\s*\(|\|\s*getline|print[^;]*>|\|\s*"/.test(a),
            )
                ? danger("awk script can run commands or write files")
                : safe();
        case "journalctl":
            return args.some(
                (a) => a.startsWith("--vacuum") || a === "--rotate",
            )
                ? danger("journalctl vacuum deletes logs")
                : safe();
        case "tee":
            return mut("tee writes files");
        case "env":
            return safe();
    }

    if (ALWAYS_MUTATING.has(cmd)) return mut(`${cmd} may change state`);
    if (SAFE_COMMANDS.has(cmd)) return safe();
    return mut(`unknown command '${cmd}' treated as mutating`);
}

function classifySegment(seg: Segment, pipedInto: boolean): Classification {
    let result = classifyTokens(seg.tokens);

    // Pipe into an interpreter (`curl ... | sh`) executes arbitrary input.
    if (pipedInto === false) {
        /* handled by caller with previous-segment knowledge */
    }

    for (const target of seg.redirects) {
        if (RAW_DEVICE.test(target))
            return blocked("redirect to a raw block device");
        if (HARMLESS_REDIRECT.test(target)) continue;
        if (/^\/dev\//.test(target)) {
            result = worst(result, danger("redirect to a device file"));
        } else {
            result = worst(result, mut("output redirection writes a file"));
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function classifyCommand(command: string): Classification {
    return classifyInner(command, 0);
}

function classifyInner(command: string, depth: number): Classification {
    if (depth > 8) return danger("command nesting too deep to analyse");
    if (!command.trim()) return safe("empty command");

    // Whole-string patterns that survive any quoting trick.
    if (
        /:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:\s*&?[^}]*\}\s*;?\s*:/.test(command) ||
        /:\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:/.test(command)
    ) {
        return blocked("fork bomb");
    }

    let result: Classification = safe();

    const sqlish = command.match(
        /\b(drop\s+(database|schema|table)|truncate\s+(table\s+)?\w+)/i,
    );
    if (sqlish) result = worst(result, danger(`destructive SQL: ${sqlish[0]}`));

    const parsed = parse(command);

    parsed.segments.forEach((seg, idx) => {
        result = worst(result, classifySegment(seg, parsed.pipedInto[idx]));
        // `x | sh`, `x | bash -s`, `x | sudo ...`: piping data into an interpreter.
        if (idx > 0 && parsed.pipedInto[idx - 1]) {
            const base = basename(
                seg.tokens.find((t) => !/^[A-Za-z_]\w*=/.test(t)) ?? "",
            );
            if (
                SHELLS.has(base) ||
                /^(python3?|perl|ruby|node|php|xargs|eval|source)$/.test(base)
            ) {
                result = worst(
                    result,
                    danger("pipes data into an interpreter"),
                );
            }
        }
    });

    for (const sub of parsed.nested) {
        result = worst(result, classifyInner(sub, depth + 1));
    }

    // Keep the first reason for the winning tier.
    return result;
}

export function checkPolicy(
    command: string,
    options?: { allowDangerous?: boolean },
): { allowed: boolean; tier: RiskTier; reason?: string } {
    const { tier, reason } = classifyCommand(command);
    switch (tier) {
        case RiskTier.BLOCKED:
            return {
                allowed: false,
                tier,
                reason: reason ?? "command is blocked by policy",
            };
        case RiskTier.DANGEROUS:
            return options?.allowDangerous
                ? { allowed: true, tier, reason }
                : {
                      allowed: false,
                      tier,
                      reason: `${reason ?? "dangerous command"} (requires confirmation: allowDangerous)`,
                  };
        default:
            return { allowed: true, tier, reason };
    }
}

// ---------------------------------------------------------------------------
// SFTP operations
// ---------------------------------------------------------------------------

export type FileAction = "read" | "list" | "stat" | "write" | "mkdir" | "delete";

const FILE_ACTION_TIERS: Record<FileAction, RiskTier> = {
    read: RiskTier.SAFE,
    list: RiskTier.SAFE,
    stat: RiskTier.SAFE,
    write: RiskTier.MUTATING,
    mkdir: RiskTier.MUTATING,
    delete: RiskTier.DANGEROUS,
};

/** Classify an SFTP operation. Deleting a root path is always blocked. */
export function checkFilePolicy(
    action: FileAction,
    remotePath: string,
    options?: { allowDangerous?: boolean },
): { allowed: boolean; tier: RiskTier; reason?: string } {
    const tier = FILE_ACTION_TIERS[action];
    if (action === "delete" && ROOT_PATH.test(remotePath.trim())) {
        return {
            allowed: false,
            tier: RiskTier.BLOCKED,
            reason: `refusing to delete ${remotePath}`,
        };
    }
    if (tier === RiskTier.DANGEROUS && !options?.allowDangerous) {
        return {
            allowed: false,
            tier,
            reason: "deleting a file is destructive (requires confirmation: allowDangerous)",
        };
    }
    return { allowed: true, tier };
}
