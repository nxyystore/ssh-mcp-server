import { spawn } from "node:child_process";
import { Duplex } from "node:stream";

const MAX_PROXY_STDERR = 4096;

/**
 * Run an ssh_config ProxyCommand and expose its stdio as a duplex stream,
 * which ssh2 accepts through `sock`.
 */
export function spawnProxyCommand(command: string): Duplex {
    const child = spawn(command, {
        shell: true,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
    });

    const stream = new Duplex({
        read() {
            // Data is pushed from the child as it arrives.
        },
        write(chunk, _encoding, callback) {
            const stdin = child.stdin;
            if (!stdin || stdin.destroyed) {
                callback(new Error("ProxyCommand stdin is closed"));
                return;
            }
            stdin.write(chunk, callback);
        },
        final(callback) {
            child.stdin?.end();
            callback();
        },
        destroy(error, callback) {
            child.kill();
            callback(error);
        },
    });

    let stderr = "";
    child.stdout.on("data", (data: Buffer) => {
        stream.push(data);
    });
    child.stdout.on("end", () => {
        stream.push(null);
    });
    child.stderr.on("data", (data: Buffer) => {
        if (stderr.length < MAX_PROXY_STDERR) stderr += data.toString("utf8");
    });
    child.stdin.on("error", () => {
        // The child closing its stdin early surfaces through the socket close path.
    });
    child.on("error", (error) => {
        stream.destroy(error);
    });
    child.on("close", (code) => {
        if (stderr.length > 0) {
            console.error(
                `[ssh-mcp-server] ProxyCommand stderr: ${stderr.trim()}`,
            );
        }
        if (code !== 0 && code !== null) {
            stream.destroy(new Error(`ProxyCommand exited with code ${code}`));
            return;
        }
        stream.push(null);
    });

    return stream;
}
