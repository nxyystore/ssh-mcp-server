import { describe, expect, test } from "bun:test";
import { createHmac } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
    keyFingerprint,
    parseKnownHosts,
    verifyHostKey,
} from "../src/known-hosts.js";

/** Build an SSH public key blob: uint32 length + key type + payload. */
function makeKey(label: string, type = "ssh-ed25519"): Buffer {
    const typeBytes = Buffer.from(type);
    const header = Buffer.alloc(4);
    header.writeUInt32BE(typeBytes.length, 0);
    return Buffer.concat([header, typeBytes, Buffer.from(label)]);
}

function writeHosts(lines: string[]): string {
    const dir = mkdtempSync(join(tmpdir(), "ssh-mcp-kh-"));
    const file = join(dir, "known_hosts");
    writeFileSync(file, lines.length === 0 ? "" : lines.join("\n") + "\n");
    return file;
}

function hashedField(host: string, salt: Buffer): string {
    const hash = createHmac("sha1", salt).update(host).digest("base64");
    return `|1|${salt.toString("base64")}|${hash}`;
}

const serverKey = makeKey("server");
const otherKey = makeKey("other");
const serverKeyBase64 = serverKey.toString("base64");

describe("keyFingerprint", () => {
    test("uses the OpenSSH SHA256 format without padding", () => {
        const fingerprint = keyFingerprint(serverKey);
        expect(fingerprint.startsWith("SHA256:")).toBe(true);
        expect(fingerprint).not.toContain("=");
    });

    test("is stable and key-dependent", () => {
        expect(keyFingerprint(serverKey)).toBe(keyFingerprint(serverKey));
        expect(keyFingerprint(serverKey)).not.toBe(keyFingerprint(otherKey));
    });
});

describe("parseKnownHosts", () => {
    test("ignores comments, blanks and non-key lines", () => {
        const entries = parseKnownHosts(
            [
                "# comment",
                "",
                "example.com ssh-ed25519 AAAAC3Nza",
                "not-a-key-line",
                "bad.example.com ssh-ed25519",
            ].join("\n"),
        );
        expect(entries).toHaveLength(1);
        expect(entries[0]?.hostField).toBe("example.com");
    });
});

describe("verifyHostKey", () => {
    test("matches a plain host entry on port 22", () => {
        const knownHostsFile = writeHosts([
            `example.com ssh-ed25519 ${serverKeyBase64}`,
        ]);
        const result = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "strict",
            knownHostsFile,
        });
        expect(result.matched).toBe(true);
        expect(result.ok).toBe(true);
    });

    test("strict rejects an unknown key, warn allows it", () => {
        const knownHostsFile = writeHosts([]);
        const strict = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "strict",
            knownHostsFile,
        });
        expect(strict.ok).toBe(false);
        expect(strict.matched).toBe(false);

        const warn = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "warn",
            knownHostsFile,
        });
        expect(warn.ok).toBe(true);
        expect(warn.matched).toBe(false);
        expect(warn.reason).toContain("not in known_hosts");
    });

    test("strict rejects a known host whose key changed", () => {
        const knownHostsFile = writeHosts([
            `example.com ssh-ed25519 ${otherKey.toString("base64")}`,
        ]);
        const result = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "strict",
            knownHostsFile,
        });
        expect(result.ok).toBe(false);
        expect(result.matched).toBe(false);
        expect(result.reason).toContain("mismatch");
    });

    test("non-standard ports require a bracketed entry", () => {
        const plain = writeHosts([
            `example.com ssh-ed25519 ${serverKeyBase64}`,
        ]);
        expect(
            verifyHostKey({
                host: "example.com",
                port: 2222,
                key: serverKey,
                policy: "strict",
                knownHostsFile: plain,
            }).matched,
        ).toBe(false);

        const bracketed = writeHosts([
            `[example.com]:2222 ssh-ed25519 ${serverKeyBase64}`,
        ]);
        expect(
            verifyHostKey({
                host: "example.com",
                port: 2222,
                key: serverKey,
                policy: "strict",
                knownHostsFile: bracketed,
            }).matched,
        ).toBe(true);
    });

    test("matches hashed host fields", () => {
        const host = "hidden.example.com";
        const knownHostsFile = writeHosts([
            `${hashedField(host, Buffer.from("0123456789abcdef"))} ssh-ed25519 ${serverKeyBase64}`,
        ]);
        const result = verifyHostKey({
            host,
            port: 22,
            key: serverKey,
            policy: "strict",
            knownHostsFile,
        });
        expect(result.matched).toBe(true);
    });

    test("supports wildcards and negations", () => {
        const knownHostsFile = writeHosts([
            `*.example.com,!bad.example.com ssh-ed25519 ${serverKeyBase64}`,
        ]);
        expect(
            verifyHostKey({
                host: "good.example.com",
                port: 22,
                key: serverKey,
                policy: "strict",
                knownHostsFile,
            }).matched,
        ).toBe(true);
        expect(
            verifyHostKey({
                host: "bad.example.com",
                port: 22,
                key: serverKey,
                policy: "strict",
                knownHostsFile,
            }).matched,
        ).toBe(false);
    });

    test("ignores entries with a different key type", () => {
        const knownHostsFile = writeHosts([
            `example.com ssh-rsa ${serverKeyBase64}`,
        ]);
        const result = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "warn",
            knownHostsFile,
        });
        expect(result.matched).toBe(false);
    });

    test("@revoked entries fail every policy except off", () => {
        const knownHostsFile = writeHosts([
            `@revoked example.com ssh-ed25519 ${serverKeyBase64}`,
        ]);
        for (const policy of ["strict", "warn"] as const) {
            const result = verifyHostKey({
                host: "example.com",
                port: 22,
                key: serverKey,
                policy,
                knownHostsFile,
            });
            expect(result.revoked).toBe(true);
            expect(result.ok).toBe(false);
        }
        expect(
            verifyHostKey({
                host: "example.com",
                port: 22,
                key: serverKey,
                policy: "off",
            }).ok,
        ).toBe(true);
    });

    test("off skips the known_hosts lookup entirely", () => {
        const result = verifyHostKey({
            host: "example.com",
            port: 22,
            key: serverKey,
            policy: "off",
            knownHostsFile: "/nonexistent/known_hosts",
        });
        expect(result.ok).toBe(true);
        expect(result.matched).toBe(false);
    });
});
