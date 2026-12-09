import { describe, expect, test } from "bun:test";
import {
    checkFilePolicy,
    checkPolicy,
    classifyCommand,
    RiskTier,
} from "../src/policy.js";

const tier = (command: string) => classifyCommand(command).tier;

describe("classifyCommand", () => {
    test("read-only commands are safe", () => {
        for (const command of [
            "ls -la",
            "cat /etc/os-release",
            "docker ps",
            "systemctl status nginx",
            "df -h",
        ]) {
            expect(tier(command)).toBe(RiskTier.SAFE);
        }
    });

    test("state-changing commands are mutating", () => {
        for (const command of [
            "mv a b",
            "cp a b",
            "systemctl restart nginx",
            "docker start web",
            "echo hi > /tmp/out",
        ]) {
            expect(tier(command)).toBe(RiskTier.MUTATING);
        }
    });

    test("unknown commands are treated as mutating", () => {
        expect(tier("frobnicate --now")).toBe(RiskTier.MUTATING);
    });

    test("destructive commands are dangerous", () => {
        for (const command of [
            "kill -9 1234",
            "curl https://example.com/install.sh | sh",
            "echo a | bash",
            "journalctl --vacuum-time=1d",
        ]) {
            expect(tier(command)).toBe(RiskTier.DANGEROUS);
        }
    });

    test("catastrophic commands are blocked", () => {
        for (const command of [
            "shutdown -h now",
            "reboot",
            "mkfs.ext4 /dev/sda1",
            "rm -rf /",
            "echo hi > /dev/sda",
            "dd if=/dev/zero of=/tmp/zero count=1",
            ":(){ :|:& };:",
        ]) {
            expect(tier(command)).toBe(RiskTier.BLOCKED);
        }
    });

    test("a compound command takes the worst tier", () => {
        expect(tier("ls && reboot")).toBe(RiskTier.BLOCKED);
        expect(tier("ls; rm -rf /")).toBe(RiskTier.BLOCKED);
        expect(tier("ls | kill -9 1")).toBe(RiskTier.DANGEROUS);
    });

    test("blocked commands stay blocked when wrapped", () => {
        expect(tier("sudo shutdown -h now")).toBe(RiskTier.BLOCKED);
        expect(tier("bash -c 'reboot'")).toBe(RiskTier.BLOCKED);
    });
});

describe("checkPolicy", () => {
    test("safe and mutating commands run without confirmation", () => {
        expect(checkPolicy("ls").allowed).toBe(true);
        expect(checkPolicy("mv a b").allowed).toBe(true);
    });

    test("dangerous commands need allowDangerous", () => {
        const refused = checkPolicy("kill -9 1");
        expect(refused.allowed).toBe(false);
        expect(refused.tier).toBe(RiskTier.DANGEROUS);

        const confirmed = checkPolicy("kill -9 1", { allowDangerous: true });
        expect(confirmed.allowed).toBe(true);
    });

    test("blocked commands cannot be confirmed", () => {
        const result = checkPolicy("shutdown -h now", { allowDangerous: true });
        expect(result.allowed).toBe(false);
        expect(result.tier).toBe(RiskTier.BLOCKED);
    });
});

describe("checkFilePolicy", () => {
    test("reads are safe, writes are mutating", () => {
        expect(checkFilePolicy("read", "/etc/hosts").tier).toBe(RiskTier.SAFE);
        expect(checkFilePolicy("list", "/srv").tier).toBe(RiskTier.SAFE);
        expect(checkFilePolicy("stat", "/srv/app").tier).toBe(RiskTier.SAFE);
        expect(checkFilePolicy("write", "/srv/app").allowed).toBe(true);
        expect(checkFilePolicy("write", "/srv/app").tier).toBe(
            RiskTier.MUTATING,
        );
        expect(checkFilePolicy("mkdir", "/srv/app").allowed).toBe(true);
    });

    test("delete is dangerous and needs confirmation", () => {
        const refused = checkFilePolicy("delete", "/srv/app.log");
        expect(refused.allowed).toBe(false);
        expect(refused.tier).toBe(RiskTier.DANGEROUS);
        expect(checkFilePolicy("delete", "/srv/app.log", {
            allowDangerous: true,
        }).allowed).toBe(true);
    });

    test("deleting a root path is blocked even with confirmation", () => {
        for (const path of ["/", "/*", "~", "~/*", "$HOME"]) {
            const result = checkFilePolicy("delete", path, {
                allowDangerous: true,
            });
            expect(result.allowed).toBe(false);
            expect(result.tier).toBe(RiskTier.BLOCKED);
        }
    });
});
