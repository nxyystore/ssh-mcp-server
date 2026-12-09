import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import {
    isLocalhost,
    sanitizeCommand,
    validateHost,
    validatePort,
    validateUsername,
} from "../src/validation.js";

describe("validateHost", () => {
    test("accepts hostnames and IP literals", () => {
        for (const host of [
            "example.com",
            "sub.example.co.uk",
            "localhost",
            "127.0.0.1",
            "10.0.0.5",
            "::1",
            "[::1]",
            "2001:db8::1",
        ]) {
            expect(validateHost(host)).toBe(true);
        }
    });

    test("rejects malformed or unsafe hosts", () => {
        for (const host of [
            "",
            " ",
            " example.com",
            "example.com ",
            "bad host",
            "example..com",
            "-example.com",
            "example.com;reboot",
            "example.com/../x",
            "999.1.1.1",
            "user@example.com",
        ]) {
            expect(validateHost(host)).toBe(false);
        }
    });

    test("allowLocalhost: false rejects loopback", () => {
        expect(validateHost("localhost", { allowLocalhost: false })).toBe(
            false,
        );
        expect(validateHost("127.0.0.5", { allowLocalhost: false })).toBe(
            false,
        );
        expect(validateHost("::1", { allowLocalhost: false })).toBe(false);
        expect(validateHost("example.com", { allowLocalhost: false })).toBe(
            true,
        );
    });
});

describe("isLocalhost", () => {
    test("recognises loopback forms only", () => {
        for (const host of ["localhost", "api.localhost", "127.0.0.1", "::1"]) {
            expect(isLocalhost(host)).toBe(true);
        }
        for (const host of ["example.com", "10.0.0.1", "128.0.0.1"]) {
            expect(isLocalhost(host)).toBe(false);
        }
    });
});

describe("validatePort", () => {
    test("accepts 1-65535 only", () => {
        expect(validatePort(22)).toBe(true);
        expect(validatePort(65535)).toBe(true);
        expect(validatePort(0)).toBe(false);
        expect(validatePort(65536)).toBe(false);
        expect(validatePort(22.5)).toBe(false);
    });
});

describe("validateUsername", () => {
    test("accepts real login names", () => {
        for (const name of ["deploy", "root", "DOMAIN\\user", "user@host", "a-b_c.d"]) {
            expect(validateUsername(name)).toBe(true);
        }
    });

    test("rejects option flags and shell metacharacters", () => {
        for (const name of ["", " ", "-rf", "a b", "user;reboot", "$(id)", "user`id`", "a|b"]) {
            expect(validateUsername(name)).toBe(false);
        }
    });
});

describe("sanitizeCommand", () => {
    let errorSpy: ReturnType<typeof spyOn>;

    beforeEach(() => {
        errorSpy = spyOn(console, "error").mockImplementation(() => {});
    });

    afterEach(() => {
        errorSpy.mockRestore();
    });

    test("returns the command unchanged", () => {
        expect(sanitizeCommand("ls -la")).toBe("ls -la");
    });

    test("rejects empty, blank and NUL-containing commands", () => {
        expect(() => sanitizeCommand("")).toThrow("must not be empty");
        expect(() => sanitizeCommand("   ")).toThrow("must not be empty");
        expect(() => sanitizeCommand("ls\0rm")).toThrow("NUL");
    });

    test("logs the command length but not the command", () => {
        sanitizeCommand("curl -H 'Authorization: Bearer secret' x");
        const logged = errorSpy.mock.calls.map((call: unknown[]) =>
            String(call[0]),
        );
        expect(
            logged.some((line: string) => line.includes("command received")),
        ).toBe(true);
        expect(logged.some((line: string) => line.includes("secret"))).toBe(
            false,
        );
    });
});
