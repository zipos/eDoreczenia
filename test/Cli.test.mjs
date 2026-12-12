import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clearSession, loadSession, runCli, safeFilename, saveSession } from "../bin/cli.mjs";

const TEST_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

describe("CLI helpers and commands", () => {
    const tempDirs = [];
    const origKey = process.env.EDORECZENIA_KEY_HEX;
    const origSessionFile = process.env.EDORECZENIA_SESSION_FILE;

    afterEach(async () => {
        if (origKey === undefined) delete process.env.EDORECZENIA_KEY_HEX;
        else process.env.EDORECZENIA_KEY_HEX = origKey;

        if (origSessionFile === undefined) delete process.env.EDORECZENIA_SESSION_FILE;
        else process.env.EDORECZENIA_SESSION_FILE = origSessionFile;

        vi.restoreAllMocks();
        await Promise.all(tempDirs.splice(0).map((dir) => fs.rm(dir, { recursive: true, force: true })));
    });

    it("prints help and version", async () => {
        const logs = [];
        vi.spyOn(console, "log").mockImplementation((msg) => logs.push(String(msg)));

        expect(await runCli(["--help"])).toBe(0);
        expect(logs[0]).toMatch(/^Usage: edoreczenia <command>/);

        expect(await runCli(["--version"])).toBe(0);
        expect(logs[1]).toBe("0.1.1");
    });

    it("saves, loads, rejects tampering, and clears encrypted session", async () => {
        const dir = await fs.mkdtemp(path.join(os.tmpdir(), "edo-cli-test-"));
        tempDirs.push(dir);
        const sessionFile = path.join(dir, "session.enc");

        process.env.EDORECZENIA_KEY_HEX = TEST_KEY;
        process.env.EDORECZENIA_SESSION_FILE = sessionFile;

        const sample = { tokens: { dashboard: { accessToken: "secret-jwt-value", accessExpiresAt: 999999 } }, mailbox: null };
        await saveSession(sample);

        const stat = await fs.stat(sessionFile);
        expect(stat.mode & 0o777).toBe(0o600);

        const raw = await fs.readFile(sessionFile, "utf8");
        expect(raw).not.toContain("secret-jwt-value");

        const loaded = await loadSession();
        expect(loaded).toEqual(sample);

        // Tampering with ciphertext must fail authentication.
        const parsed = JSON.parse(raw);
        parsed.data = Buffer.from("tampered").toString("base64");
        await fs.writeFile(sessionFile, JSON.stringify(parsed));
        await expect(loadSession()).rejects.toThrow();

        await clearSession();
        expect(await loadSession()).toBeNull();
    });

    it("sanitizes untrusted filenames against path traversal", () => {
        expect(safeFilename("../../etc/passwd")).toBe("passwd");
        expect(safeFilename("..\\..\\secret.pdf")).toBe("secret.pdf");
        expect(safeFilename("")).toBe("attachment");
        expect(safeFilename(".")).toBe("attachment");
        expect(safeFilename("..")).toBe("attachment");
        expect(safeFilename("wniosek_2026.pdf")).toBe("wniosek_2026.pdf");
    });

    it("refuses send without --yes in non-interactive mode", async () => {
        const dir = await fs.mkdtemp(path.join(os.tmpdir(), "edo-cli-send-"));
        tempDirs.push(dir);
        process.env.EDORECZENIA_KEY_HEX = TEST_KEY;
        process.env.EDORECZENIA_SESSION_FILE = path.join(dir, "session.enc");
        await saveSession({
            tokens: {
                app: { accessToken: "tok", accessExpiresAt: Date.now() + 300_000 },
            },
            mailbox: { eDeliveryAddress: "AE:PL-11111-11111-AAAAA-11", organizationEpuapId: "1" },
        });

        const errors = [];
        vi.spyOn(console, "error").mockImplementation((msg) => errors.push(String(msg)));

        const code = await runCli(["send", "--to", "AE:PL-00000-00000-BBBBB-00", "--subject", "Test", "--text", "Hi"]);
        expect(code).toBe(1);
        expect(errors.join("\n")).toMatch(/Refusing to send without --yes/);
    });

    it("runs bin/edoreczenia.mjs smoke test", () => {
        const binPath = path.resolve("bin/edoreczenia.mjs");
        const helpOut = execFileSync(process.execPath, [binPath, "--help"], { encoding: "utf8" });
        expect(helpOut).toMatch(/^Usage: edoreczenia <command>/);
        const verOut = execFileSync(process.execPath, [binPath, "--version"], { encoding: "utf8" });
        expect(verOut.trim()).toBe("0.1.1");
    });
});
