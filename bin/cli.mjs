import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { parseArgs } from "node:util";
import {
    ApiError,
    EdoClient,
    EdoSession,
    EpuapXml,
    FlowHalt,
    QrExpiredError,
    ReceiptGuardError,
    SessionExpiredError,
    base64ToUtf8,
    describeError,
    isEpuapMessage,
    loginWithQr,
} from "../dist/index.js";

const KEYCHAIN_SERVICE = "edoreczenia";
const KEYCHAIN_ACCOUNT = "session-key";

const HELP_TEXT = `Usage: edoreczenia <command> [options]

Auth & session:
  login [--mailbox <ADE>] [--open] [--no-open]   Sign in via mObywatel QR
  logout                                           Log out and clear stored session
  status [--json]                                  Show mailbox & token status
  keepalive                                        Refresh expiring tokens
  mailboxes [--json]                               List accessible mailboxes
  use <ADE>                                        Switch active mailbox

Mailbox:
  folders [--json]                                 List folders and counts
  list [--label <L>] [--limit <N>] [--unread] [--subject <Q>] [--sender <Q>] [--json]
                                                   List messages (metadata only; safe)
  read <id> [--metadata] [--ack] [--json]          Read a message (needs --ack if unopened)
  download <id> [--attachment <aid>] [--archive] [--out <dir>] [--ack]
                                                   Download attachments or full ZIP archive
  send --to <ADE>... --subject <S> (--text <T> | --body-file <P>) [--attach <F>...] [--draft-only] [--yes]
                                                   Compose draft or send (legal effect!)
  search <query> [--ade] [--json]                  Search public entities or ADE registry

Global:
  -h, --help                                       Show this help
  -v, --version                                    Show version`;

/** Reads package version dynamically from package.json. */
export const getVersion = async () => {
    const raw = await fs.readFile(new URL("../package.json", import.meta.url), "utf8");
    return JSON.parse(raw).version ?? "0.0.0";
};

/** Returns the encrypted session file path. */
export const getSessionFilePath = () =>
    process.env.EDORECZENIA_SESSION_FILE ||
    path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "edoreczenia", "session.enc");

/** Sanitizes untrusted attachment filenames against path traversal. */
export const safeFilename = (name, fallback = "attachment") => {
    const base = path.basename(String(name ?? "").replaceAll("\\", "/")).replace(/[\x00-\x1f]/g, "").trim();
    if (!base || base === "." || base === "..") return fallback;
    return base;
};

const getEncryptionKey = ({ create = false } = {}) => {
    const envHex = process.env.EDORECZENIA_KEY_HEX;
    if (envHex !== undefined) {
        if (!/^[0-9a-f]{64}$/i.test(envHex)) {
            throw new Error("EDORECZENIA_KEY_HEX must be 64 hex characters (32 bytes)");
        }
        return Buffer.from(envHex, "hex");
    }
    if (process.platform !== "darwin") {
        throw new Error("Set EDORECZENIA_KEY_HEX (64 hex chars) on non-macOS systems");
    }

    try {
        const hex = execFileSync(
            "/usr/bin/security",
            ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"],
            { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
        ).trim();
        if (!/^[0-9a-f]{64}$/i.test(hex)) {
            throw new Error("Stored Keychain session-key has invalid format");
        }
        return Buffer.from(hex, "hex");
    } catch (err) {
        if (!create || err?.status !== 44) {
            if (err?.status === 44) return null;
            throw err;
        }
    }

    const key = randomBytes(32);
    // Feed via stdin (`security -i`) so the hex key never appears on process argv.
    execFileSync("/usr/bin/security", ["-i"], {
        input: `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a ${KEYCHAIN_ACCOUNT} -w ${key.toString("hex")}\n`,
        stdio: ["pipe", "pipe", "pipe"],
    });
    return key;
};

/** Encrypts and atomically writes SessionData with 0600 permissions. */
export const saveSession = async (sessionData) => {
    const key = getEncryptionKey({ create: true });
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const plaintext = Buffer.from(JSON.stringify(sessionData), "utf8");
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const payload = JSON.stringify({
        v: 1,
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        data: encrypted.toString("base64"),
    });

    const file = getSessionFilePath();
    const dir = path.dirname(file);
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp.${process.pid}`;
    await fs.writeFile(tmp, payload, { mode: 0o600 });
    await fs.chmod(tmp, 0o600);
    await fs.rename(tmp, file);
};

/** Loads and decrypts SessionData, or returns null when no session file exists. */
export const loadSession = async () => {
    const file = getSessionFilePath();
    let raw;
    try {
        raw = await fs.readFile(file, "utf8");
    } catch (err) {
        if (err?.code === "ENOENT") return null;
        throw err;
    }

    const key = getEncryptionKey({ create: false });
    if (!key) {
        throw new Error("Session file exists, but the decryption key is missing from Keychain");
    }

    const parsed = JSON.parse(raw);
    if (parsed?.v !== 1 || typeof parsed.iv !== "string" || typeof parsed.tag !== "string" || typeof parsed.data !== "string") {
        throw new Error("Corrupted encrypted session file");
    }

    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(parsed.iv, "base64"));
    decipher.setAuthTag(Buffer.from(parsed.tag, "base64"));
    const decrypted = Buffer.concat([decipher.update(Buffer.from(parsed.data, "base64")), decipher.final()]);
    return JSON.parse(decrypted.toString("utf8"));
};

/** Removes the encrypted session file and Keychain encryption key. */
export const clearSession = async () => {
    const file = getSessionFilePath();
    try {
        await fs.unlink(file);
    } catch (err) {
        if (err?.code !== "ENOENT") throw err;
    }

    if (process.env.EDORECZENIA_KEY_HEX === undefined && process.platform === "darwin") {
        try {
            execFileSync(
                "/usr/bin/security",
                ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT],
                { stdio: ["ignore", "pipe", "pipe"] }
            );
        } catch (err) {
            if (err?.status !== 44) throw err;
        }
    }
};

const withSession = async (fn) => {
    const data = await loadSession();
    if (!data) {
        console.error("Not logged in. Run: edoreczenia login");
        return 1;
    }

    let pendingSave = Promise.resolve();
    const session = EdoSession.fromJSON(data, {
        onChange: (next) => {
            pendingSave = pendingSave.then(() => saveSession(next));
        },
    });

    try {
        return (await fn(session)) ?? 0;
    } finally {
        await pendingSave;
    }
};

const promptLine = async (question) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    try {
        return (await rl.question(question)).trim();
    } finally {
        rl.close();
    }
};

const isKittyTerminal = () =>
    process.env.TERM === "xterm-ghostty" ||
    process.env.TERM_PROGRAM === "ghostty" ||
    Boolean(process.env.KITTY_WINDOW_ID);

const writeKittyPng = (b64, stream) => {
    const chunkSize = 4096;
    for (let i = 0; i < b64.length; i += chunkSize) {
        const chunk = b64.slice(i, i + chunkSize);
        const more = i + chunkSize < b64.length ? 1 : 0;
        const header = i === 0 ? `a=T,f=100,m=${more}` : `m=${more}`;
        stream.write(`\x1b_G${header};${chunk}\x1b\\`);
    }
    stream.write("\n");
};

const formatParty = (party) => {
    if (!party) return "-";
    const c = party.contributor;
    const name =
        [c?.firstName, c?.lastName].filter(Boolean).join(" ") ||
        [c?.companyName, c?.companyNameContinued].filter(Boolean).join("") ||
        party.warehouseName ||
        "";
    return name ? `${name} <${party.eDeliveryAddress}>` : party.eDeliveryAddress;
};

const formatDate = (value) => (value ? String(value).replace("T", " ").slice(0, 19) : "-");

const cmdLogin = async (args) => {
    const { values } = parseArgs({
        args,
        options: {
            mailbox: { type: "string" },
            open: { type: "boolean", default: false },
            "no-open": { type: "boolean", default: false },
        },
    });

    let tmpQrPath = null;
    const cleanupQr = async () => {
        if (!tmpQrPath) return;
        const target = tmpQrPath;
        tmpQrPath = null;
        await fs.unlink(target).catch(() => {});
    };

    const onSignal = () => {
        void cleanupQr().finally(() => process.exit(130));
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);

    try {
        const session = await loginWithQr({
            onQr: async (qr) => {
                await cleanupQr();
                const b64 = qr.image.replace(/^data:image\/png;base64,/, "");
                tmpQrPath = path.join(os.tmpdir(), `edoreczenia-qr-${process.pid}-${Date.now()}.png`);
                await fs.writeFile(tmpQrPath, Buffer.from(b64, "base64"), { mode: 0o600 });

                const expires = new Date(qr.expiresAt).toLocaleTimeString();
                if (isKittyTerminal() && !values.open && process.stderr.isTTY) {
                    writeKittyPng(b64, process.stderr);
                    console.error(`Scan this QR code in mObywatel (expires at ${expires}).`);
                    console.error(`If the inline QR isn't visible, re-run with: edoreczenia login --open`);
                } else if (process.platform === "darwin" && !values["no-open"]) {
                    spawn("/usr/bin/open", [tmpQrPath], { detached: true, stdio: "ignore" }).unref();
                    console.error(`Opened QR code in Preview (expires at ${expires}). Scan it in mObywatel.`);
                } else {
                    console.error(`QR code saved to ${tmpQrPath} (expires at ${expires}). Scan it in mObywatel.`);
                }
            },
            onChoice: async (options) => {
                if (!process.stdin.isTTY) {
                    throw new Error("Login requires choosing a context; run `edoreczenia login` in an interactive terminal.");
                }
                console.error("Choose login context:");
                options.forEach((opt, idx) => console.error(`  ${idx + 1}) ${opt.label}`));
                const answer = await promptLine(`Select [1-${options.length}]: `);
                const idx = Number.parseInt(answer, 10) - 1;
                if (!Number.isInteger(idx) || idx < 0 || idx >= options.length) {
                    throw new Error("Invalid selection");
                }
                return options[idx].id;
            },
        });

        try {
            await session.selectMailbox(values.mailbox);
        } catch (err) {
            if (err instanceof ApiError && err.code?.startsWith("ambiguous") && process.stdin.isTTY) {
                const mailboxes = await session.listMailboxes();
                console.error("Multiple mailboxes available:");
                mailboxes.forEach((m, idx) =>
                    console.error(`  ${idx + 1}) ${m.eDeliveryAddress}${m.organizationFullName ? ` (${m.organizationFullName})` : ""}`)
                );
                const answer = await promptLine(`Select mailbox [1-${mailboxes.length}]: `);
                const idx = Number.parseInt(answer, 10) - 1;
                if (!Number.isInteger(idx) || idx < 0 || idx >= mailboxes.length) {
                    throw new Error("Invalid mailbox selection");
                }
                await session.selectMailbox(mailboxes[idx].eDeliveryAddress);
            } else {
                throw err;
            }
        }

        await saveSession(session.toJSON());
        console.log(`Logged in. Active mailbox: ${session.mailbox?.eDeliveryAddress ?? "none"}`);
        return 0;
    } finally {
        process.removeListener("SIGINT", onSignal);
        process.removeListener("SIGTERM", onSignal);
        await cleanupQr();
    }
};

const cmdLogout = async () => {
    const data = await loadSession();
    if (data) {
        const session = EdoSession.fromJSON(data);
        await session.logout().catch(() => {});
    }
    await clearSession();
    console.log("Logged out and cleared local session.");
    return 0;
};

const cmdStatus = (args) =>
    withSession(async (session) => {
        const { values } = parseArgs({ args, options: { json: { type: "boolean", default: false } } });
        const clients = {};
        for (const name of ["dashboard", "app", "mu"]) {
            const t = session.tokens(name);
            if (t) {
                clients[name] = {
                    accessExpiresAt: new Date(t.accessExpiresAt).toISOString(),
                    refreshExpiresAt: t.refreshExpiresAt ? new Date(t.refreshExpiresAt).toISOString() : null,
                };
            }
        }
        const nextRefresh = session.nextRefreshAt();
        const info = {
            alive: session.isAlive(),
            mailbox: session.mailbox,
            nextRefreshAt: nextRefresh ? new Date(nextRefresh).toISOString() : null,
            clients,
        };
        if (values.json) {
            console.log(JSON.stringify(info, null, 2));
            return 0;
        }
        console.log(`Alive:   ${info.alive}`);
        console.log(`Mailbox: ${info.mailbox?.eDeliveryAddress ?? "(none)"}`);
        console.log(`Next refresh: ${info.nextRefreshAt ?? "-"}`);
        for (const [name, c] of Object.entries(clients)) {
            console.log(`Token ${name}: access until ${c.accessExpiresAt}, refresh until ${c.refreshExpiresAt ?? "-"}`);
        }
        return 0;
    });

const cmdMailboxes = (args) =>
    withSession(async (session) => {
        const { values } = parseArgs({ args, options: { json: { type: "boolean", default: false } } });
        const list = await session.listMailboxes();
        if (values.json) {
            console.log(JSON.stringify(list, null, 2));
            return 0;
        }
        const active = session.mailbox?.eDeliveryAddress;
        for (const m of list) {
            const mark = m.eDeliveryAddress === active ? "*" : " ";
            console.log(`${mark} ${m.eDeliveryAddress}${m.organizationFullName ? `  ${m.organizationFullName}` : ""}`);
        }
        return 0;
    });

const cmdUse = (args) =>
    withSession(async (session) => {
        const ade = args[0];
        if (!ade) {
            console.error("Usage: edoreczenia use <ADE>");
            return 1;
        }
        const mailbox = await session.selectMailbox(ade);
        console.log(`Active mailbox: ${mailbox.eDeliveryAddress}`);
        return 0;
    });

const cmdFolders = (args) =>
    withSession(async (session) => {
        const { values } = parseArgs({ args, options: { json: { type: "boolean", default: false } } });
        const edo = new EdoClient({ session });
        const folders = await edo.messages.folders();
        if (values.json) {
            console.log(JSON.stringify(folders, null, 2));
            return 0;
        }
        for (const f of folders) {
            const label = f.label ?? f.directoryLabel ?? f.name ?? "-";
            const name = f.name ?? label;
            const unread = f.unreadMessages ?? f.unread ?? 0;
            const total = f.allMessages ?? f.total ?? f.count ?? 0;
            console.log(`${label.padEnd(14)} ${String(name).padEnd(20)} unread=${unread} total=${total}`);
        }
        return 0;
    });

const cmdList = (args) =>
    withSession(async (session) => {
        const { values } = parseArgs({
            args,
            options: {
                label: { type: "string", default: "INBOX" },
                limit: { type: "string", default: "20" },
                unread: { type: "boolean", default: false },
                subject: { type: "string" },
                sender: { type: "string" },
                json: { type: "boolean", default: false },
            },
        });
        const limit = Number.parseInt(values.limit, 10);
        if (!Number.isInteger(limit) || limit <= 0) {
            console.error("--limit must be a positive integer");
            return 1;
        }

        const edo = new EdoClient({ session });
        const result = await edo.messages.list({
            label: values.label,
            limit,
            opened: values.unread ? false : undefined,
            subject: values.subject,
            sender: values.sender,
        });
        if (values.json) {
            console.log(JSON.stringify(result, null, 2));
            return 0;
        }
        const messages = result.messages ?? [];
        if (messages.length === 0) {
            console.log(`No messages in ${values.label.toUpperCase()}.`);
            return 0;
        }
        for (const m of messages) {
            const id = m.messageMetadata?.messageId ?? "-";
            const opened = m.messageControlData?.opened;
            const state = opened === false ? "UNREAD" : "OPENED";
            const date = formatDate(m.messageMetadata?.receiptDate ?? m.messageMetadata?.submissionDate);
            const from = formatParty(m.messageMetadata?.from);
            const subject = m.messageMetadata?.subject ?? "(no subject)";
            console.log(`[${state}] ${id} | ${date} | ${from} | ${subject}`);
        }
        return 0;
    });

const cmdRead = (args) =>
    withSession(async (session) => {
        const { values, positionals } = parseArgs({
            args,
            allowPositionals: true,
            options: {
                metadata: { type: "boolean", default: false },
                ack: { type: "boolean", default: false },
                "acknowledge-receipt": { type: "boolean", default: false },
                json: { type: "boolean", default: false },
            },
        });
        const id = positionals[0];
        if (!id) {
            console.error("Usage: edoreczenia read <messageId> [--metadata] [--ack] [--json]");
            return 1;
        }

        const ack = values.ack || values["acknowledge-receipt"];
        const edo = new EdoClient({ session });
        const meta = await edo.messages.get(id, { format: "metadata" });

        let payload;
        let epuapText = null;
        if (values.metadata) {
            payload = meta;
        } else if (isEpuapMessage(meta)) {
            payload = await edo.epuap.document(meta, { acknowledgeReceipt: ack });
            const xmlB64 = payload.messageMetadata?.content;
            if (xmlB64) epuapText = EpuapXml.stripForDisplay(base64ToUtf8(xmlB64));
        } else {
            payload = await edo.messages.get(meta, { acknowledgeReceipt: ack });
        }

        if (values.json) {
            console.log(JSON.stringify(payload, null, 2));
            return 0;
        }

        const mm = payload.messageMetadata ?? meta.messageMetadata ?? {};
        const mc = payload.messageControlData ?? meta.messageControlData ?? {};
        console.log(`ID:      ${mm.messageId ?? id}`);
        console.log(`Subject: ${mm.subject ?? "(no subject)"}`);
        console.log(`From:    ${formatParty(mm.from)}`);
        console.log(`To:      ${(mm.to ?? []).map(formatParty).join(", ") || "-"}`);
        console.log(`Date:    ${formatDate(mm.receiptDate ?? mm.submissionDate)}`);
        console.log(`Service: ${mm.service ?? "-"} | Status: ${mc.status ?? "-"} | Opened: ${mc.opened ?? "-"}`);

        const body = epuapText ?? payload.textBody;
        if (body) console.log(`\n${body}`);

        const attachments = payload.attachments ?? [];
        if (attachments.length > 0) {
            console.log("\nAttachments:");
            for (const att of attachments) {
                const fm = att.file?.fileMetadata;
                console.log(`  ${att.attachmentId}  ${fm?.filename ?? "(unnamed)"}  (${fm?.size ?? "?"} B)`);
            }
        }
        return 0;
    });

const cmdDownload = (args) =>
    withSession(async (session) => {
        const { values, positionals } = parseArgs({
            args,
            allowPositionals: true,
            options: {
                attachment: { type: "string" },
                archive: { type: "boolean", default: false },
                out: { type: "string", default: "." },
                ack: { type: "boolean", default: false },
                "acknowledge-receipt": { type: "boolean", default: false },
            },
        });
        const id = positionals[0];
        if (!id) {
            console.error("Usage: edoreczenia download <messageId> [--attachment <id>] [--archive] [--out <dir>] [--ack]");
            return 1;
        }

        const ack = values.ack || values["acknowledge-receipt"];
        const edo = new EdoClient({ session });
        const meta = await edo.messages.get(id, { format: "metadata" });
        await fs.mkdir(values.out, { recursive: true });

        const writeFileResult = async (fileResult, fallbackName) => {
            const filename = safeFilename(fileResult.filename ?? fallbackName, fallbackName);
            const dest = path.join(values.out, filename);
            await fs.writeFile(dest, fileResult.bytes);
            console.log(`Saved ${dest} (${fileResult.bytes.length} B)`);
        };

        if (values.archive) {
            const archive = await edo.messages.downloadArchive(meta, { acknowledgeReceipt: ack });
            await writeFileResult(archive, `${safeFilename(id, "message")}.zip`);
            return 0;
        }

        if (values.attachment) {
            const file = await edo.messages.downloadAttachment(meta, values.attachment, { acknowledgeReceipt: ack });
            await writeFileResult(file, `${safeFilename(values.attachment, "attachment")}`);
            return 0;
        }

        const full = await edo.messages.get(meta, { acknowledgeReceipt: ack });
        const attachments = full.attachments ?? [];
        if (attachments.length === 0) {
            console.log("No attachments on this message.");
            return 0;
        }
        for (const att of attachments) {
            const file = await edo.messages.downloadAttachment(full, att.attachmentId, { acknowledgeReceipt: ack });
            const fallback = att.file?.fileMetadata?.filename ?? att.attachmentId;
            await writeFileResult(file, fallback);
        }
        return 0;
    });

const cmdSend = (args) =>
    withSession(async (session) => {
        const { values } = parseArgs({
            args,
            options: {
                to: { type: "string", multiple: true, default: [] },
                subject: { type: "string" },
                text: { type: "string" },
                "body-file": { type: "string" },
                attach: { type: "string", multiple: true, default: [] },
                "draft-only": { type: "boolean", default: false },
                yes: { type: "boolean", default: false },
            },
        });

        if (values.to.length === 0 || !values.subject || (!values.text && !values["body-file"])) {
            console.error(
                "Usage: edoreczenia send --to <ADE>... --subject <subj> (--text <body> | --body-file <path>) [--attach <file>...] [--draft-only] [--yes]"
            );
            return 1;
        }

        const text = values["body-file"] ? await fs.readFile(values["body-file"], "utf8") : values.text;
        const attachments = await Promise.all(
            values.attach.map(async (filePath) => ({
                filename: path.basename(filePath),
                data: new Uint8Array(await fs.readFile(filePath)),
            }))
        );

        const input = { to: values.to, subject: values.subject, text, attachments };
        const edo = new EdoClient({ session });

        if (values["draft-only"]) {
            const { draftId } = await edo.drafts.compose(input);
            console.log(`Draft created: ${draftId}`);
            return 0;
        }

        if (!values.yes) {
            if (!process.stdin.isTTY) {
                console.error("Refusing to send without --yes in non-interactive mode (sending has legal effect).");
                return 1;
            }
            console.error(`To:          ${values.to.join(", ")}`);
            console.error(`Subject:     ${values.subject}`);
            console.error(`Attachments: ${attachments.map((a) => a.filename).join(", ") || "(none)"}`);
            const answer = await promptLine("Send this message with legal effect? [y/N] ");
            if (!/^y(es)?$/i.test(answer)) {
                console.error("Cancelled.");
                return 1;
            }
        }

        const { draftId, result } = await edo.drafts.composeAndSend(input);
        console.log(`Sent (draft ${draftId}).`);
        if (result?.messageTaskId) {
            const outcomes = await edo.messages.waitForTask(result.messageTaskId);
            console.log(JSON.stringify(outcomes, null, 2));
        }
        return 0;
    });

const cmdSearch = (args) =>
    withSession(async (session) => {
        const { values, positionals } = parseArgs({
            args,
            allowPositionals: true,
            options: {
                ade: { type: "boolean", default: false },
                json: { type: "boolean", default: false },
            },
        });
        const query = positionals.join(" ").trim();
        if (!query) {
            console.error("Usage: edoreczenia search <query> [--ade] [--json]");
            return 1;
        }

        const edo = new EdoClient({ session });
        if (values.ade || /^AE:/i.test(query)) {
            const res = await edo.search.byAddress(query);
            if (values.json) {
                console.log(JSON.stringify(res, null, 2));
                return 0;
            }
            for (const entry of res.baeSearchResponses ?? []) {
                console.log(
                    `${entry.eDeliveryAddress ?? query} | status=${entry.addressStatus ?? entry.status ?? "-"} | ${entry.entityName ?? entry.name ?? ""}`
                );
            }
            return 0;
        }

        const res = await edo.search.publicEntities(query);
        if (values.json) {
            console.log(JSON.stringify(res, null, 2));
            return 0;
        }
        for (const org of res.organizations ?? []) {
            console.log(`${org.deliveryAddress ?? "-"} | ${org.name ?? "-"}`);
        }
        return 0;
    });

const cmdKeepalive = () =>
    withSession(async (session) => {
        const { refreshed, expired } = await session.keepAlive();
        console.log(`Refreshed: ${refreshed.join(", ") || "none"} | Expired: ${expired.join(", ") || "none"}`);
        return expired.length > 0 ? 1 : 0;
    });

const COMMANDS = {
    login: cmdLogin,
    logout: cmdLogout,
    status: cmdStatus,
    mailboxes: cmdMailboxes,
    use: cmdUse,
    folders: cmdFolders,
    list: cmdList,
    read: cmdRead,
    download: cmdDownload,
    send: cmdSend,
    search: cmdSearch,
    keepalive: cmdKeepalive,
};

/** Runs the edoreczenia CLI and returns an exit code. */
export const runCli = async (argv) => {
    const [cmd, ...rest] = argv;
    if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
        console.log(HELP_TEXT);
        return 0;
    }
    if (cmd === "-v" || cmd === "--version") {
        console.log(await getVersion());
        return 0;
    }

    const handler = COMMANDS[cmd];
    if (!handler) {
        console.error(`Unknown command: ${cmd}\nRun \`edoreczenia --help\` for usage.`);
        return 1;
    }

    try {
        return await handler(rest);
    } catch (err) {
        if (err instanceof ReceiptGuardError) {
            console.error(
                "Receipt guard: this message is unopened. Opening it legally confirms delivery (UPO/UPD) with today's date.\n" +
                    "Re-run with --ack to open anyway, or --metadata to view headers safely."
            );
        } else if (err instanceof SessionExpiredError) {
            console.error("Session expired. Run: edoreczenia login");
        } else if (err instanceof QrExpiredError) {
            console.error("QR code expired before confirmation. Re-run: edoreczenia login");
        } else if (err instanceof FlowHalt) {
            console.error(`Login flow halted at ${err.step}: ${err.reason}`);
            if (err.trace.length > 0) console.error(JSON.stringify(err.trace, null, 2));
        } else {
            console.error(describeError(err));
        }
        return 1;
    }
};
