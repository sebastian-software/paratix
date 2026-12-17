/* oxlint-disable vitest/no-conditional-in-test -- Table-driven cases select fixture inputs; every case runs its assertions. */
/**
 * `ssh.verifyLogin` (issue #315): the module reads `authorized_keys` read-only
 * through the main session and logs in through the isolated check that the
 * runner's real connection registers in the internal access slot. These tests
 * register fake internals on a read-only fake host.
 */
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  type MockInstance,
  vi,
} from "vitest"

import type {
  IsolatedLoginOutcome,
  IsolatedLoginRequest,
  SshInternalConnectionInfo,
} from "../../../src/sshInternalAccess.js"

import { computeFingerprint } from "../../../src/knownHosts.js"
import { secret } from "../../../src/modules/secret.js"
import { ssh } from "../../../src/modules/ssh.js"
import { recipe } from "../../../src/recipe.js"
import { withSecretPrewarmScope } from "../../../src/secretPrewarm.js"
import { withRunScopedSecrets } from "../../../src/secretSink.js"
import { registerSshConnectionInternals } from "../../../src/sshInternalAccess.js"
import * as terminal from "../../../src/terminal.js"
import { createReadHost, ed25519Blob, type ReadHost } from "./authorizedKeysReadHost.js"

const OLD_BLOB = ed25519Blob(0x11)
const NEW_BLOB = ed25519Blob(0x22)
const OTHER_BLOB = ed25519Blob(0x44)
const OLD_KEY = `ssh-ed25519 ${OLD_BLOB} old@laptop`
const NEW_KEY = `ssh-ed25519 ${NEW_BLOB} new@laptop`
const OLD_FINGERPRINT = computeFingerprint(Buffer.from(OLD_BLOB, "base64"))
const NEW_FINGERPRINT = computeFingerprint(Buffer.from(NEW_BLOB, "base64"))
const OTHER_FINGERPRINT = computeFingerprint(Buffer.from(OTHER_BLOB, "base64"))
const PRIVATE_KEY = "~/.ssh/id_rotation"
const PASSPHRASE = "rotation-passphrase-do-not-print"
const LABEL = `ssh.verifyLogin: alice ${NEW_FINGERPRINT} (replaces ${OLD_FINGERPRINT})`
const TARGET = "198.51.100.7:2222"
const INSTALLED = `${OLD_KEY}\n${NEW_KEY}\n`

type Login = (request: IsolatedLoginRequest) => Promise<IsolatedLoginOutcome>

function verified(overrides: Partial<Extract<IsolatedLoginOutcome, { status: "verified" }>> = {}) {
  return {
    account: "alice",
    clientFingerprint: NEW_FINGERPRINT,
    host: "198.51.100.7",
    identityKind: "key",
    port: 2222,
    status: "verified",
    ...overrides,
  } as const satisfies IsolatedLoginOutcome
}

function rejected(detail = "server rejected the key"): IsolatedLoginOutcome {
  return { detail, host: "198.51.100.7", port: 2222, reason: "login-rejected", status: "failed" }
}

/**
 * Register fake internals on the read-only host.
 *
 * @param host - The fake host whose connection gets the internals.
 * @param login - Answers the isolated login request, synchronously or not.
 * @param info - Facts about the main session.
 * @returns A mock around `login` that records every request.
 */
function withInternals(
  host: ReadHost,
  login: (request: IsolatedLoginRequest) => IsolatedLoginOutcome | Promise<IsolatedLoginOutcome>,
  info: SshInternalConnectionInfo = {
    account: "alice",
    clientFingerprint: NEW_FINGERPRINT,
    identityKind: "key",
  }
): Mock<Login> {
  // Wrapping keeps call counts on a mock passed in as well.
  const verifyIsolatedLogin = vi.fn<Login>(async (request) => {
    await Promise.resolve()
    return login(request)
  })
  registerSshConnectionInternals(host.connection, {
    connectionInfo: () => info,
    passphraseConfigured: false,
    verifyIsolatedLogin,
  })
  return verifyIsolatedLogin
}

function rotation(
  overrides: Partial<Parameters<typeof ssh.verifyLogin>[1]> = {}
): ReturnType<typeof ssh.verifyLogin> {
  return ssh.verifyLogin("alice", {
    privateKey: PRIVATE_KEY,
    publicKey: NEW_KEY,
    replaces: OLD_KEY,
    ...overrides,
  })
}

async function run<T>(body: () => Promise<T>): Promise<T> {
  return withRunScopedSecrets(async () => withSecretPrewarmScope(body))
}

async function failureOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
  throw new Error("expected a rejection")
}

let stderr: MockInstance<typeof process.stderr.write>

function warnings(): string[] {
  return stderr.mock.calls
    .map(([chunk]) => String(chunk))
    .filter((line) => line.startsWith("Warning:"))
}

describe("ssh.verifyLogin (#315)", () => {
  beforeEach(() => {
    stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe("ssh.verifyLogin construction (#315)", () => {
    it("names the account and both fingerprints", () => {
      expect(rotation().name).toBe(LABEL)
      expect(ssh.verifyLogin("alice", { privateKey: PRIVATE_KEY, publicKey: NEW_KEY }).name).toBe(
        `ssh.verifyLogin: alice ${NEW_FINGERPRINT}`
      )
    })

    it.each([
      [{ agent: true }, 'ssh.verifyLogin: unsupported setting "agent"'],
      [{ certificate: "x" }, 'ssh.verifyLogin: unsupported setting "certificate"'],
      [{ publicKey: "not a key" }, "ssh.verifyLogin: publicKey must be a valid public key"],
      [
        { publicKey: `restrict ${NEW_KEY}` },
        "ssh.verifyLogin: publicKey must be a valid public key",
      ],
      [{ replaces: "nope" }, "ssh.verifyLogin: replaces must be a valid public key"],
      [
        { replaces: `ssh-ed25519 ${NEW_BLOB} other comment` },
        "ssh.verifyLogin: replaces must name a different key than publicKey",
      ],
      [{ loginOnly: true, sudo: true }, "ssh.verifyLogin: loginOnly and sudo cannot be combined"],
      [{ sudo: "yes" }, "ssh.verifyLogin: sudo must be a boolean"],
      [{ passphrase: "" }, "ssh.verifyLogin: passphrase must not be empty"],
      [{ passphrase: { forged: true } }, "provider-bound"],
      [{ privateKey: "" }, "ssh.verifyLogin: privateKey must be a non-empty path"],
      [{ privateKey: "a\0b" }, "ssh.verifyLogin: privateKey must not contain NUL characters"],
    ])("rejects %j", (overrides, message) => {
      // @ts-expect-error Runtime validation must reject values outside the public type.
      expect(() => rotation(overrides)).toThrow(message)
    })

    it("rejects an invalid user and a non-object settings argument", () => {
      expect(() =>
        ssh.verifyLogin("-alice", { privateKey: PRIVATE_KEY, publicKey: NEW_KEY })
      ).toThrow('user name "-alice" is invalid')
      // @ts-expect-error Runtime validation must reject values outside the public type.
      expect(() => ssh.verifyLogin("alice", "key")).toThrow(
        "ssh.verifyLogin: settings must be a plain object"
      )
    })
  })

  describe("ssh.verifyLogin with the new key missing (#315)", () => {
    it("check reports needs-apply without logging in, apply fails, dry-run is skipped", async () => {
      const host = createReadHost(`${OLD_KEY}\n`)
      const login = withInternals(host, () => verified())
      const module = rotation()
      expect(await module.check(host.connection, {})).toBe("needs-apply")
      expect(await failureOf(module.apply(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: new key is not installed in authorized_keys`
      )
      expect(await module._applyDryRun?.(host.connection, {})).toStrictEqual({
        _dryRunDetail: "(dry-run: new key not installed yet)",
        status: "skipped",
      })
      expect(login).not.toHaveBeenCalled()
      expect(host.foreignCommands()).toStrictEqual([])
    })

    it("treats a missing authorized_keys like a missing key", async () => {
      const host = createReadHost(null)
      const login = withInternals(host, () => verified())
      expect(await rotation().check(host.connection, {})).toBe("needs-apply")
      expect(login).not.toHaveBeenCalled()
    })

    it("reports a missing account separately from a missing key", async () => {
      const host = createReadHost(INSTALLED, { userMissing: true })
      const login = withInternals(host, () => verified())
      const module = rotation()
      expect(await module.check(host.connection, {})).toBe("needs-apply")
      expect(await failureOf(module.apply(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: account alice does not exist or has no safe home directory`
      )
      expect(login).not.toHaveBeenCalled()
      expect(host.foreignCommands()).toStrictEqual([])
    })

    it("does not resolve a deferred passphrase while the key is missing", async () => {
      const prompt = vi.spyOn(terminal, "promptTerminal").mockResolvedValue(PASSPHRASE)
      const host = createReadHost(`${OLD_KEY}\n`)
      withInternals(host, () => verified())
      const passphrase = secret.provider("manual").deferred("rotation key passphrase")
      expect(await run(async () => rotation({ passphrase }).check(host.connection, {}))).toBe(
        "needs-apply"
      )
      expect(prompt).not.toHaveBeenCalled()
    })

    it("fails on an unreadable authorized_keys and on an unparseable line of the new key", async () => {
      const symlinked = createReadHost(INSTALLED, { symlinked: true })
      withInternals(symlinked, () => verified())
      expect(await failureOf(rotation().check(symlinked.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: cannot read authorized_keys: failed to read authorized_keys: .ssh must not be a symlink`
      )
      const broken = createReadHost(`${OLD_KEY}\nrestrict,from="x ${NEW_KEY}\n`)
      withInternals(broken, () => verified())
      expect(await failureOf(rotation().check(broken.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: authorized_keys line 2 references the new key but cannot be parsed`
      )
    })
  })

  describe("ssh.verifyLogin login check (#315)", () => {
    it("passes a minimal request and reports ok, never changed", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, () => verified())
      const module = rotation()
      expect(await module.check(host.connection, {})).toBe("ok")
      expect(login).toHaveBeenCalledWith({
        expectedFingerprint: NEW_FINGERPRINT,
        loginOnly: false,
        privateKey: PRIVATE_KEY,
        sudo: false,
        user: "alice",
      })
      expect(await rotation().apply(host.connection, {})).toStrictEqual({ status: "ok" })
      expect(host.foreignCommands()).toStrictEqual([])
    })

    it.each([
      [
        "a rejected login",
        rejected(),
        `login rejected for alice with key ${NEW_FINGERPRINT}: server rejected the key`,
      ],
      [
        "another accepted key",
        verified({ clientFingerprint: OTHER_FINGERPRINT }),
        `wrong identity: the server accepted ${OTHER_FINGERPRINT}, expected ${NEW_FINGERPRINT}; privateKey does not belong to publicKey`,
      ],
      [
        "a certificate login",
        verified({ identityKind: "certificate" }),
        `wrong identity: the server accepted ${NEW_FINGERPRINT}, expected ${NEW_FINGERPRINT}; privateKey does not belong to publicKey`,
      ],
      [
        "an unreported key",
        verified({ clientFingerprint: undefined }),
        `wrong identity: the server accepted an unreported key, expected ${NEW_FINGERPRINT}; privateKey does not belong to publicKey`,
      ],
      [
        "another account",
        verified({ account: "root" }),
        'wrong account: id -un printed "root", expected "alice"; for accounts with a forced command (ForceCommand or a restricted shell) use loginOnly: true',
      ],
      [
        "a host key failure",
        {
          detail: "HOST KEY MISMATCH",
          host: "198.51.100.7",
          port: 2222,
          reason: "host-key",
          status: "failed",
        },
        "host key verification failed: HOST KEY MISMATCH",
      ],
      [
        "an unusable key file",
        {
          detail: "bad decrypt",
          host: "198.51.100.7",
          port: 2222,
          reason: "key-file",
          status: "failed",
        },
        `private key ${PRIVATE_KEY} could not be used: bad decrypt`,
      ],
      [
        "a connection failure",
        {
          detail: "ECONNRESET",
          host: "198.51.100.7",
          port: 2222,
          reason: "connect-failed",
          status: "failed",
        },
        "verification connection failed: ECONNRESET",
      ],
      [
        "a command failure",
        {
          detail: "timed out",
          host: "198.51.100.7",
          port: 2222,
          reason: "command-failed",
          status: "failed",
        },
        "verification command failed: timed out",
      ],
    ] as const)("fails on %s with host, port and cause", async (_name, outcome, cause) => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => outcome)
      expect(await failureOf(rotation().check(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: ${cause}`
      )
    })

    it("names the address of the verification connection in failures", async () => {
      const host = createReadHost(INSTALLED, { host: "main.example", port: 22 })
      withInternals(host, () => ({ ...rejected(), host: "203.0.113.9", port: 2200 }))
      expect(await failureOf(rotation().check(host.connection, {}))).toContain(
        `[${LABEL}] on 203.0.113.9:2200: login rejected`
      )
    })

    it("hints at from= when the new key line carries it", async () => {
      const host = createReadHost(`${OLD_KEY}\nfrom="10.0.0.0/8" ${NEW_KEY}\n`)
      withInternals(host, () => rejected())
      expect(await failureOf(rotation().check(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: login rejected for alice with key ${NEW_FINGERPRINT}; the from= option of the new key line may exclude the address of this controller: server rejected the key`
      )
    })

    it("refuses a command= line without loginOnly before logging in", async () => {
      const host = createReadHost(
        `${OLD_KEY}\ncommand="/usr/bin/backup-secret-arg",restrict ${NEW_KEY}\n`
      )
      const login = withInternals(host, () => verified())
      const message = await failureOf(rotation().check(host.connection, {}))
      expect(message).toBe(
        `[${LABEL}] on ${TARGET}: the line of the new key carries command=, which would run instead of id -un; set loginOnly: true to verify only the login`
      )
      expect(message).not.toContain("backup-secret-arg")
      expect(login).not.toHaveBeenCalled()
    })

    it("loginOnly logs in without judging the account", async () => {
      const host = createReadHost(`${OLD_KEY}\ncommand="/usr/bin/backup",restrict ${NEW_KEY}\n`)
      const login = withInternals(host, () => verified({ account: undefined }))
      expect(await rotation({ loginOnly: true }).check(host.connection, {})).toBe("ok")
      expect(login).toHaveBeenCalledWith({
        expectedFingerprint: NEW_FINGERPRINT,
        loginOnly: true,
        privateKey: PRIVATE_KEY,
        sudo: false,
        user: "alice",
      })
    })
  })

  describe("ssh.verifyLogin sudo test (#315)", () => {
    it("passes the sudo request and accepts exit code 0", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, () => verified({ sudoExitCode: 0, sudoMode: "password" }))
      expect(await rotation({ sudo: true }).check(host.connection, {})).toBe("ok")
      expect(login).toHaveBeenCalledWith(expect.objectContaining({ sudo: true }))
    })

    it.each([
      ["password", 1, "sudo test failed (exit code 1)"],
      [
        "noninteractive",
        1,
        "sudo test failed (exit code 1; no sudo password is known in this run, so sudo -n true was used)",
      ],
    ] as const)("fails a %s sudo test with a non-zero exit code", async (sudoMode, code, cause) => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => verified({ sudoExitCode: code, sudoMode }))
      expect(await failureOf(rotation({ sudo: true }).check(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: ${cause}`
      )
    })

    it("refuses sudo for another account than the server definition's before logging in", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, () => verified(), { account: "deploy" })
      expect(await failureOf(rotation({ sudo: true }).check(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: sudo: true is only supported for the account of the server definition (deploy)`
      )
      expect(login).not.toHaveBeenCalled()
    })
  })

  describe("ssh.verifyLogin connection requirements (#315)", () => {
    it("fails clearly for a connection without registered internals", async () => {
      const host = createReadHost(INSTALLED)
      expect(await failureOf(rotation().check(host.connection, {}))).toBe(
        `[${LABEL}] on ${TARGET}: requires the SSH connection of the paratix runner; fakes and wrapped connections cannot open the isolated verification connection`
      )
    })

    it("reports needs-apply in check and fails in apply without a connection", async () => {
      expect(await rotation().check(null, {})).toBe("needs-apply")
      // eslint-disable-next-line prefer-spread -- Module.apply, not Function.prototype.apply
      await expect(rotation().apply(null, {})).rejects.toThrow(
        `[${LABEL}] SSH connection is required`
      )
    })
  })

  describe("ssh.verifyLogin self-lockout warning (#315)", () => {
    const usingOldKey: SshInternalConnectionInfo = {
      account: "alice",
      clientFingerprint: OLD_FINGERPRINT,
      identityKind: "key",
    }

    it("warns once per connection when the main session uses the replaced key", async () => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => verified(), usingOldKey)
      const module = rotation()
      await module.check(host.connection, {})
      host.setContent(`${OLD_KEY}\n${NEW_KEY} renamed\n`)
      await module.check(host.connection, {})
      expect(warnings()).toStrictEqual([
        `Warning: [${LABEL}] the main connection logs in as alice with the key being replaced (${OLD_FINGERPRINT}); switch the server definition to the new key before removing the old one\n`,
      ])
    })

    it.each([
      ["another account", { ...usingOldKey, account: "deploy" }],
      ["a certificate", { ...usingOldKey, identityKind: "certificate" }],
      ["the new key", { ...usingOldKey, clientFingerprint: NEW_FINGERPRINT }],
      ["an unknown identity", { account: "alice" }],
    ] as const)("does not warn for %s", async (_name, info) => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => verified(), info)
      await rotation().check(host.connection, {})
      expect(warnings()).toStrictEqual([])
    })

    it("does not warn without replaces or while the new key is missing", async () => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => verified(), usingOldKey)
      await ssh
        .verifyLogin("alice", { privateKey: PRIVATE_KEY, publicKey: NEW_KEY })
        .check(host.connection, {})
      const missing = createReadHost(`${OLD_KEY}\n`)
      withInternals(missing, () => verified(), usingOldKey)
      await rotation().check(missing.connection, {})
      expect(warnings()).toStrictEqual([])
    })
  })

  describe("ssh.verifyLogin result cache (#315)", () => {
    it("logs in once for two checks of the same content and again after a change", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, () => verified())
      const module = rotation()
      expect(await module.check(host.connection, {})).toBe("ok")
      expect(await module.apply(host.connection, {})).toStrictEqual({ status: "ok" })
      expect(login).toHaveBeenCalledTimes(1)
      host.setContent(`${NEW_KEY}\n`)
      expect(await module.check(host.connection, {})).toBe("ok")
      expect(login).toHaveBeenCalledTimes(2)
    })

    it("never caches a failure", async () => {
      const host = createReadHost(INSTALLED)
      const login = vi
        .fn<Login>()
        .mockResolvedValueOnce(rejected())
        .mockResolvedValueOnce(verified())
      withInternals(host, login)
      const module = rotation()
      await expect(module.check(host.connection, {})).rejects.toThrow("login rejected")
      expect(await module.check(host.connection, {})).toBe("ok")
      expect(login).toHaveBeenCalledTimes(2)
    })

    it("keeps the cache per connection", async () => {
      const first = createReadHost(INSTALLED)
      const second = createReadHost(INSTALLED)
      const firstLogin = withInternals(first, () => verified())
      const secondLogin = withInternals(second, () => verified())
      const module = rotation()
      await module.check(first.connection, {})
      await module.check(second.connection, {})
      expect(firstLogin).toHaveBeenCalledTimes(1)
      expect(secondLogin).toHaveBeenCalledTimes(1)
    })
  })

  describe("ssh.verifyLogin passphrase (#315)", () => {
    it("resolves a deferred passphrase only when a login is due and passes it on", async () => {
      const stdinTty = Object.getOwnPropertyDescriptor(process.stdin, "isTTY")
      const stderrTty = Object.getOwnPropertyDescriptor(process.stderr, "isTTY")
      Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: true })
      Object.defineProperty(process.stderr, "isTTY", { configurable: true, value: true })
      try {
        const prompt = vi.spyOn(terminal, "promptTerminal").mockResolvedValue(PASSPHRASE)
        const host = createReadHost(INSTALLED)
        const login = withInternals(host, () => verified())
        const passphrase = secret.provider("manual").deferred("rotation key passphrase")
        expect(await run(async () => rotation({ passphrase }).check(host.connection, {}))).toBe(
          "ok"
        )
        expect(prompt).toHaveBeenCalledTimes(1)
        expect(login).toHaveBeenCalledWith(expect.objectContaining({ passphrase: PASSPHRASE }))
      } finally {
        if (stdinTty === undefined) Reflect.deleteProperty(process.stdin, "isTTY")
        else Object.defineProperty(process.stdin, "isTTY", stdinTty)
        if (stderrTty === undefined) Reflect.deleteProperty(process.stderr, "isTTY")
        else Object.defineProperty(process.stderr, "isTTY", stderrTty)
      }
    })

    it("reports a failed passphrase resolution separately and does not log in", async () => {
      const stdinTty = Object.getOwnPropertyDescriptor(process.stdin, "isTTY")
      Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: false })
      try {
        const host = createReadHost(INSTALLED)
        const login = withInternals(host, () => verified())
        const passphrase = secret.provider("manual").deferred("rotation key passphrase")
        const message = await failureOf(
          run(async () => rotation({ passphrase }).check(host.connection, {}))
        )
        expect(
          message.startsWith(`[${LABEL}] on ${TARGET}: passphrase could not be resolved: `)
        ).toBe(true)
        expect(login).not.toHaveBeenCalled()
      } finally {
        if (stdinTty === undefined) Reflect.deleteProperty(process.stdin, "isTTY")
        else Object.defineProperty(process.stdin, "isTTY", stdinTty)
      }
    })

    it("never shows a passphrase in messages, even when a cause echoes it", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, (request) => rejected(`echo ${request.passphrase ?? ""}`))
      const message = await run(async () =>
        failureOf(rotation({ passphrase: PASSPHRASE }).check(host.connection, {}))
      )
      expect(login).toHaveBeenCalledWith(expect.objectContaining({ passphrase: PASSPHRASE }))
      expect(message).toContain("login rejected")
      expect(message).not.toContain(PASSPHRASE)
    })
  })

  describe("ssh.verifyLogin in a rotation recipe (#315)", () => {
    it("lets the recipe check reject before the old key is removed", async () => {
      const host = createReadHost(INSTALLED)
      withInternals(host, () => rejected())
      const rotate = recipe("rotate alice", [
        ssh.authorizedKeys("alice", NEW_KEY),
        rotation(),
        ssh.authorizedKeys("alice", OLD_KEY, { state: "absent" }),
        rotation(),
      ])
      await expect(rotate.check(host.connection, {})).rejects.toThrow("login rejected")
      expect(host.foreignCommands()).toStrictEqual([])
      expect(host.content()).toBe(INSTALLED)
    })

    it("applies nothing past a rejected first check, so the old entry stays byte-identical", async () => {
      const foreign = `command="/bin/true",no-pty ssh-ed25519 ${OTHER_BLOB} foreign@host`
      const content = `${OLD_KEY}\n${foreign}\n${NEW_KEY}\n`
      const host = createReadHost(content)
      withInternals(host, () => rejected())
      const rotate = recipe("rotate alice", [
        rotation(),
        ssh.authorizedKeys("alice", OLD_KEY, { state: "absent" }),
        rotation(),
      ])
      const result = await rotate.apply(host.connection, {})
      expect(result.status).toBe("failed")
      // Any write would be a foreign command on the read-only fake host.
      expect(host.foreignCommands()).toStrictEqual([])
      expect(host.content()).toBe(content)
    })

    it("logs in again with the same verifyLogin instance after the old key is removed", async () => {
      const host = createReadHost(INSTALLED)
      const login = withInternals(host, () => verified())
      const verify = rotation()
      const removeOld = {
        async apply() {
          await Promise.resolve()
          host.setContent(`${NEW_KEY}\n`)
          return { status: "changed" } as const
        },
        async check() {
          await Promise.resolve()
          return host.content()?.includes(OLD_BLOB) === true ? ("needs-apply" as const) : "ok"
        },
        name: "remove the old key",
      }
      const rotate = recipe("rotate alice", [verify, removeOld, verify])
      const result = await run(async () => rotate.apply(host.connection, {}))
      expect(result.status).toBe("changed")
      expect(host.content()).toBe(`${NEW_KEY}\n`)
      expect(login).toHaveBeenCalledTimes(2)
    })

    it("reports ok for every module of both stages on a second run", async () => {
      const foreign = `no-pty ssh-ed25519 ${OTHER_BLOB} foreign@host`
      const modules = [
        ssh.authorizedKeys("alice", NEW_KEY, { sameOptionsAs: OLD_KEY }),
        rotation(),
        ssh.authorizedKeys("alice", OLD_KEY, { state: "absent" }),
        rotation(),
      ]
      // The converged state after stage 2: the old key is gone, the rest stays.
      const host = createReadHost(`${NEW_KEY}\n${foreign}\n`)
      const login = withInternals(host, () => verified())
      const results = await run(async () =>
        Promise.all(modules.map(async (module) => module.check(host.connection, {})))
      )
      expect(results).toStrictEqual(["ok", "ok", "ok", "ok"])
      expect(login).toHaveBeenCalledTimes(2)
      expect(host.foreignCommands()).toStrictEqual([])
      expect(host.content()).toBe(`${NEW_KEY}\n${foreign}\n`)
    })
  })
})
