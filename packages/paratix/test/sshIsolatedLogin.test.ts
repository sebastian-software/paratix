import { readFile } from "node:fs/promises"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type * as KnownHosts from "../src/knownHosts.js"
import type {
  IsolatedLoginOutcome,
  IsolatedLoginRequest,
  SshConnectionInternals,
} from "../src/sshInternalAccess.js"
import type { ChannelDelivery, FakeTransportConnection } from "./helpers/fakeTransport.js"

import { buildHostVerifier } from "../src/knownHosts.js"
import { clearRegisteredSecrets } from "../src/secretSink.js"
import { SshConnectionImpl } from "../src/ssh.js"
import { getSshConnectionInternals } from "../src/sshInternalAccess.js"
import { promptTerminal } from "../src/terminal.js"
import {
  type TransportClientIdentity,
  type TransportConnectOptions,
  TransportError,
} from "../src/transport.js"

type ExecHandler = (connection: number, command: string) => { code: number; stdout?: string }

type RecordedConnection = {
  commands: string[]
  stdin: string[]
  transport: FakeTransportConnection
}

type Fakes = {
  connect: Array<(options: TransportConnectOptions) => Promise<void>>
  connections: RecordedConnection[]
  execute: ExecHandler
  hang: boolean
  identities: Array<TransportClientIdentity | undefined>
  recorded: TransportConnectOptions[]
}

const { fakes } = vi.hoisted((): { fakes: Fakes } => ({
  fakes: {
    connect: [],
    connections: [],
    execute: () => ({ code: 0 }),
    hang: false,
    identities: [],
    recorded: [],
  },
}))

vi.mock("../src/transportNative.js", async () => {
  const { FakeExecChannel: Channel, FakeTransportConnection: Connection } =
    await import("./helpers/fakeTransport.js")
  return {
    createNativeTransport() {
      const index = fakes.connections.length
      const commands: string[] = []
      const stdin: string[] = []
      const transport = new Connection({
        execute(command: string, deliver: ChannelDelivery) {
          commands.push(command)
          if (fakes.hang) return
          const channel = new Channel()
          // Copy stdin at write time: the caller zero-fills its buffers afterwards.
          channel.stdin._write = (chunk: Buffer, _encoding, callback) => {
            stdin.push(Buffer.from(chunk).toString("utf8"))
            callback()
          }
          deliver(channel)
          const result = fakes.execute(index, command)
          if (result.stdout !== undefined) channel.stdout.send(result.stdout)
          channel.finish(result.code)
        },
        async onConnect(options: TransportConnectOptions) {
          fakes.recorded.push(options)
          const handler = fakes.connect.shift()
          if (handler === undefined) throw new Error("unexpected connect")
          await handler(options)
        },
      })
      Object.assign(transport, { clientIdentity: () => fakes.identities[index] })
      fakes.connections.push({ commands, stdin, transport })
      return transport
    },
  }
})

vi.mock("node:fs/promises", () => ({
  readFile: vi.fn(),
  stat: vi.fn().mockResolvedValue({}),
}))

vi.mock("../src/knownHosts.js", async () => {
  const actual = await vi.importActual<typeof KnownHosts>("../src/knownHosts.js")
  return { ...actual, buildHostVerifier: vi.fn().mockResolvedValue({}) }
})

vi.mock("../src/terminal.js", () => ({ promptTerminal: vi.fn() }))

const HOST_KEY = Buffer.from("main-session-host-key-blob")
const OTHER_HOST_KEY = Buffer.from("impostor-host-key-blob-xx")
const KEY_FILE = "new-key-file-content"
const PASSPHRASE = "verify passphrase 2048"
const NEW_FINGERPRINT = "SHA256:newkeyfingerprint"
const MAIN_IDENTITY: TransportClientIdentity = {
  fingerprint: "SHA256:oldkeyfingerprint",
  identityKind: "key",
  method: "agent",
}

const connectFailure = new TransportError(
  "CONNECT_FAILED",
  new Error("Connection refused [CONNECT_FAILED]")
)

function presenting(hostKey: Buffer): (options: TransportConnectOptions) => Promise<void> {
  return async (options) => {
    const accepted = await options.verifyHostKey(hostKey)
    if (!accepted) throw new TransportError("HOST_KEY_REJECTED", new Error("rejected"))
  }
}

function failingWith(error: unknown): (options: TransportConnectOptions) => Promise<void> {
  return async () => {
    await Promise.resolve()
    throw error
  }
}

type MainOptions = {
  strictHostKeyChecking?: "accept-new" | "no" | "yes"
  sudoPassword?: string
  user?: string
}

/**
 * Connect a main session that fails on port 22 and connects on port 2222.
 *
 * @param options - Account, sudo password and host-check mode of the main session.
 * @returns The connected main session.
 */
async function connectMain(options: MainOptions = {}): Promise<SshConnectionImpl> {
  fakes.connect.push(failingWith(connectFailure), presenting(HOST_KEY))
  fakes.identities.push(undefined, MAIN_IDENTITY)
  const ssh = new SshConnectionImpl("203.0.113.5", {
    agentForward: true,
    certificate: "/keys/main-cert.pub",
    ports: [22, 2222],
    privateKey: "/keys/main",
    strictHostKeyChecking: options.strictHostKeyChecking ?? "no",
    user: options.user ?? "deploy",
    ...(options.sudoPassword === undefined ? {} : { sudoPassword: options.sudoPassword }),
  })
  await ssh.connect()
  return ssh
}

function internalsOf(ssh: SshConnectionImpl): Required<SshConnectionInternals> {
  const internals = getSshConnectionInternals(ssh)
  const { connectionInfo, verifyIsolatedLogin } = internals ?? {}
  if (
    internals === undefined ||
    connectionInfo === undefined ||
    verifyIsolatedLogin === undefined
  ) {
    throw new Error("the real connection must register its internals")
  }
  return {
    connectionInfo,
    passphraseConfigured: internals.passphraseConfigured,
    verifyIsolatedLogin,
  }
}

async function verify(
  ssh: SshConnectionImpl,
  request: Partial<IsolatedLoginRequest> = {}
): Promise<IsolatedLoginOutcome> {
  return internalsOf(ssh).verifyIsolatedLogin({
    expectedFingerprint: NEW_FINGERPRINT,
    loginOnly: false,
    privateKey: "~/.ssh/id_new",
    sudo: false,
    user: "deploy",
    ...request,
  })
}

/**
 * Queue the check connection: it presents `hostKey` and reports the new identity.
 *
 * @param hostKey - The host key the check connection presents.
 */
function expectCheckConnection(hostKey = HOST_KEY): void {
  fakes.connect.push(presenting(hostKey))
  fakes.identities.push({ fingerprint: NEW_FINGERPRINT, identityKind: "key", method: "publickey" })
}

function respond(handler: ExecHandler): void {
  fakes.execute = handler
}

function accountResponder(account: string, sudoExitCode = 0): ExecHandler {
  return (_connection, command) => {
    if (command === "id -un") return { code: 0, stdout: `${account}\n` }
    return { code: command.startsWith("sudo") ? sudoExitCode : 0 }
  }
}

function scriptedResponder(
  responses: Record<string, { code: number; stdout?: string }>
): ExecHandler {
  return (_connection, command) => responses[command] ?? { code: 0 }
}

function lastConnectOptions(): TransportConnectOptions {
  const options = fakes.recorded.at(-1)
  if (options === undefined) throw new Error("no connect options recorded")
  return options
}

function lastConnection(): RecordedConnection {
  const connection = fakes.connections.at(-1)
  if (connection === undefined) throw new Error("no connection")
  return connection
}

describe("isolated login check on SshConnectionImpl (#315)", () => {
  beforeEach(() => {
    vi.mocked(readFile).mockImplementation(async () => {
      await Promise.resolve()
      return Buffer.from(KEY_FILE)
    })
    respond(accountResponder("deploy"))
  })

  afterEach(() => {
    fakes.hang = false
    fakes.connect.length = 0
    fakes.connections.length = 0
    fakes.identities.length = 0
    fakes.recorded.length = 0
    vi.mocked(readFile).mockReset()
    vi.mocked(promptTerminal).mockReset()
    vi.mocked(buildHostVerifier).mockReset()
    vi.mocked(buildHostVerifier).mockResolvedValue({})
    delete process.env.SSH_AUTH_SOCK
    clearRegisteredSecrets()
  })

  it("offers only the key file: no agent, forwarding, password or certificate", async () => {
    process.env.SSH_AUTH_SOCK = "/run/agent.sock"
    const ssh = await connectMain()
    expectCheckConnection()

    const outcome = await verify(ssh, { passphrase: PASSPHRASE })

    expect(outcome).toMatchObject({ clientFingerprint: NEW_FINGERPRINT, status: "verified" })
    const options = lastConnectOptions()
    expect(Object.keys(options).toSorted()).toStrictEqual([
      "host",
      "hostCertificates",
      "passphrase",
      "port",
      "privateKey",
      "readyTimeout",
      "signal",
      "username",
      "verifyHostKey",
    ])
    expect(options).toMatchObject({ host: "203.0.113.5", port: 2222, username: "deploy" })
    expect(vi.mocked(readFile)).toHaveBeenLastCalledWith(expect.stringMatching(/\/\.ssh\/id_new$/v))
    // The per-attempt buffers are zero-filled once the attempt settled.
    expect(options.privateKey).toStrictEqual(Buffer.alloc(Buffer.byteLength(KEY_FILE)))
    expect(options.passphrase).toStrictEqual(Buffer.alloc(Buffer.byteLength(PASSPHRASE)))
  })

  it("makes exactly one attempt on the connected port when the login is rejected", async () => {
    const ssh = await connectMain()
    const before = fakes.connections.length
    fakes.connect.push(
      failingWith(
        new TransportError("AUTH_FAILED", new Error("authentication failed [AUTH_FAILED]"))
      )
    )

    const outcome = await verify(ssh)

    expect(outcome).toMatchObject({ host: "203.0.113.5", port: 2222, reason: "login-rejected" })
    expect(fakes.connections).toHaveLength(before + 1)
    expect(fakes.recorded.at(-1)?.port).toBe(2222)
    expect(lastConnection().transport.close).toHaveBeenCalled()
  })

  it("classifies key-file failures and never leaks the passphrase", async () => {
    const ssh = await connectMain()
    fakes.connect.push(
      failingWith(
        new TransportError(
          "KEY_DECRYPT_FAILED",
          new Error(`wrong passphrase ${PASSPHRASE} [KEY_DECRYPT_FAILED]`)
        )
      )
    )

    const outcome = await verify(ssh, { passphrase: PASSPHRASE })

    expect(outcome).toMatchObject({ reason: "key-file", status: "failed" })
    expect(JSON.stringify(outcome)).not.toContain(PASSPHRASE)
  })

  it("pins the main session's raw host key also without verifiedHostPublicKey", async () => {
    const ssh = await connectMain({ strictHostKeyChecking: "no" })
    expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBeUndefined()
    expectCheckConnection(OTHER_HOST_KEY)

    const outcome = await verify(ssh)

    expect(outcome).toMatchObject({ reason: "host-key", status: "failed" })
    expect(JSON.stringify(outcome)).toContain("HOST KEY MISMATCH")

    expectCheckConnection(HOST_KEY)
    await expect(verify(ssh)).resolves.toMatchObject({ status: "verified" })
  })

  it("never writes a TOFU entry for the check connection", async () => {
    const ssh = await connectMain({ strictHostKeyChecking: "accept-new" })
    const commitAcceptedHostKey = vi.fn(async () => {
      await Promise.resolve()
    })
    vi.mocked(buildHostVerifier).mockResolvedValueOnce({
      commitAcceptedHostKey,
      hostVerifier: () => true,
    })
    expectCheckConnection()

    await expect(verify(ssh)).resolves.toMatchObject({ status: "verified" })
    expect(commitAcceptedHostKey).not.toHaveBeenCalled()
  })

  it("runs id -un unwrapped on the check connection and leaves the main session untouched", async () => {
    const ssh = await connectMain({ user: "deploy" })
    const main = lastConnection()
    expectCheckConnection()

    const outcome = await verify(ssh)

    expect(outcome).toMatchObject({ account: "deploy", status: "verified" })
    expect(lastConnection().commands).toStrictEqual(["id -un"])
    expect(main.commands).toStrictEqual([])
    expect(main.transport.close).not.toHaveBeenCalled()
    expect(lastConnection().transport.close).toHaveBeenCalled()
    expect(ssh.getConnectionInfo().port).toBe(2222)
    expect(vi.mocked(promptTerminal)).not.toHaveBeenCalled()
  })

  it("bounds a command whose channel is never opened and closes the check connection", async () => {
    vi.useFakeTimers()
    try {
      const ssh = await connectMain({ user: "deploy" })
      fakes.hang = true
      const settled = verify(ssh).then(
        () => "resolved",
        () => "rejected"
      )
      await vi.advanceTimersByTimeAsync(31_000)
      await expect(settled).resolves.toBeDefined()
      expect(lastConnection().transport.close).toHaveBeenCalled()
    } finally {
      vi.useRealTimers()
    }
  })

  it("runs no command with loginOnly", async () => {
    const ssh = await connectMain()
    expectCheckConnection()

    const outcome = await verify(ssh, { loginOnly: true })

    expect(outcome).toStrictEqual({
      clientFingerprint: NEW_FINGERPRINT,
      host: "203.0.113.5",
      identityKind: "key",
      port: 2222,
      status: "verified",
    })
    expect(lastConnection().commands).toStrictEqual([])
  })

  it("tests sudo with the configured password on stdin, never prompting", async () => {
    const ssh = await connectMain({ sudoPassword: "configured-sudo-password" })
    expectCheckConnection()

    const outcome = await verify(ssh, { sudo: true })

    expect(outcome).toMatchObject({ sudoExitCode: 0, sudoMode: "password" })
    const check = lastConnection()
    expect(check.commands).toStrictEqual(["id -un", "sudo -S -p '' true"])
    expect(check.stdin.join("")).toBe("configured-sudo-password\n")
    expect(vi.mocked(promptTerminal)).not.toHaveBeenCalled()
  })

  it("tests sudo with a password entered earlier in the run, never prompting again", async () => {
    const ssh = await connectMain({ user: "deploy" })
    respond(
      scriptedResponder({ "id -un": { code: 0, stdout: "deploy\n" }, "sudo -n true": { code: 1 } })
    )
    vi.mocked(promptTerminal).mockResolvedValueOnce("entered-sudo-password")
    await ssh.probeSudo()
    expect(vi.mocked(promptTerminal)).toHaveBeenCalledOnce()
    expectCheckConnection()

    const outcome = await verify(ssh, { sudo: true })

    expect(outcome).toMatchObject({ sudoExitCode: 0, sudoMode: "password" })
    expect(lastConnection().stdin.join("")).toBe("entered-sudo-password\n")
    expect(vi.mocked(promptTerminal)).toHaveBeenCalledOnce()
  })

  it("falls back to sudo -n true without a known password and reports its exit code", async () => {
    const ssh = await connectMain()
    respond(accountResponder("deploy", 1))
    expectCheckConnection()

    const outcome = await verify(ssh, { sudo: true })

    expect(outcome).toMatchObject({ sudoExitCode: 1, sudoMode: "noninteractive" })
    expect(lastConnection().commands).toStrictEqual(["id -un", "sudo -n true"])
    expect(vi.mocked(promptTerminal)).not.toHaveBeenCalled()
  })

  it.each([
    [
      "another key",
      { fingerprint: "SHA256:foreignkey", identityKind: "key", method: "publickey" } as const,
    ],
    [
      "a certificate",
      { fingerprint: NEW_FINGERPRINT, identityKind: "certificate", method: "publickey" } as const,
    ],
    ["an unreported identity", undefined],
  ])(
    "runs no command and sends no sudo password when the server accepts %s",
    async (_label, accepted: TransportClientIdentity | undefined) => {
      const ssh = await connectMain({ sudoPassword: "configured-sudo-password" })
      fakes.connect.push(presenting(HOST_KEY))
      fakes.identities.push(accepted)

      const outcome = await verify(ssh, { sudo: true })

      expect(outcome).toMatchObject({ status: "verified" })
      expect(outcome).not.toHaveProperty("account")
      expect(outcome).not.toHaveProperty("sudoExitCode")
      const check = lastConnection()
      expect(check.commands).toStrictEqual([])
      expect(check.stdin).toStrictEqual([])
      expect(check.transport.close).toHaveBeenCalled()
    }
  )

  it("skips the sudo test when id -un prints another account", async () => {
    const ssh = await connectMain({ sudoPassword: "configured-sudo-password" })
    respond(accountResponder("root"))
    expectCheckConnection()

    const outcome = await verify(ssh, { sudo: true })

    expect(outcome).toMatchObject({ account: "root", status: "verified" })
    expect(outcome).not.toHaveProperty("sudoExitCode")
    const check = lastConnection()
    expect(check.commands).toStrictEqual(["id -un"])
    expect(check.stdin.join("")).not.toContain("configured-sudo-password")
  })

  it.each([
    [
      "sudo for another account",
      { sudo: true, user: "backup" },
      /only allowed for the server definition's account deploy/v,
    ],
    [
      "loginOnly with sudo",
      { loginOnly: true, sudo: true },
      /loginOnly and sudo exclude each other/v,
    ],
    [
      "an empty expected fingerprint",
      { expectedFingerprint: "" },
      /expectedFingerprint must be a non-empty string/v,
    ],
    ["an agent field", { agent: "/run/agent.sock" }, /unsupported field "agent"/v],
    ["a certificate field", { certificate: "/keys/cert.pub" }, /unsupported field "certificate"/v],
  ])("rejects %s itself, before any connection", async (_label, request, message) => {
    const ssh = await connectMain()
    const before = fakes.connections.length

    await expect(verify(ssh, request as Partial<IsolatedLoginRequest>)).rejects.toThrow(message)
    expect(fakes.connections).toHaveLength(before)
  })

  it("exposes the accepted identity of the main session only internally", async () => {
    const ssh = await connectMain()

    expect(internalsOf(ssh).connectionInfo()).toStrictEqual({
      account: "deploy",
      clientFingerprint: "SHA256:oldkeyfingerprint",
      identityKind: "key",
    })
    expect(JSON.stringify(ssh.getConnectionInfo())).not.toContain("oldkeyfingerprint")

    ssh.disconnect()
    expect(internalsOf(ssh).connectionInfo()).toStrictEqual({ account: "deploy" })
  })
})
