/**
 * Masking of `SshConfig.passphrase` in everything the run prints (issue #315):
 * a string and a `deferred()` handle, both of at least 8 characters, must stay
 * out of the output and of the error messages, and a failed key decryption
 * must not carry private key material.
 */
import { readFile } from "node:fs/promises"
import { inspect } from "node:util"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type * as KnownHosts from "../src/knownHosts.js"
import type { ServerDefinition } from "../src/types.js"

import { printCommandFailure } from "../src/output.js"
import {
  clearRegisteredSecrets,
  maskRegisteredSecrets,
  withRunScopedSecrets,
} from "../src/secretSink.js"
import { SshConnectionImpl } from "../src/ssh.js"
import { type TransportConnectOptions, TransportError } from "../src/transport.js"
import { installRunnerTestHooks, makeMockSshClass } from "./helpers/runnerMocks.js"

const { connectTransport } = vi.hoisted(() => ({
  connectTransport: vi.fn<(options: TransportConnectOptions) => Promise<void>>(),
}))

vi.mock("../src/transportNative.js", async () => {
  const { FakeTransportConnection } = await import("./helpers/fakeTransport.js")
  return {
    createNativeTransport() {
      return new FakeTransportConnection({ onConnect: connectTransport })
    },
  }
})

vi.mock("node:fs/promises", () => ({
  readFile: vi.fn(),
  stat: vi.fn().mockResolvedValue({}),
}))

vi.mock("../src/knownHosts.js", async () => {
  const actual = await vi.importActual<typeof KnownHosts>("../src/knownHosts.js")
  return {
    ...actual,
    buildHostVerifier: vi.fn().mockResolvedValue({}),
  }
})

installRunnerTestHooks()

const PASSPHRASE = "masking passphrase 4711 secret"
const KEY_BODY = "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI-PRIVATE-KEY-BODY"
const KEY_FILE = `-----BEGIN OPENSSH PRIVATE KEY-----\n${KEY_BODY}\n-----END OPENSSH PRIVATE KEY-----\n`

/**
 * Record everything the process writes to the terminal until the mocks are restored.
 *
 * @returns A reader for the text written so far.
 */
function startCapture(): () => string {
  const chunks: string[] = []
  const record = (...parts: unknown[]): void => {
    chunks.push(parts.map(String).join(" "))
  }
  vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
    record(chunk)
    return true
  })
  vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
    record(chunk)
    return true
  })
  vi.spyOn(console, "log").mockImplementation(record)
  vi.spyOn(console, "error").mockImplementation(record)
  return () => chunks.join("\n")
}

function leaks(text: string): boolean {
  return text.includes(PASSPHRASE) || text.includes(KEY_BODY) || text.includes("PRIVATE KEY")
}

describe("masking of ssh.passphrase (#315)", () => {
  beforeEach(() => {
    vi.mocked(readFile).mockImplementation(async () => {
      await Promise.resolve()
      return Buffer.from(KEY_FILE)
    })
  })

  afterEach(() => {
    connectTransport.mockReset()
    vi.mocked(readFile).mockReset()
    vi.doUnmock("../src/nativeBinding.js")
    vi.doUnmock("../src/terminal.js")
    vi.doUnmock("../src/ssh.js")
    vi.restoreAllMocks()
    clearRegisteredSecrets()
  })

  it("masks a string passphrase in printed failures once the connection exists", () => {
    // Constructing the real connection registers the string for masking.
    const connection = new SshConnectionImpl("203.0.113.5", {
      passphrase: PASSPHRASE,
      ports: [22],
      privateKey: "/keys/id_ed25519",
      user: "root",
    })
    expect(connection).toBeDefined()
    const read = startCapture()
    printCommandFailure(
      new Error(`deploy failed with ${PASSPHRASE}`, { cause: new Error(`inner ${PASSPHRASE}`) }),
      true
    )
    const output = read()
    expect(output).toContain("[REDACTED]")
    expect(output).not.toContain(PASSPHRASE)
  })

  it("releases the passphrase registration when the run scope ends", async () => {
    const insideRun = await withRunScopedSecrets(async () => {
      await Promise.resolve()
      const connection = new SshConnectionImpl("203.0.113.5", {
        passphrase: PASSPHRASE,
        ports: [22],
        privateKey: "/keys/id_ed25519",
        user: "root",
      })
      expect(connection).toBeDefined()
      return maskRegisteredSecrets(`value ${PASSPHRASE}`)
    })
    expect(insideRun).not.toContain(PASSPHRASE)
    expect(maskRegisteredSecrets(`value ${PASSPHRASE}`)).toContain(PASSPHRASE)
  })

  it("masks a resolved deferred passphrase in the output of a failing run", async () => {
    const prompt = vi.fn<(label: string) => Promise<string>>().mockResolvedValue(PASSPHRASE)
    const configs: unknown[] = []
    vi.resetModules()
    vi.doMock("../src/nativeBinding.js", () => ({
      assertNativeBindingAvailable: vi.fn().mockResolvedValue(undefined),
      loadNativeBinding: vi.fn().mockResolvedValue({}),
    }))
    vi.doMock("../src/terminal.js", () => ({ promptTerminal: prompt }))
    vi.doMock("../src/ssh.js", () => ({
      shellQuote: (value: string) => `'${value}'`,
      SshConnectionImpl: makeMockSshClass(configs, { lifecycle: "permissive" }),
    }))
    const { runPlaybook } = await import("../src/runner.js")
    const { secret } = await import("../src/modules/secret.js")
    const definition: ServerDefinition = {
      host: "127.0.0.1",
      name: "masking-run",
      run: [
        {
          async apply() {
            await Promise.resolve()
            throw new Error(`apply failed, passphrase was ${PASSPHRASE}`, {
              cause: new Error(`inner cause ${PASSPHRASE}`),
            })
          },
          async check() {
            await Promise.resolve()
            return "needs-apply"
          },
          name: "failing module",
        },
      ],
      ssh: {
        passphrase: secret.provider("manual").deferred("deploy key passphrase"),
        ports: [22],
        privateKey: "~/.ssh/id_encrypted",
        user: "root",
      },
    }
    Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: true })
    Object.defineProperty(process.stderr, "isTTY", { configurable: true, value: true })
    const read = startCapture()
    try {
      await runPlaybook(definition).catch(() => {
        /* The failure is expected; only the printed text matters. */
      })
    } finally {
      Reflect.deleteProperty(process.stdin, "isTTY")
      Reflect.deleteProperty(process.stderr, "isTTY")
      process.exitCode = 0
    }
    const output = read()
    expect(configs[0]).toMatchObject({ passphrase: PASSPHRASE })
    expect(output).toContain("failing module")
    expect(output).not.toContain(PASSPHRASE)
  })

  it("keeps passphrase and private key material out of a failed decryption", async () => {
    const failure = new TransportError(
      "KEY_DECRYPT_FAILED",
      new Error("wrong passphrase or corrupt key file [KEY_DECRYPT_FAILED]")
    )
    connectTransport.mockRejectedValueOnce(failure)
    const connection = new SshConnectionImpl("203.0.113.5", {
      passphrase: PASSPHRASE,
      ports: [22, 2222],
      privateKey: "/keys/id_ed25519",
      user: "root",
    })
    const error = await connection.connect().catch((error_: unknown) => error_)
    expect(error).toBeInstanceOf(Error)
    const read = startCapture()
    printCommandFailure(error, true)
    const output = read()
    const everything = `${(error as Error).message}\n${inspect(error, { depth: null })}\n${output}`
    expect(leaks(everything)).toBe(false)
  })
})
