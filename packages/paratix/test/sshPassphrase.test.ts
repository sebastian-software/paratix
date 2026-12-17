import { readFile } from "node:fs/promises"
import { inspect } from "node:util"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type * as KnownHosts from "../src/knownHosts.js"

import { secret } from "../src/modules/secret.js"
import { clearRegisteredSecrets, maskRegisteredSecrets } from "../src/secretSink.js"
import { SshConnectionImpl } from "../src/ssh.js"
import { getSshConnectionInternals } from "../src/sshInternalAccess.js"
import { type TransportConnectOptions, TransportError } from "../src/transport.js"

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

const PASSPHRASE = "ssh passphrase 4711 secret"

type Attempt = { buffer: Buffer | undefined; content: string | undefined; port: number }

function recordAttempts(outcomes: Array<"fail" | "ok" | TransportError>): Attempt[] {
  const attempts: Attempt[] = []
  for (const outcome of outcomes) {
    connectTransport.mockImplementationOnce(async (options) => {
      attempts.push({
        buffer: options.passphrase,
        content: options.passphrase?.toString("utf8"),
        port: options.port,
      })
      await Promise.resolve()
      if (outcome === "ok") return
      throw outcome === "fail"
        ? new TransportError("CONNECT_FAILED", new Error("Connection refused [CONNECT_FAILED]"))
        : outcome
    })
  }
  return attempts
}

function makeSsh(passphrase?: string, ports = [22]): SshConnectionImpl {
  return new SshConnectionImpl("203.0.113.5", {
    ...(passphrase === undefined ? {} : { passphrase }),
    ports,
    privateKey: "/keys/id_ed25519",
    user: "root",
  })
}

describe("SshConfig.passphrase on SshConnectionImpl (#315)", () => {
  beforeEach(() => {
    vi.mocked(readFile).mockImplementation(async () => {
      await Promise.resolve()
      return Buffer.from("encrypted-private-key")
    })
  })

  afterEach(() => {
    connectTransport.mockReset()
    vi.mocked(readFile).mockReset()
    clearRegisteredSecrets()
  })

  it("passes one passphrase Buffer through all port attempts and zero-fills it afterwards", async () => {
    const attempts = recordAttempts(["fail", "ok"])
    await makeSsh(PASSPHRASE, [22, 2222]).connect()
    expect(attempts.map(({ content, port }) => ({ content, port }))).toStrictEqual([
      { content: PASSPHRASE, port: 22 },
      { content: PASSPHRASE, port: 2222 },
    ])
    expect(attempts[0].buffer).toBe(attempts[1].buffer)
    expect(attempts[0].buffer?.every((byte) => byte === 0)).toBe(true)
  })

  it("derives a fresh passphrase Buffer for every reconnect and zero-fills each one", async () => {
    const attempts = recordAttempts(["ok", "ok"])
    const ssh = makeSsh(PASSPHRASE)
    await ssh.connect()
    await ssh.reconnect()
    expect(attempts).toHaveLength(2)
    expect(attempts.map(({ content }) => content)).toStrictEqual([PASSPHRASE, PASSPHRASE])
    expect(attempts[0].buffer).not.toBe(attempts[1].buffer)
    for (const { buffer } of attempts) expect(buffer?.every((byte) => byte === 0)).toBe(true)
  })

  it("stops after the first attempt on KEY_DECRYPT_FAILED, also on reconnect, without leaking", async () => {
    const failure = new TransportError(
      "KEY_DECRYPT_FAILED",
      new Error("wrong passphrase or corrupt key file [KEY_DECRYPT_FAILED]")
    )
    const attempts = recordAttempts([failure, failure])
    const ssh = makeSsh(PASSPHRASE, [22, 2222])
    const connectError = await ssh.connect().catch((error: unknown) => error)
    const reconnectError = await ssh.reconnect().catch((error: unknown) => error)
    expect(connectError).toBe(failure)
    expect(reconnectError).toBe(failure)
    expect(attempts.map(({ port }) => port)).toStrictEqual([22, 22])
    expect(inspect(connectError, { depth: null })).not.toContain(PASSPHRASE)
    for (const { buffer } of attempts) expect(buffer?.every((byte) => byte === 0)).toBe(true)
  })

  it("stops after the first attempt on ENCRYPTED_KEY, also on reconnect", async () => {
    const failure = new TransportError(
      "ENCRYPTED_KEY",
      new Error("private key is encrypted; set the passphrase [ENCRYPTED_KEY]")
    )
    const attempts = recordAttempts([failure, failure])
    const ssh = makeSsh(undefined, [22, 2222])
    const connectError = await ssh.connect().catch((error: unknown) => error)
    const reconnectError = await ssh.reconnect().catch((error: unknown) => error)
    expect(connectError).toBe(failure)
    expect(reconnectError).toBe(failure)
    expect(attempts.map(({ port }) => port)).toStrictEqual([22, 22])
  })

  it("passes no passphrase without configuration", async () => {
    const attempts = recordAttempts(["ok"])
    await makeSsh().connect()
    expect(attempts).toStrictEqual([{ buffer: undefined, content: undefined, port: 22 }])
  })

  it("registers a passphrase of at least 8 characters for masking at construction", () => {
    expect(maskRegisteredSecrets(`diagnostic ${PASSPHRASE}`)).toContain(PASSPHRASE)
    makeSsh(PASSPHRASE)
    expect(maskRegisteredSecrets(`diagnostic ${PASSPHRASE}`)).toBe("diagnostic [REDACTED]")
  })

  it("rejects an unresolved SecretHandle instead of connecting with it", () => {
    const handle = secret.provider("manual").deferred("deploy key passphrase")
    expect(
      () =>
        new SshConnectionImpl("203.0.113.5", {
          passphrase: handle,
          ports: [22],
          privateKey: "/keys/id_ed25519",
          user: "root",
        })
    ).toThrow("ssh.passphrase must be resolved before the SSH connection is created")
  })

  it("exposes whether a passphrase is configured only through the internal access path", () => {
    const withPassphrase = makeSsh(PASSPHRASE)
    const withoutPassphrase = makeSsh()
    // Besides the flag, only the optional functions of #315 (B2) are exposed.
    expect(getSshConnectionInternals(withPassphrase)).toStrictEqual({
      connectionInfo: expect.any(Function) as unknown,
      passphraseConfigured: true,
      verifyIsolatedLogin: expect.any(Function) as unknown,
    })
    expect(getSshConnectionInternals(withoutPassphrase)).toMatchObject({
      passphraseConfigured: false,
    })
    expect(inspect(getSshConnectionInternals(withPassphrase))).not.toContain(PASSPHRASE)
    expect(withPassphrase.getConnectionInfo()).not.toHaveProperty("passphrase")
  })
})
