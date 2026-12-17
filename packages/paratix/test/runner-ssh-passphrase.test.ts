import { inspect } from "node:util"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { ServerDefinition } from "../src/types.js"

import { installRunnerTestHooks, makeMockSshClass } from "./helpers/runnerMocks.js"

installRunnerTestHooks()
const originalStdinTty = Object.getOwnPropertyDescriptor(process.stdin, "isTTY")
const originalStderrTty = Object.getOwnPropertyDescriptor(process.stderr, "isTTY")
const PASSPHRASE = "runner passphrase 4711 secret"
const LABEL = "deploy key passphrase"

async function harness(options: { bindingFailure?: Error; promptFailure?: Error } = {}) {
  const chronology: string[] = []
  const configs: unknown[] = []
  const prompt = vi.fn<(label: string) => Promise<string>>().mockImplementation(async () => {
    chronology.push("prompt")
    await Promise.resolve()
    if (options.promptFailure != null) throw options.promptFailure
    return PASSPHRASE
  })
  const connect = vi.fn().mockImplementation(async () => {
    chronology.push("connect")
    await Promise.resolve()
    return null
  })
  const assertNativeBindingAvailable = vi.fn().mockImplementation(async () => {
    chronology.push("binding")
    await Promise.resolve()
    if (options.bindingFailure != null) throw options.bindingFailure
  })
  vi.doMock("../src/nativeBinding.js", () => ({
    assertNativeBindingAvailable,
    loadNativeBinding: vi.fn().mockResolvedValue({}),
  }))
  vi.doMock("../src/terminal.js", () => ({ promptTerminal: prompt }))
  vi.doMock("../src/ssh.js", () => ({
    shellQuote: (value: string) => `'${value}'`,
    SshConnectionImpl: makeMockSshClass(configs, { connect, lifecycle: "permissive" }),
  }))
  // Import sequentially so the pending doMock queue applies to every import.
  const { runPlaybook } = await import("../src/runner.js")
  const { secret } = await import("../src/modules/secret.js")
  const { getRegisteredSecrets } = await import("../src/secretSink.js")
  return { chronology, configs, getRegisteredSecrets, prompt, runPlaybook, secret }
}

function definition(passphrase: ServerDefinition["ssh"]["passphrase"]): ServerDefinition {
  return {
    host: "127.0.0.1",
    name: "passphrase-run",
    run: [
      {
        async apply() {
          await Promise.resolve()
          return { status: "ok" }
        },
        async check() {
          await Promise.resolve()
          return "ok"
        },
        name: "noop",
      },
    ],
    ssh: { passphrase, ports: [22], privateKey: "~/.ssh/id_encrypted", user: "root" },
  }
}

describe("runner resolution of ssh.passphrase (#315)", () => {
  beforeEach(() => {
    vi.resetModules()
    vi.spyOn(console, "log").mockImplementation(() => {
      /* Output is captured by assertions instead. */
    })
    vi.spyOn(console, "error").mockImplementation(() => {
      /* Output is captured by assertions instead. */
    })
    Object.defineProperty(process.stdin, "isTTY", { configurable: true, value: true })
    Object.defineProperty(process.stderr, "isTTY", { configurable: true, value: true })
  })
  afterEach(() => {
    vi.doUnmock("../src/nativeBinding.js")
    vi.doUnmock("../src/terminal.js")
    vi.doUnmock("../src/ssh.js")
    vi.restoreAllMocks()
    if (originalStdinTty) Object.defineProperty(process.stdin, "isTTY", originalStdinTty)
    else Reflect.deleteProperty(process.stdin, "isTTY")
    if (originalStderrTty) Object.defineProperty(process.stderr, "isTTY", originalStderrTty)
    else Reflect.deleteProperty(process.stderr, "isTTY")
    process.exitCode = 0
  })

  it("resolves a deferred handle after the binding check and before connect, labelled by its reference", async () => {
    const h = await harness()
    await h.runPlaybook(definition(h.secret.provider("manual").deferred(LABEL)))
    expect(h.chronology).toStrictEqual(["binding", "prompt", "connect"])
    expect(h.prompt).toHaveBeenCalledExactlyOnceWith(`${LABEL}: `, true, {
      abortSignal: expect.any(AbortSignal) as AbortSignal,
    })
    expect(h.configs).toHaveLength(1)
    expect(h.configs[0]).toMatchObject({
      passphrase: PASSPHRASE,
      privateKey: "~/.ssh/id_encrypted",
    })
    expect(h.getRegisteredSecrets()).toStrictEqual([])
  })

  it("passes a string passphrase through without any provider interaction", async () => {
    const h = await harness()
    await h.runPlaybook(definition(PASSPHRASE))
    expect(h.chronology).toStrictEqual(["binding", "connect"])
    expect(h.configs[0]).toMatchObject({ passphrase: PASSPHRASE })
  })

  it("does not resolve the handle when the native binding is unavailable", async () => {
    const h = await harness({ bindingFailure: new Error("Native SSH binding unavailable") })
    await expect(
      h.runPlaybook(definition(h.secret.provider("manual").deferred(LABEL)))
    ).rejects.toThrow("Native SSH binding unavailable")
    expect(h.chronology).toStrictEqual(["binding"])
    expect(h.configs).toStrictEqual([])
  })

  it("aborts with the generic resolution failure before connect, without provider details", async () => {
    const h = await harness({ promptFailure: new Error(`provider leaked ${PASSPHRASE} ${LABEL}`) })
    const error = await h
      .runPlaybook(definition(h.secret.provider("manual").deferred(LABEL)))
      .catch((error_: unknown) => error_)
    expect(error).toBeInstanceOf(Error)
    expect((error as Error).message).toBe(
      "Failed to resolve ssh.passphrase: Deferred secret resolution or use failed"
    )
    // The only cause is the generic deferred-secret error, which has no cause itself.
    expect((error as Error).cause).toBeInstanceOf(Error)
    expect((error as Error).cause).not.toHaveProperty("cause")
    expect(inspect(error, { depth: null })).not.toContain(PASSPHRASE)
    expect(inspect(error, { depth: null })).not.toContain("provider leaked")
    expect(h.chronology).toStrictEqual(["binding", "prompt"])
    expect(h.configs).toStrictEqual([])
  })
})
