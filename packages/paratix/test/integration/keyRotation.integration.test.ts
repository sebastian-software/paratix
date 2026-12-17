/**
 * Two-stage rotation of an SSH login key against a real OpenSSH server
 * (issue #315): stage 1 installs the new key with the options of the old one
 * and proves it logs in on its own; stage 2 runs over the new key and removes
 * the old one.
 */
import { execFile, spawnSync } from "node:child_process"
import { readFile } from "node:fs/promises"
import { join, resolve } from "node:path"
import { afterAll, beforeAll, describe, expect, it, type MockInstance, vi } from "vitest"

import type { Module, SshConfig } from "../../src/types.js"

import { ssh } from "../../src/modules/ssh.js"
import { withRunScopedSecrets } from "../../src/secretSink.js"
import { SshConnectionImpl } from "../../src/ssh.js"
import {
  createIntegrationAgent,
  createIntegrationEnvironment,
  type IntegrationAgent,
  type IntegrationEnvironment,
  restoreHomeEnvironmentVariable,
  runInIntegrationContainer,
} from "./harness.js"

const dockerAvailable =
  spawnSync("docker", ["info"], { stdio: "ignore", timeout: 30_000 }).status === 0
if (!dockerAvailable && process.env.CI === "true") {
  throw new Error("Key rotation integration proofs require a reachable Docker daemon in CI")
}

const USER = "paratix"
const AUTHORIZED_KEYS = "/home/paratix/.ssh/authorized_keys"
const PASSPHRASE = "rotation-integration-passphrase-must-stay-hidden"
// Excludes a documentation address only, so the controller is always allowed.
const OLD_OPTIONS = { from: ["!192.0.2.1", "*"] }
const OLD_OPTION_BLOCK = 'from="!192.0.2.1,*"'
const FOREIGN_OPTION_BLOCK = 'no-pty,permitopen="127.0.0.1:80"'

type Keys = {
  foreignPublic: string
  newPrivate: string
  newPublic: string
  oldPublic: string
  wrongPrivate: string
}

let environment: IntegrationEnvironment | undefined
let agent: IntegrationAgent | undefined
let keys: Keys | undefined
let originalHome: string | undefined
let originalAgentSocket: string | undefined
const connections: SshConnectionImpl[] = []

async function keygen(path: string, args: string[]): Promise<string> {
  await new Promise<void>((done, reject) => {
    execFile(
      "ssh-keygen",
      ["-q", ...args, "-f", path],
      { timeout: 15_000 },
      (error, _stdout, stderr) => {
        if (error == null) done()
        else reject(new Error(`ssh-keygen failed: ${stderr}`, { cause: error }))
      }
    )
  })
  return readPublicKey(path)
}

async function readPublicKey(privateKeyPath: string): Promise<string> {
  const publicKey = await readFile(`${privateKeyPath}.pub`, "utf8")
  return publicKey.trim()
}

function fixture(): { environment: IntegrationEnvironment; keys: Keys } {
  if (environment == null || keys == null) throw new Error("Key rotation fixture is missing")
  return { environment, keys }
}

async function hostAuthorizedKeys(): Promise<string> {
  return runInIntegrationContainer(fixture().environment, ["cat", AUTHORIZED_KEYS])
}

async function writeHostAuthorizedKeys(content: string): Promise<void> {
  await runInIntegrationContainer(fixture().environment, [
    "sh",
    "-c",
    'printf "%s" "$1" > "$2" && chown paratix:paratix "$2" && chmod 0600 "$2"',
    "key-rotation-fixture",
    content,
    AUTHORIZED_KEYS,
  ])
}

async function connect(overrides: Partial<SshConfig>): Promise<SshConnectionImpl> {
  const target = fixture().environment
  const connection = new SshConnectionImpl(target.host, {
    expectedHostPublicKey: target.hostPublicKey,
    ports: [target.primaryPort],
    strictHostKeyChecking: "yes",
    user: USER,
    ...overrides,
  })
  connections.push(connection)
  await connection.connect()
  return connection
}

/**
 * Connect with the old key from the agent. `SSH_AUTH_SOCK` stays set, so the
 * old key remains reachable for anything that would wrongly consult the agent.
 *
 * @returns The connected main session.
 */
async function connectWithOldKeyFromAgent(): Promise<SshConnectionImpl> {
  if (agent == null) throw new Error("Test SSH agent is missing")
  process.env.SSH_AUTH_SOCK = agent.socket
  return connect({})
}

async function connectWithNewKey(): Promise<SshConnectionImpl> {
  delete process.env.SSH_AUTH_SOCK
  return connect({ passphrase: PASSPHRASE, privateKey: fixture().keys.newPrivate })
}

function installNewKey(): Module {
  const { keys: fixtureKeys } = fixture()
  return ssh.authorizedKeys(USER, fixtureKeys.newPublic, {
    options: OLD_OPTIONS,
    sameOptionsAs: fixtureKeys.oldPublic,
  })
}

function verifyNewKey(overrides: { privateKey?: string } = {}): Module {
  const { keys: fixtureKeys } = fixture()
  return ssh.verifyLogin(USER, {
    passphrase: PASSPHRASE,
    privateKey: fixtureKeys.newPrivate,
    publicKey: fixtureKeys.newPublic,
    replaces: fixtureKeys.oldPublic,
    sudo: true,
    ...overrides,
  })
}

function removeOldKey(): Module {
  return ssh.authorizedKeys(USER, fixture().keys.oldPublic, { state: "absent" })
}

async function errorMessageOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
  throw new Error("expected a rejection")
}

function useFixtureHome(workspaceHome: string): void {
  process.env.HOME = workspaceHome
}

function keyBody(publicKey: string): string {
  return publicKey.split(/\s+/v).slice(0, 2).join(" ")
}

describe.skipIf(!dockerAvailable)(
  "two-stage SSH key rotation (#315)",
  { concurrent: false },
  () => {
    let stderr: MockInstance<typeof process.stderr.write>
    const output: string[] = []

    function warnings(): string[] {
      return output.filter((chunk) => chunk.startsWith("Warning:"))
    }

    beforeAll(async () => {
      originalHome = process.env.HOME
      originalAgentSocket = process.env.SSH_AUTH_SOCK
      delete process.env.SSH_AUTH_SOCK
      environment = await createIntegrationEnvironment(resolve(import.meta.dirname, "../.."))
      useFixtureHome(environment.workspaceHome)
      const directory = join(environment.workspaceHome, ".ssh")
      keys = {
        foreignPublic: await keygen(join(directory, "foreign_ed25519"), [
          "-t",
          "ed25519",
          "-N",
          "",
        ]),
        newPrivate: join(directory, "rotation_p384"),
        newPublic: await keygen(join(directory, "rotation_p384"), [
          "-t",
          "ecdsa",
          "-b",
          "384",
          "-N",
          PASSPHRASE,
          "-C",
          "new-rotation-key",
        ]),
        oldPublic: await readPublicKey(environment.clientPrivateKeyPath),
        wrongPrivate: join(directory, "wrong_ed25519"),
      }
      await keygen(keys.wrongPrivate, ["-t", "ed25519", "-N", ""])
      agent = await createIntegrationAgent(environment.clientPrivateKeyPath)
      await writeHostAuthorizedKeys(
        `${OLD_OPTION_BLOCK} ${keys.oldPublic}\n${FOREIGN_OPTION_BLOCK} ${keys.foreignPublic}\n`
      )
      stderr = vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
        output.push(String(chunk))
        return true
      })
    })

    afterAll(async () => {
      stderr.mockRestore()
      for (const connection of connections) connection.disconnect()
      restoreHomeEnvironmentVariable(originalHome)
      if (originalAgentSocket === undefined) delete process.env.SSH_AUTH_SOCK
      else process.env.SSH_AUTH_SOCK = originalAgentSocket
      try {
        await agent?.cleanup()
      } finally {
        await environment?.cleanup()
      }
    })

    it("refuses an option mismatch without writing", async () => {
      const { keys: fixtureKeys } = fixture()
      const before = await hostAuthorizedKeys()
      const main = await connectWithOldKeyFromAgent()
      const weaker = ssh.authorizedKeys(USER, fixtureKeys.newPublic, {
        options: { restrict: true },
        sameOptionsAs: fixtureKeys.oldPublic,
      })
      expect(await weaker.check(main, {})).toBe("needs-apply")
      const result = await weaker.apply(main, {})
      expect(result).toMatchObject({
        error: { message: expect.stringContaining("(from, restrict)") as unknown },
        status: "failed",
      })
      expect(await hostAuthorizedKeys()).toBe(before)
      main.disconnect()
    })

    it("stage 1 installs the new key with the old options and proves its login, warning about the old main key", async () => {
      const { keys: fixtureKeys } = fixture()
      output.length = 0
      const main = await connectWithOldKeyFromAgent()
      await withRunScopedSecrets(async () => {
        const install = installNewKey()
        expect(await install.check(main, {})).toBe("needs-apply")
        expect(await install.apply(main, {})).toStrictEqual({ status: "changed" })
        expect(await install.check(main, {})).toBe("ok")
        const verify = verifyNewKey()
        expect(await verify.check(main, {})).toBe("ok")
        expect(await verify.apply(main, {})).toStrictEqual({ status: "ok" })
      })
      const content = await hostAuthorizedKeys()
      expect(content).toContain(`${OLD_OPTION_BLOCK} ${keyBody(fixtureKeys.newPublic)}`)
      expect(content).toContain(`${OLD_OPTION_BLOCK} ${keyBody(fixtureKeys.oldPublic)}`)
      expect(content.split("\n")).toContain(`${FOREIGN_OPTION_BLOCK} ${fixtureKeys.foreignPublic}`)
      expect(warnings()).toHaveLength(1)
      expect(warnings()[0]).toContain(
        "the main connection logs in as paratix with the key being replaced"
      )
      main.disconnect()
    })

    it("rejects a wrong private key although the new blob is installed and the old key is in the agent", async () => {
      const before = await hostAuthorizedKeys()
      const main = await connectWithOldKeyFromAgent()
      await withRunScopedSecrets(async () => {
        const message = await errorMessageOf(
          verifyNewKey({ privateKey: fixture().keys.wrongPrivate }).check(main, {})
        )
        expect(message).toContain("login rejected for paratix with key SHA256:")
        expect(message).toContain(`on ${fixture().environment.host}:`)
        expect(message).not.toContain(PASSPHRASE)
      })
      expect(await hostAuthorizedKeys()).toBe(before)
      main.disconnect()
    })

    it("stage 2 runs over the new key, removes the old one and keeps the foreign key", async () => {
      const { keys: fixtureKeys } = fixture()
      output.length = 0
      const main = await connectWithNewKey()
      await withRunScopedSecrets(async () => {
        const verify = verifyNewKey()
        expect(await verify.check(main, {})).toBe("ok")
        expect(await removeOldKey().apply(main, {})).toStrictEqual({ status: "changed" })
        expect(await verify.check(main, {})).toBe("ok")
      })
      const content = await hostAuthorizedKeys()
      expect(content).not.toContain(keyBody(fixtureKeys.oldPublic))
      expect(content).toContain(`${OLD_OPTION_BLOCK} ${keyBody(fixtureKeys.newPublic)}`)
      expect(content.split("\n")).toContain(`${FOREIGN_OPTION_BLOCK} ${fixtureKeys.foreignPublic}`)
      expect(warnings()).toStrictEqual([])
      main.disconnect()
    })

    it("repeating both stages is ok and changes nothing", async () => {
      output.length = 0
      const before = await hostAuthorizedKeys()
      const main = await connectWithNewKey()
      await withRunScopedSecrets(async () => {
        const install = installNewKey()
        expect(await install.check(main, {})).toBe("ok")
        expect(await install.apply(main, {})).toStrictEqual({
          detail: "sameOptionsAs key not present; options guard inactive",
          status: "ok",
        })
        expect(await verifyNewKey().check(main, {})).toBe("ok")
        expect(await removeOldKey().check(main, {})).toBe("ok")
      })
      expect(await hostAuthorizedKeys()).toBe(before)
      expect(warnings()).toStrictEqual([])
      expect(output.join("")).not.toContain(PASSPHRASE)
      main.disconnect()
    })
  }
)
