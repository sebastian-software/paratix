import { afterEach, describe, expect, it, vi } from "vitest"

import type * as KnownHosts from "../../src/knownHosts.js"
import type { ModuleResult, SshConnection } from "../../src/types.js"

import { rsync } from "../../src/modules/rsync.js"
import { runRsyncProcess } from "../../src/modules/rsyncProcess.js"
import { clearRegisteredSecrets } from "../../src/secretSink.js"
import { SshConnectionImpl } from "../../src/ssh.js"
import { createMockSsh } from "../helpers/mockSsh.js"

vi.mock("../../src/modules/rsyncProcess.js", () => ({
  DEFAULT_RSYNC_TIMEOUT_MILLISECONDS: 1000,
  runRsyncProcess: vi.fn(),
}))

vi.mock("../../src/modules/rsyncTrust.js", () => ({
  cleanupVerifiedKnownHostsFile: vi.fn(),
  createVerifiedKnownHostsFile: vi.fn(() => "/tmp/paratix-test-known-hosts"),
  hostAlgorithmFlags: vi.fn(() => ""),
}))

vi.mock("../../src/knownHosts.js", async () => {
  const actual = await vi.importActual<typeof KnownHosts>("../../src/knownHosts.js")
  return { ...actual, loadRsyncTrustSnapshot: vi.fn().mockResolvedValue([]) }
})

const PASSPHRASE = "rsync passphrase 4711 secret"
const SYNC = { dest: "/srv/app", src: "./dist/" }

function realConnection(passphrase?: string): SshConnectionImpl {
  return new SshConnectionImpl("203.0.113.7", {
    ...(passphrase === undefined ? {} : { passphrase }),
    ports: [22],
    privateKey: "/keys/id_ed25519",
    user: "root",
  })
}

function failureMessage(result: ModuleResult): string {
  return (result as { error: Error }).error.message
}

describe("rsync.sync with SshConfig.passphrase (#315)", () => {
  afterEach(() => {
    vi.mocked(runRsyncProcess).mockReset()
    clearRegisteredSecrets()
  })

  it("aborts check and apply before any local process when the real connection has a passphrase", async () => {
    const module = rsync.sync(SYNC)
    const ssh = realConnection(PASSPHRASE)

    const checkError = await module.check(ssh, {}).catch((error: unknown) => error)
    const result = await module.apply(ssh, {})

    expect(checkError).toBeInstanceOf(Error)
    expect(result).toMatchObject({ status: "failed" })
    const message = failureMessage(result)
    expect((checkError as Error).message).toBe(message)
    expect(message).toContain("unencrypted deploy key")
    expect(message).toContain("load the key into your SSH agent")
    expect(message).toContain("remove both privateKey and passphrase")
    expect(message).toContain("Paratix does not use the agent")
    expect(message).not.toContain(PASSPHRASE)
    expect(runRsyncProcess).not.toHaveBeenCalled()
  })

  it("keeps the ordinary flow for a real connection without passphrase", async () => {
    const result = await rsync.sync(SYNC).apply(realConnection(), {})

    expect(result).toMatchObject({ status: "failed" })
    const message = failureMessage(result)
    expect(message).not.toContain("passphrase")
    expect(message).toContain("trust anchor")
  })

  it("does not abort for fakes and wrappers without the internal access path", async () => {
    vi.mocked(runRsyncProcess).mockResolvedValue({
      code: 0,
      hasStdout: false,
      stderr: "",
      stdout: "",
    })
    const fake = createMockSsh()
    const real = realConnection(PASSPHRASE)
    const wrapper: SshConnection = {
      ...fake,
      getConnectionInfo: () => ({
        ...fake.getConnectionInfo(),
        user: real.getConnectionInfo().user,
      }),
    }

    expect(await rsync.sync(SYNC).apply(fake, {})).toStrictEqual({ status: "ok" })
    expect(await rsync.sync(SYNC).apply(wrapper, {})).toStrictEqual({ status: "ok" })
    expect(runRsyncProcess).toHaveBeenCalledTimes(2)
  })
})
