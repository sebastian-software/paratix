import { execFile } from "node:child_process"
import { createHash } from "node:crypto"
import { readFile, stat } from "node:fs/promises"
import { homedir } from "node:os"
import { join } from "node:path"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type * as KnownHosts from "../src/knownHosts.js"
import type * as SshHelpers from "../src/sshHelpers.js"

import { HostKeyVerificationError } from "../src/knownHosts.js"
import { rsync } from "../src/modules/rsync.js"
import { isRestartDisconnect } from "../src/modules/sshd.js"
import { isRebootDisconnect } from "../src/modules/system.js"
import { sftpDownload } from "../src/sftp.js"
import { SshConnectionImpl, SudoInputUnsupportedError, validateMktempPath } from "../src/ssh.js"
import {
  CAPTURE_TRUNCATION_MARKER,
  collectStreamOutput,
  DEFAULT_MAX_OUTPUT_BYTES,
  shellQuote,
} from "../src/sshHelpers.js"
import { promptTerminal } from "../src/terminal.js"
import {
  type TransportConnection,
  type TransportConnectOptions,
  TransportError,
} from "../src/transport.js"
import {
  type ChannelDelivery,
  type ExecScenario,
  FakeExecChannel,
  FakeTransportConnection,
} from "./helpers/fakeTransport.js"

const { attempts, closeTransport, connectTransport } = vi.hoisted(() => ({
  attempts: [] as FakeTransportConnection[],
  closeTransport: vi.fn(),
  connectTransport: vi.fn<(options: TransportConnectOptions) => Promise<void>>(),
}))
vi.mock("../src/transportNative.js", async () => {
  const { FakeTransportConnection: ConnectionFake } = await import("./helpers/fakeTransport.js")
  return {
    createNativeTransport() {
      const connection = new ConnectionFake({
        onClose: closeTransport,
        onConnect: connectTransport,
      })
      attempts.push(connection)
      return connection
    },
  }
})

type PrivateSshConnection = {
  execWithoutSudo: (command: string) => Promise<void>
  outputWithoutSudo: (command: string) => Promise<string>
}

async function expectRejectedError(promise: Promise<unknown>): Promise<Error> {
  try {
    await promise
  } catch (error) {
    if (error instanceof Error) return error
    throw new TypeError(`Expected Error rejection, got ${String(error)}`, { cause: error })
  }
  throw new Error("Expected promise to reject")
}

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------

vi.mock("node:child_process", () => ({
  execFile: vi.fn(),
}))

// R-0000599: the post-finalize upload verification streams the local source
// through `createReadStream` + `crypto.createHash` to compute a SHA-256.
// Tests cover the upload pipeline against a mocked filesystem, so the mock
// returns a deterministic 11-byte payload that matches the `stat` mock's
// reported `size: 11`. The constant is declared via `vi.hoisted` so the
// hoisted `vi.mock` factory below can reference it without a TDZ violation.
const { MOCK_LOCAL_UPLOAD_CONTENT, MOCK_LOCAL_UPLOAD_SHA256 } = vi.hoisted(() => {
  const content = "hello world"
  // SHA-256 of "hello world" — kept inline so tests can match the verify-
  // step `sha256sum` output without re-hashing at runtime.
  return {
    MOCK_LOCAL_UPLOAD_CONTENT: content,
    MOCK_LOCAL_UPLOAD_SHA256: "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
  }
})

vi.mock("node:fs", async () => {
  const { Readable } = await import("node:stream")
  return {
    createReadStream: vi.fn(() => Readable.from([Buffer.from(MOCK_LOCAL_UPLOAD_CONTENT, "utf8")])),
    readFileSync: vi.fn().mockReturnValue(""),
    unlinkSync: vi.fn(),
    writeFileSync: vi.fn(),
  }
})

vi.mock("node:fs/promises", () => ({
  appendFile: vi.fn().mockResolvedValue(null),
  mkdir: vi.fn().mockResolvedValue(null),
  // readFile must return a Buffer (not a string) because connect() calls readFile(path)
  // without an encoding argument and then calls privateKey.fill(0) on the result.
  readFile: vi.fn().mockResolvedValue(Buffer.from("fake-private-key")),
  stat: vi.fn().mockResolvedValue({}),
}))

vi.mock("../src/knownHosts.js", async () => {
  const actual = await vi.importActual<typeof KnownHosts>("../src/knownHosts.js")
  return {
    appendHostKey: vi.fn().mockResolvedValue(null),
    // Default: resolve to an empty object (no hostVerifier) so ssh.ts can safely destructure after resetAllMocks.
    buildHostVerifier: vi.fn().mockResolvedValue({}),
    // R-0000479: SshConnectionImpl allocates a per-instance HostKeyCache via this factory.
    createHostKeyCache: actual.createHostKeyCache,
    extractAlgoFromKey: actual.extractAlgoFromKey,
    HostKeyVerificationError: actual.HostKeyVerificationError,
    lookupHostKey: actual.lookupHostKey,
    parseKnownHosts: actual.parseKnownHosts,
  }
})

vi.mock("../src/sftp.js", () => ({
  SFTP_TIMEOUT: 120_000,
  sftpDownload: vi.fn().mockResolvedValue(null),
  sftpUpload: vi.fn(),
  sftpUploadContent: vi.fn(),
}))

vi.mock("../src/sshHelpers.js", async () => {
  const actual = await vi.importActual<typeof SshHelpers>("../src/sshHelpers.js")
  return {
    // R-0000668: re-export the capture truncation marker so ssh.readFile and
    // ssh.sha256 can detect output truncation against the real constant.
    CAPTURE_TRUNCATION_MARKER: actual.CAPTURE_TRUNCATION_MARKER,
    collectStreamOutput: vi.fn(actual.collectStreamOutput),
    // R-0000146: secretSink.maskScopedError performs `isCommandError` (the
    // #193 cross-bundle replacement for `instanceof CommandError`) when
    // masking thrown errors via withRegisteredSecrets, so the mock must
    // re-export the real class and its guard.
    CommandError: actual.CommandError,
    DEFAULT_MAX_OUTPUT_BYTES: actual.DEFAULT_MAX_OUTPUT_BYTES,
    isCommandError: actual.isCommandError,
    maskPreparedSecrets: actual.maskPreparedSecrets,
    maskSecrets: actual.maskSecrets,
    normalizeSshCloseCode: actual.normalizeSshCloseCode,
    prepareSecrets: actual.prepareSecrets,
    shellQuote: actual.shellQuote,
    validateMode: actual.validateMode,
  }
})

vi.mock("../src/terminal.js", () => ({
  promptTerminal: vi.fn().mockResolvedValue("mock-password"),
}))

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeStream(): FakeExecChannel {
  return new FakeExecChannel()
}

function makeConnectionWithClose(endSpy: () => unknown): FakeTransportConnection {
  return new FakeTransportConnection({
    execute(_command, deliver) {
      const channel = makeStream()
      deliver(channel)
      channel.finish(0)
    },
    onClose: endSpy,
  })
}
function makeConnectionWithExecScenario(
  execSpy: ReturnType<typeof vi.fn<ExecScenario>>
): FakeTransportConnection {
  return new FakeTransportConnection({ execute: execSpy })
}

function makeConnectedSsh(
  client: FakeTransportConnection,
  options: { sudoPassword?: null | string; user?: string } = {}
): SshConnectionImpl {
  const user = options.user ?? "root"
  const config = {
    ports: [22],
    privateKey: "/dev/null",
    sudoPassword:
      options.sudoPassword === null
        ? undefined
        : (options.sudoPassword ?? (user === "root" ? undefined : "cached-sudo-password")),
    user,
  }
  const ssh = new SshConnectionImpl("1.2.3.4", config)
  ;(
    ssh as unknown as {
      registerConnectedClient: (connection: TransportConnection, port: number) => void
    }
  ).registerConnectedClient(client, 22)
  return ssh
}

function makeSshInstance(
  overrides: {
    host?: string
    maxReconnectAttempts?: number
    passwordFallback?: boolean
    ports?: number[]
    reconnectTimeout?: number
    user?: string
  } = {}
): SshConnectionImpl {
  const config = {
    maxReconnectAttempts: overrides.maxReconnectAttempts,
    passwordFallback: overrides.passwordFallback,
    ports: overrides.ports ?? [22],
    privateKey: "/dev/null",
    reconnectTimeout: overrides.reconnectTimeout,
    user: overrides.user ?? "root",
  }
  return new SshConnectionImpl(overrides.host ?? "1.2.3.4", config)
}

function makeWireHostKey(algorithmName: string, payload: string): Buffer {
  const algorithm = Buffer.from(algorithmName)
  const algorithmLength = Buffer.alloc(4)
  algorithmLength.writeUInt32BE(algorithm.length)
  return Buffer.concat([algorithmLength, algorithm, Buffer.from(payload)])
}

// R-0000522: tests that exercise `writeFile` always call it with the literal
// string "hello world" (size 11). Precomputing the SHA-256 here lets the
// shared mock helper emit a matching `sha256sum -- '<path>'` response so the
// production code's post-finalize verification reaches the "matches" verdict
// without each call site having to recompute the hash.
const HELLO_WORLD_SHA256_HEX = createHash("sha256").update("hello world", "utf8").digest("hex")

// R-0000522: SHA-256 over an empty byte sequence — what `sha256sum` prints for
// a file finalized as 0 bytes. Drives the "empty" verdict in
// `classifyRemoteHash` so the shell-fallback branch is exercised.
const EMPTY_FILE_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// #82: with the batched write path each remote command now bundles several
// operations, so the mock classifies commands by content rather than call
// index:
//
//   - `sha256sum` + `mv -T`  → combined finalize+verify → emit `finalizeHash`.
//   - `sha256sum` (no `mv`)  → shell-fallback re-verify  → emit `verifyHash`.
//   - `stat -c '%s'`         → combined chmod+size stage → emit `size`.
//   - `df -Pk`               → disk-space probe          → emit `dfOutput`.
//   - `mktemp` + `-p /tmp`   → non-root prep             → emit `tempPath`.
//   - `mktemp` + `realpath`  → root prep (combined)      → emit `tempPath`.
//   - `mktemp` (else)        → privileged shell-fallback mktemp → emit `fallbackTempPath`.
//   - `realpath` (no mktemp) → shell-fallback dirname probe → echo the directory.
type StagedExecOptions = {
  dfOutput?: string
  fallbackTempPath?: string
  finalizeHash?: string
  remotePath: string
  size?: number
  tempPath: string
  verifyHash?: string
}

function stagedMktempResponse(command: string, options: StagedExecOptions): string {
  if (command.includes("-p /tmp")) return options.tempPath
  if (command.includes("realpath")) return options.tempPath
  return options.fallbackTempPath ?? options.tempPath
}

function stagedHashResponse(command: string, options: StagedExecOptions): string {
  const hash = command.includes("mv -T") ? (options.finalizeHash ?? "") : (options.verifyHash ?? "")
  return `${hash}  ${options.remotePath}\n`
}

function stagedResponseData(command: string, options: StagedExecOptions): string {
  if (command.includes("sha256sum")) return stagedHashResponse(command, options)
  if (command.includes("stat -c '%s'")) return String(options.size ?? 0)
  if (command.includes("df -Pk")) return options.dfOutput ?? ""
  if (command.includes("mktemp")) return stagedMktempResponse(command, options)
  // Standalone dirname-symlink probe (shell-fallback path). Echo the
  // destination directory back unchanged so the equality check passes; the
  // command may be sudo-wrapped (quote-escaped), so derive the directory from
  // the known remote path rather than parsing the command string.
  if (command.includes("realpath")) {
    const { remotePath } = options
    return remotePath.slice(0, remotePath.lastIndexOf("/")) || "/"
  }
  return ""
}

function makeStagedExec(
  executedCommands: string[],
  options: StagedExecOptions
): ReturnType<typeof vi.fn<ExecScenario>> {
  return vi.fn().mockImplementation((command: string, callback: ChannelDelivery) => {
    executedCommands.push(command)
    const stream = makeStream()
    callback(stream)
    stream.stdout.send(Buffer.from(stagedResponseData(command, options)))
    stream.finish(0)
  })
}

// Module-scope predicate helpers keep compound conditionals out of test
// bodies (vitest/no-conditional-in-test).
function commandStatsPath(command: string, path: string): boolean {
  return command.includes("stat -c '%s'") && command.includes(path)
}

function commandRemovesPath(command: string, path: string): boolean {
  return command.includes("rm -f") && command.includes(path) && !command.includes("mv -T")
}

function isFallbackMktempCommand(command: string, directory: string): boolean {
  return (
    command.includes("mktemp") &&
    command.includes(directory) &&
    !command.includes("/tmp") &&
    !command.includes("sha256sum")
  )
}

// #82: exec spy for the non-root path where the folded dirname-symlink guard
// inside the finalize script rejects the destination directory. prep + stage
// succeed; the finalize round-trip (identified by `sha256sum` in its text)
// aborts with the `paratix-symlink-component` marker + exit 20.
function makeFinalizeSymlinkExec(
  executedCommands: string[],
  tempPath: string,
  resolvedMarker: string
): ReturnType<typeof vi.fn<ExecScenario>> {
  return vi.fn().mockImplementation((command: string, callback: ChannelDelivery) => {
    executedCommands.push(command)
    const stream = makeStream()
    callback(stream)
    if (command.includes("mktemp -p /tmp")) {
      stream.stdout.send(Buffer.from(tempPath))
      stream.finish(0)
    } else if (command.includes("stat -c '%s'")) {
      stream.stdout.send(Buffer.from("11"))
      stream.finish(0)
    } else if (command.includes("sha256sum")) {
      stream.stderr.send(Buffer.from(`paratix-symlink-component ${resolvedMarker}`))
      stream.finish(20)
    } else {
      stream.finish(0)
    }
  })
}

// #82: exec spy whose finalize round-trip fails with a generic non-zero exit
// (e.g. a rejected `mv`). prep + stage succeed; the finalize (identified by
// `sha256sum`) closes with exit 1 so the caller cleans up the staged temp.
function makeFinalizeFailExec(
  executedCommands: string[],
  tempPath: string
): ReturnType<typeof vi.fn<ExecScenario>> {
  return vi.fn().mockImplementation((command: string, callback: ChannelDelivery) => {
    executedCommands.push(command)
    const stream = makeStream()
    callback(stream)
    if (command.includes("mktemp")) {
      stream.stdout.send(Buffer.from(tempPath))
      stream.finish(0)
    } else if (command.includes("stat -c '%s'")) {
      stream.stdout.send(Buffer.from("11"))
      stream.finish(0)
    } else if (command.includes("sha256sum")) {
      stream.finish(1)
    } else {
      stream.finish(0)
    }
  })
}

// #82: exec spy for the root path where the combined prep script's folded
// dirname-symlink guard rejects a symlinked destination component before any
// staged temp is created.
function makePrepSymlinkExec(resolvedMarker: string): ReturnType<typeof vi.fn<ExecScenario>> {
  return vi.fn().mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
    const stream = makeStream()
    callback(stream)
    stream.stderr.send(Buffer.from(`paratix-symlink-component ${resolvedMarker}`))
    stream.finish(20)
  })
}

// The legacy content-transport pipeline embedded the payload as
// `printf '%s' '<encoded>'`. The batched write scripts (#82) use `printf` only
// for short diagnostic markers, never to carry content — so the precise
// `printf '%s' '` shape distinguishes them.
function isContentTransportPrintf(command: string): boolean {
  return command.includes("printf '%s' '")
}

function makeSshInstanceWithAgent(
  overrides: {
    agentForward?: boolean
    host?: string
    passwordFallback?: boolean
    ports?: number[]
    reconnectTimeout?: number
    user?: string
  } = {}
): SshConnectionImpl {
  const config = {
    agentForward: overrides.agentForward,
    passwordFallback: overrides.passwordFallback,
    ports: overrides.ports ?? [22],
    reconnectTimeout: overrides.reconnectTimeout,
    user: overrides.user ?? "root",
    // privateKey intentionally omitted to trigger agent-auth path
  }
  return new SshConnectionImpl(overrides.host ?? "1.2.3.4", config)
}

function makeExecHandler(
  executedCommands: string[],
  output: string
): (_command: string, callback: ChannelDelivery) => void {
  return (cmd: string, callback: ChannelDelivery) => {
    executedCommands.push(cmd)
    const stream = makeStream()
    callback(stream)
    stream.stdout.send(Buffer.from(output))
    stream.finish(0)
  }
}

const emptyEnv = {}
const mockExecFile = vi.mocked(execFile)

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("SshConnectionImpl", () => {
  beforeEach(async () => {
    // Re-establish buildHostVerifier mock after vi.resetAllMocks() wipes it.
    // Without this, the destructuring `const { hostVerifier } = buildHostVerifier(...)` in
    // tryConnectOnPorts() would throw a TypeError because the mock returns undefined.
    const knownHosts = await import("../src/knownHosts.js")
    vi.mocked(knownHosts.buildHostVerifier).mockResolvedValue({})

    // Re-establish readFile mock after vi.resetAllMocks() wipes it.
    // connect() calls readFile(path) without encoding — the result must be a Buffer
    // so that privateKey.fill(0) in the finally-block does not throw a TypeError.
    const fsp = await import("node:fs/promises")
    vi.mocked(fsp.readFile).mockResolvedValue(Buffer.from("fake-private-key"))
    vi.mocked(fsp.stat).mockResolvedValue({ size: 11 } as never)
  })

  afterEach(() => {
    vi.resetAllMocks()
    vi.useRealTimers()
  })

  // -------------------------------------------------------------------------
  // ensureClient
  // -------------------------------------------------------------------------

  describe("ensureClient (via exec)", () => {
    it("throws 'SSH not connected' when client is null", async () => {
      const ssh = makeSshInstance()

      await expect(ssh.exec("whoami")).rejects.toThrow("SSH not connected")
    })
  })

  // -------------------------------------------------------------------------
  // disconnect
  // -------------------------------------------------------------------------

  describe("disconnect", () => {
    it("calls client.end() when connected", () => {
      const endSpy = vi.fn()
      const client = makeConnectionWithClose(endSpy)
      const ssh = makeConnectedSsh(client)

      ssh.disconnect()

      expect(endSpy).toHaveBeenCalledOnce()
    })

    it("is idempotent — calling twice does not throw", () => {
      const endSpy = vi.fn()
      const client = makeConnectionWithClose(endSpy)
      const ssh = makeConnectedSsh(client)

      ssh.disconnect()
      ssh.disconnect()

      expect(endSpy).toHaveBeenCalledOnce()
    })

    it("resets connectedPort, authMethod and agentSocket so getConnectionInfo() reflects no live connection (R-0000236)", () => {
      const endSpy = vi.fn()
      const client = makeConnectionWithClose(endSpy)
      const ssh = makeConnectedSsh(client)
      // Simulate a connection that authenticated via the SSH agent on a
      // non-default port — exactly what registerConnectedClient() and the
      // agent-auth path would have written before a disconnect.
      const sshInternals = ssh as unknown as Record<string, unknown>
      sshInternals.connectedPort = 2222
      sshInternals.authMethod = "agent"
      sshInternals.agentSocket = "/tmp/mock-agent.sock"

      expect(ssh.getConnectionInfo().port).toBe(2222)
      expect(ssh.getConnectionInfo().authMethod).toBe("agent")
      expect(ssh.getConnectionInfo().agentSocket).toBe("/tmp/mock-agent.sock")

      ssh.disconnect()

      // After disconnect, getConnectionInfo() must not return stale identity
      // values. Otherwise reconnect-rollback logic that uses `port > 0` as the
      // success signal would incorrectly classify a fully failed reconnect as
      // a success.
      expect(ssh.getConnectionInfo().port).toBe(0)
      expect(ssh.getConnectionInfo().authMethod).toBeUndefined()
      expect(ssh.getConnectionInfo().agentSocket).toBeUndefined()
    })

    it("rejects pending exec() Promises when disconnect() is called while they are still pending", async () => {
      // BUG: disconnect() calls pendingRejects.clear() without iterating and
      // invoking the stored reject functions first. As a result, pending exec()
      // Promises are silently dropped and never settled, which causes callers to
      // hang indefinitely.
      //
      // Explicit disconnect must reject pending operations just as the transport
      // disconnect subscription does: call each pending reject function with
      // an Error before clearing the set.
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Stream intentionally never emits 'close' — the exec() Promise stays pending
      })

      const client = new FakeTransportConnection({
        execute: execSpy,
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(client)

      const execPromise = ssh.exec("sleep infinity")

      // Attach a no-op rejection handler so the unhandled-rejection detector
      // does not fire before we assert below.
      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      // Calling disconnect() while the exec Promise is pending should reject it.
      ssh.disconnect()

      await expect(execPromise).rejects.toThrow("SSH connection closed")
    })

    it("does not reject pending operations of a fresh client when an old client emits a delayed 'close' event after disconnect (R-0000254 regression)", async () => {
      // Regression: registerConnectedClient stores `client.once("close", () =>
      // rejectPending(...))` where rejectPending is a closure capturing
      // `this.pendingRejects` (no snapshot). Without removing the listeners on
      // disconnectTransport, a delayed close event from the OLD client would
      // run rejectPending against the NEW connection's pendingRejects set and
      // reject its in-flight exec() with "SSH connection closed unexpectedly".
      const oldClient = new FakeTransportConnection({
        execute: vi.fn(),
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(oldClient, {})

      // Simulate disconnect followed by a fresh connection on a NEW client.
      ssh.disconnect()

      const newExecSpy = vi
        .fn()
        .mockImplementation((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          // Stream intentionally never emits 'close' — the exec() Promise stays pending
        })
      const newClient = new FakeTransportConnection({
        execute: newExecSpy,
        onClose: vi.fn(),
      })
      ;(
        ssh as unknown as {
          registerConnectedClient: (client: FakeTransportConnection, port: number) => void
        }
      ).registerConnectedClient(newClient, 22)

      const execPromise = ssh.exec("sleep infinity")
      // Attach a no-op rejection handler so unhandled-rejection detection does
      // not interfere with the assertions below if the bug regresses.
      let rejected = false
      execPromise.catch(() => {
        rejected = true
      })
      await Promise.resolve()

      // Now the OLD client emits a delayed 'close' event. Without the fix,
      // this would reject the new connection's pending exec() with
      // "SSH connection closed unexpectedly". With the fix, the listener has
      // been removed so the emit is a no-op.
      oldClient.disconnect()

      // Allow microtasks to settle.
      await Promise.resolve()
      await Promise.resolve()

      expect(rejected).toBe(false)
    })

    it("does not reject pending operations of a fresh client when an old client emits a delayed 'error' event after disconnect", async () => {
      const oldClient = new FakeTransportConnection({
        execute: vi.fn(),
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(oldClient, {})

      ssh.disconnect()

      const newExecSpy = vi
        .fn()
        .mockImplementation((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
        })
      const newClient = new FakeTransportConnection({
        execute: newExecSpy,
        onClose: vi.fn(),
      })
      ;(
        ssh as unknown as {
          registerConnectedClient: (client: FakeTransportConnection, port: number) => void
        }
      ).registerConnectedClient(newClient, 22)

      const execPromise = ssh.exec("sleep infinity")
      let rejected = false
      execPromise.catch(() => {
        rejected = true
      })
      await Promise.resolve()

      expect(() => {
        oldClient.disconnect(new TransportError("DISCONNECTED", new Error("late teardown error")))
      }).not.toThrow()
      await Promise.resolve()
      await Promise.resolve()

      expect(rejected).toBe(false)
    })
  })

  // -------------------------------------------------------------------------
  // addPort
  // -------------------------------------------------------------------------

  describe("addPort", () => {
    it("adds a new port to the runtime port state", () => {
      const ssh = makeSshInstance({ ports: [22] })

      const added = ssh.addPort(2222)

      expect(added).toBe(true)
      expect((ssh as unknown as Record<string, { ports: number[] }>).runtime.ports).toContain(2222)
    })

    it("does not add a duplicate port", () => {
      const ssh = makeSshInstance({ ports: [22] })

      const added = ssh.addPort(22)

      expect(added).toBe(false)
      expect((ssh as unknown as Record<string, { ports: number[] }>).runtime.ports).toHaveLength(1)
    })

    it("tryConnectOnPorts iterates on a snapshot so addPort during the loop does not change visited ports (R-0000139 regression)", async () => {
      // Regression: tryConnectOnPorts iterated over `this.runtime.ports`
      // directly. addPort()/removePort() mutated the same array in-place, so
      // a concurrent rollback (e.g. handlePortChange in runner.ts) during
      // a reconnect attempt could change the iteration mid-loop and either
      // skip a configured port or visit a freshly added one. The fix
      // snapshots `runtime.ports` before iterating.
      const visitedPorts: number[] = []
      const ssh = makeSshInstance({ ports: [22, 2222] })

      // First port mutates the runtime port array. Subsequent ports just record.
      vi.mocked(connectTransport)
        .mockImplementationOnce(async ({ port }) => {
          await Promise.resolve()
          visitedPorts.push(port)
          ssh.addPort(9999)
          ssh.removePort(2222)
          throw new Error(`refused on ${port}`)
        })
        .mockImplementation(async ({ port }) => {
          await Promise.resolve()
          visitedPorts.push(port)
          throw new Error(`refused on ${port}`)
        })

      await expect(ssh.connect()).rejects.toThrow(/Failed to connect/v)

      // Without the snapshot, port 2222 would be removed before being
      // visited (and 9999 would be added but is not part of the original
      // configuration). With the snapshot the loop visits exactly the ports
      // that were configured at entry: [22, 2222].
      expect(visitedPorts).toStrictEqual([22, 2222])
    })
  })

  // -------------------------------------------------------------------------
  // updateHost
  // -------------------------------------------------------------------------

  describe("updateHost", () => {
    it("updates the host used for connections", () => {
      const ssh = makeSshInstance({ host: "old-host" })

      ssh.updateHost("new-host")

      expect(ssh.getConnectionInfo().host).toBe("new-host")
    })
  })

  // -------------------------------------------------------------------------
  // reconnect
  // -------------------------------------------------------------------------

  describe("reconnect", () => {
    it("succeeds after N failed connect attempts", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport)
        .mockRejectedValueOnce(new Error("Connection refused (attempt 1)"))
        .mockRejectedValueOnce(new Error("Connection refused (attempt 2)"))
        .mockResolvedValueOnce()

      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      const reconnectPromise = ssh.reconnect()

      // Advance timers for first backoff delay
      await vi.advanceTimersByTimeAsync(2000)
      // Advance timers for second backoff delay
      await vi.advanceTimersByTimeAsync(4000)

      await reconnectPromise

      expect(connectTransport).toHaveBeenCalledTimes(3)
    })

    it("throws after deadline when all connect attempts fail", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const ssh = makeSshInstance({ reconnectTimeout: 5000 })

      const reconnectPromise = ssh.reconnect()

      // Register rejection handler before advancing timers to prevent unhandled rejection
      reconnectPromise.catch(() => {
        /* handled below */
      })

      // Advance time in steps to let pending microtasks settle between advances
      for (let elapsed = 0; elapsed < 12_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after \d+ attempts \(timeout: 5000ms\)/v
      )
    })

    it("resets connectedPort to 0 after a fully failed reconnect (R-0000236)", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const ssh = makeSshInstance({ maxReconnectAttempts: 2, reconnectTimeout: 300_000 })
      // Pretend a previous connection on port 22 was live so that
      // getConnectionInfo() would return a stale port if disconnectTransport()
      // forgot to reset it.
      const sshInternals = ssh as unknown as Record<string, unknown>
      sshInternals.connectedPort = 22
      sshInternals.authMethod = "privateKey"

      const reconnectPromise = ssh.reconnect()
      reconnectPromise.catch(() => {
        /* handled below */
      })

      for (let elapsed = 0; elapsed < 60_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow(/Failed to reconnect/v)

      // Critical: the runner uses `getConnectionInfo().port > 0` to decide
      // whether to roll back newly added ports after a port-change reconnect
      // failure. A stale port would suppress that rollback and produce a
      // misleading "Reconnect succeeded but follow-up step failed" diagnostic.
      expect(ssh.getConnectionInfo().port).toBe(0)
    })

    it("throws after maxReconnectAttempts when all attempts fail before timeout", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      // Use a high timeout so it never triggers — only the attempt limit should fire
      const ssh = makeSshInstance({ maxReconnectAttempts: 3, reconnectTimeout: 300_000 })

      const reconnectPromise = ssh.reconnect()

      // Register rejection handler before advancing timers to prevent unhandled rejection
      reconnectPromise.catch(() => {
        /* handled below */
      })

      // Advance timers so that all backoff delays between attempts can pass
      for (let elapsed = 0; elapsed < 60_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after 3 attempts/v
      )
      expect(connectTransport).toHaveBeenCalledTimes(3)
    })

    // Issue #73: without an explicit maxReconnectAttempts the attempt count is
    // bounded by the time window, not a fixed cap. The old default of 10
    // attempts truncated a configured window to ~7-8 tries (30 s backoff
    // ceiling). A 300 s window must therefore allow well beyond 10 attempts.
    it("keeps retrying within the whole window without a fixed attempt cap", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      const reconnectPromise = ssh.reconnect()

      // Register rejection handler before advancing timers to prevent unhandled rejection
      reconnectPromise.catch(() => {
        /* handled below */
      })

      // Advance past the full window in large steps so every backoff delay
      // fires while keeping microtask interleaving intact.
      for (let elapsed = 0; elapsed < 305_000; elapsed += 5000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(5000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after \d+ attempts \(timeout: 300000ms\)/v
      )
      // The old fixed cap of 10 must no longer bound a 300 s window.
      expect(vi.mocked(connectTransport).mock.calls.length).toBeGreaterThan(10)
    })

    // Issue #73: the reboot path passes a longer `defaultTimeout`. It must take
    // effect only when no explicit reconnectTimeout is configured, and must
    // shape the deadline reported in the failure message.
    it("applies options.defaultTimeout as the reconnect window when reconnectTimeout is unset", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const ssh = makeSshInstance({})

      const reconnectPromise = ssh.reconnect({ defaultTimeout: 300_000 })
      reconnectPromise.catch(() => {
        /* handled below */
      })

      for (let elapsed = 0; elapsed < 305_000; elapsed += 5000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(5000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after \d+ attempts \(timeout: 300000ms\)/v
      )
    })

    it("lets an explicit reconnectTimeout override options.defaultTimeout", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      // An explicit (short) window must win over the longer reboot default.
      const ssh = makeSshInstance({ reconnectTimeout: 5000 })

      const reconnectPromise = ssh.reconnect({ defaultTimeout: 300_000 })
      reconnectPromise.catch(() => {
        /* handled below */
      })

      for (let elapsed = 0; elapsed < 12_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after \d+ attempts \(timeout: 5000ms\)/v
      )
    })

    it("clears cached password and throws when host key changes on reconnect", async () => {
      const initialKey = Buffer.from("initial-host-key")
      const differentKey = Buffer.from("different-key!!")

      // Mock connectTransport to invoke hostVerifier with the provided key
      vi.mocked(connectTransport).mockImplementation(async (parameters) => {
        await Promise.resolve()
        await parameters.verifyHostKey(differentKey)
      })

      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      // Simulate an already-pinned key from a previous connection
      ;(ssh as any).pinnedHostKey = initialKey
      ;(ssh as any).cachedSudoPassword = Buffer.from("secret")
      await expect(ssh.reconnect()).rejects.toThrow(HostKeyVerificationError)

      // Password should have been cleared before the error was thrown
      expect((ssh as any).cachedSudoPassword).toBeNull()
    })

    it("zeroes the password buffer before setting cachedSudoPassword to null — R-002 regression", async () => {
      // Arrange: capture a reference to the buffer before clearCachedPassword runs
      const passwordBuffer = Buffer.from("secret-password")
      const initialKey = Buffer.from("initial-host-key")
      const differentKey = Buffer.from("different-key!!")

      vi.mocked(connectTransport).mockImplementation(async (parameters) => {
        await Promise.resolve()
        await parameters.verifyHostKey(differentKey)
      })

      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })
      ;(ssh as any).pinnedHostKey = initialKey
      ;(ssh as any).cachedSudoPassword = passwordBuffer

      await expect(ssh.reconnect()).rejects.toThrow(HostKeyVerificationError)

      // The buffer that was held by cachedSudoPassword must have been zeroed out
      expect(passwordBuffer.every((byte) => byte === 0)).toBe(true)
      // And the field must be null
      expect((ssh as any).cachedSudoPassword).toBeNull()
    })

    it("reconnects successfully when host key matches pinned key", async () => {
      const hostKey = Buffer.from("stable-host-key")

      vi.mocked(connectTransport).mockImplementation(async (parameters) => {
        await Promise.resolve()
        await parameters.verifyHostKey(hostKey)
      })

      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      // Simulate an already-pinned key from a previous connection
      ;(ssh as any).pinnedHostKey = Buffer.from(hostKey)

      await ssh.reconnect()

      expect(connectTransport).toHaveBeenCalledTimes(1)
    })

    it("aborts immediately without retry when connect throws SSH connection closed — R-003 regression", async () => {
      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      // Spy on the public connect() method so the error is thrown directly from
      // reconnect()'s `await this.connect()` call, bypassing tryConnectOnPorts().
      const connectSpy = vi
        .spyOn(ssh, "connect")
        .mockRejectedValue(new Error("SSH connection closed"))

      await expect(ssh.reconnect()).rejects.toThrow("SSH connection closed")

      // Must not retry — connect() is called exactly once
      expect(connectSpy).toHaveBeenCalledTimes(1)
    })

    it("preserves promptAbortSignal across reconnect (R-0000090 regression)", async () => {
      // Regression: connect() unconditionally wrote `options?.abortSignal` to
      // `this.promptAbortSignal`. Because reconnect() invokes connect() without
      // options, the signal installed by an earlier `connect({ abortSignal })`
      // call was overwritten with `undefined` and the graceful-shutdown path
      // could no longer abort interactive prompts after a reconnect.
      vi.mocked(connectTransport).mockResolvedValue()

      const abortController = new AbortController()
      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      await ssh.connect({ abortSignal: abortController.signal })
      expect((ssh as any).promptAbortSignal).toBe(abortController.signal)

      await ssh.reconnect()

      expect((ssh as any).promptAbortSignal).toBe(abortController.signal)
    })

    it("connect() with explicit undefined options does not clobber promptAbortSignal (R-0000090 regression)", async () => {
      // The fix uses `options?.abortSignal !== undefined` to gate the
      // assignment, so calling connect() without an abortSignal property must
      // leave the previously cached signal in place.
      vi.mocked(connectTransport).mockResolvedValue()

      const abortController = new AbortController()
      const ssh = makeSshInstance({ reconnectTimeout: 300_000 })

      await ssh.connect({ abortSignal: abortController.signal })
      expect((ssh as any).promptAbortSignal).toBe(abortController.signal)

      // Equivalent to reconnect()'s `connect()` call site
      await ssh.connect()

      expect((ssh as any).promptAbortSignal).toBe(abortController.signal)
    })

    it("propagates an aborted signal during a zero-delay backoff (R-0000142 regression)", async () => {
      // Regression: sleepWithAbort returned eagerly when delay <= 0 without
      // checking the abort signal. Once the reconnect deadline expired,
      // backoff delay clamped to 0 and the loop kept attempting connects
      // even after an abort was queued. The fix probes the abort status
      // first and throws the abort reason regardless of the delay.
      vi.useFakeTimers()
      const abortController = new AbortController()
      const abortError = new Error("Interrupted by SIGTERM")

      const ssh = makeSshInstance({
        maxReconnectAttempts: 5,
        reconnectTimeout: 300_000,
      })
      await ssh.connect({ abortSignal: abortController.signal })

      let connectCalls = 0
      // First attempt: queue the abort, drive the next sleep delay to ~0 ms.
      vi.mocked(connectTransport)
        .mockImplementationOnce(async () => {
          await Promise.resolve()
          connectCalls += 1
          abortController.abort(abortError)
          throw new Error("connect refused")
        })
        .mockImplementation(async () => {
          await Promise.resolve()
          connectCalls += 1
          throw new Error("connect refused")
        })

      const reconnectPromise = ssh.reconnect()
      reconnectPromise.catch(() => {
        /* handled below */
      })
      // Drive the timers forward enough to settle the post-abort sleep.
      for (let elapsed = 0; elapsed < 60_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow("Interrupted by SIGTERM")
      // The abort must short-circuit; only the first attempt ran.
      expect(connectCalls).toBe(1)
    })

    it("aborts an in-flight reconnect attempt without retrying", async () => {
      const abortController = new AbortController()
      const abortError = new Error("Interrupted by SIGINT")
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = makeSshInstance({ maxReconnectAttempts: 3, reconnectTimeout: 300_000 })
      await ssh.connect({ abortSignal: abortController.signal })

      vi.mocked(connectTransport).mockImplementationOnce(
        async ({ signal: abortSignal }) =>
          new Promise<void>((_resolve, reject) => {
            abortSignal?.addEventListener(
              "abort",
              () => {
                reject(abortError)
              },
              { once: true }
            )
          })
      )

      const reconnectPromise = ssh.reconnect()
      reconnectPromise.catch(() => {
        /* handled below */
      })
      await vi.waitFor(() => {
        expect(connectTransport).toHaveBeenCalledTimes(2)
      })

      abortController.abort(abortError)

      await expect(reconnectPromise).rejects.toThrow("Interrupted by SIGINT")
      expect(connectTransport).toHaveBeenCalledTimes(2)
    })

    it("pins host key on initial connection", async () => {
      const hostKey = Buffer.from("new-host-key")

      vi.mocked(connectTransport).mockImplementation(async (parameters) => {
        await Promise.resolve()
        await parameters.verifyHostKey(hostKey)
      })

      const ssh = makeSshInstance()

      await ssh.connect()

      expect((ssh as any).pinnedHostKey).toStrictEqual(hostKey)
    })

    it("creates one transport attempt per port after connection failures (R-0000039 regression)", async () => {
      // R-0000039 / R-0000198: a rejected connect attempt owns its cleanup.
      // The policy must create one transport per port and must not close an
      // already-released failed connection. Raw listener and socket cleanup
      // is covered by the adapter tests in transportNative.test.ts.
      vi.useFakeTimers()
      vi.mocked(connectTransport).mockImplementation(async () => {
        // The fake destroys its connection on rejection, matching the adapter's
        // cleanup ownership; the policy only proceeds to the next port.
        await Promise.resolve()
        throw new Error("Connection refused")
      })
      vi.mocked(closeTransport).mockClear()

      const ssh = makeSshInstance({
        maxReconnectAttempts: 2,
        ports: [22, 2222, 2200],
        reconnectTimeout: 300_000,
      })

      const reconnectPromise = ssh.reconnect()
      reconnectPromise.catch(() => {
        /* handled below */
      })

      for (let elapsed = 0; elapsed < 30_000; elapsed += 1000) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(1000)
      }

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after 2 attempts/v
      )
      // 2 attempts * 3 ports each = 6 independent transport attempts.
      // Each rejected fake destroys itself once; the policy never closes it.
      expect(connectTransport).toHaveBeenCalledTimes(6)
      expect(attempts.slice(-6).map((attempt) => attempt.connect.mock.calls.length)).toStrictEqual([
        1, 1, 1, 1, 1, 1,
      ])
      expect(closeTransport).not.toHaveBeenCalled()
      expect(attempts.slice(-6).map((attempt) => attempt.destroy.mock.calls.length)).toStrictEqual([
        1, 1, 1, 1, 1, 1,
      ])
    })

    it("backoff sleep does not exceed remaining time before deadline — R-004 regression", async () => {
      // Regression: without the fix, the last backoff sleep could be up to
      // RECONNECT_MAX_DELAY (30 000 ms) even when only a few milliseconds remain
      // before the deadline.  With the fix, the delay is capped to
      // `Math.max(0, deadline - Date.now())`, so the reconnect() promise must
      // reject very close to the reconnectTimeout, not at reconnectTimeout + 30 000.
      vi.useFakeTimers()

      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const reconnectTimeout = 3000
      const ssh = makeSshInstance({ reconnectTimeout })

      const reconnectPromise = ssh.reconnect()

      // Register rejection handler early to prevent unhandled rejection warnings
      reconnectPromise.catch(() => {
        /* handled below */
      })

      // Advance time in 500 ms increments up to reconnectTimeout + a small
      // overhead (1 000 ms) that covers the cost of the connect() calls
      // themselves.  Without the fix this would need ~33 000 ms to settle.
      const tolerance = 1000
      for (let elapsed = 0; elapsed <= reconnectTimeout + tolerance; elapsed += 500) {
        // eslint-disable-next-line no-await-in-loop
        await vi.advanceTimersByTimeAsync(500)
      }

      // The promise must already be settled (rejected) within the deadline + tolerance
      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after \d+ attempts \(timeout: 3000ms\)/v
      )
    })

    it("passes the remaining reconnect deadline to each port attempt", async () => {
      vi.useFakeTimers()

      vi.mocked(connectTransport)
        .mockImplementationOnce(async () => {
          await vi.advanceTimersByTimeAsync(1500)
          throw new Error("Connection timeout on port 22")
        })
        .mockRejectedValue(new Error("Connection timeout on port 2222"))

      const ssh = makeSshInstance({
        maxReconnectAttempts: 1,
        ports: [22, 2222],
        reconnectTimeout: 2500,
      })

      const reconnectPromise = ssh.reconnect()
      reconnectPromise.catch(() => {
        /* handled below */
      })

      await vi.waitFor(() => {
        expect(connectTransport).toHaveBeenCalledTimes(2)
      })
      await vi.advanceTimersByTimeAsync(1000)

      await expect(reconnectPromise).rejects.toThrow(
        /Failed to reconnect to 1\.2\.3\.4 after 1 attempts \(timeout: 2500ms\)/v
      )
      const firstAttempt = vi.mocked(connectTransport).mock.calls[0][0]
      const secondAttempt = vi.mocked(connectTransport).mock.calls[1][0]
      const firstReadyTimeout = firstAttempt.readyTimeout
      expect(firstReadyTimeout).toBeGreaterThan(0)
      expect(firstReadyTimeout).toBeLessThanOrEqual(2500)
      expect(secondAttempt.readyTimeout).toBe(firstReadyTimeout - 1500)
    })
  })

  // -------------------------------------------------------------------------
  // connect — SSH agent auth
  // -------------------------------------------------------------------------

  describe("connect (agent auth)", () => {
    const AGENT_SOCKET = "/run/user/1000/ssh-agent.sock"
    let originalSshAuthSock: string | undefined

    beforeEach(() => {
      originalSshAuthSock = process.env.SSH_AUTH_SOCK
      delete process.env.SSH_AUTH_SOCK
    })

    afterEach(() => {
      if (originalSshAuthSock === undefined) {
        delete process.env.SSH_AUTH_SOCK
        return
      }

      process.env.SSH_AUTH_SOCK = originalSshAuthSock
    })

    it("connects via SSH agent when privateKey is omitted and SSH_AUTH_SOCK is set", async () => {
      vi.mocked(connectTransport).mockResolvedValueOnce()
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent()
      await ssh.connect()

      expect(connectTransport).toHaveBeenCalledOnce()
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.agent).toBe(AGENT_SOCKET)
      expect(callArgs.privateKey).toBeUndefined()
    })

    it("throws when privateKey is omitted and SSH_AUTH_SOCK is not set", async () => {
      // SSH_AUTH_SOCK is absent because this block clears it in beforeEach.
      const ssh = makeSshInstanceWithAgent()

      await expect(ssh.connect()).rejects.toThrow(
        "No privateKey configured and SSH_AUTH_SOCK is not set"
      )
      expect(connectTransport).not.toHaveBeenCalled()
    })

    it("falls back directly to interactive password auth when privateKey is omitted, SSH_AUTH_SOCK is not set and passwordFallback is enabled", async () => {
      vi.mocked(connectTransport).mockResolvedValueOnce()
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()

      expect(promptTerminal).toHaveBeenCalledOnce()
      expect(connectTransport).toHaveBeenCalledOnce()
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.agent).toBeUndefined()
      expect(callArgs.password).toBe("secret-password")
      expect(callArgs.privateKey).toBeUndefined()
      expect(ssh.getConnectionInfo().authMethod).toBe("password")
      expect(ssh.getConnectionInfo().agentSocket).toBeUndefined()
    })

    it("registers the interactive ssh login password in the secret sink during connect (R-0000095 regression)", async () => {
      // Regression: tryPasswordFallback called tryConnectOnPorts(undefined,
      // password, agent) without registering the prompt response in the
      // process-wide secret sink. A connect-time error message that included
      // the credential (e.g. ssh2 protocol traces) would surface the password
      // verbatim through `printCommandFailure`. The fix wraps the connect
      // attempt in `withRegisteredSecrets([password], ...)` so the redaction
      // pipeline sees the password while the connect runs.
      const { getRegisteredSecrets } = await import("../src/secretSink.js")
      const password = "leak-prone-password"
      vi.mocked(promptTerminal).mockResolvedValueOnce(password)

      let registeredDuringConnect: string[] = []
      vi.mocked(connectTransport).mockImplementationOnce(async () => {
        // Snapshot the sink while the connect attempt is in flight.
        await Promise.resolve()
        registeredDuringConnect = getRegisteredSecrets()
      })

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()

      // While the connect was running, the sink contained the prompt response.
      expect(registeredDuringConnect).toContain(password)
      // After the connect resolves, the registration must be released so the
      // sink does not grow unboundedly across long-running CLI sessions.
      expect(getRegisteredSecrets()).not.toContain(password)
    })

    it("releases the secret-sink registration when connect fails (R-0000095 regression)", async () => {
      // Failure path: even when tryConnectOnPorts rejects, the password must
      // not stay in the sink — `withRegisteredSecrets` always releases.
      const { getRegisteredSecrets } = await import("../src/secretSink.js")
      const password = "leak-prone-password-2"
      vi.mocked(promptTerminal).mockResolvedValueOnce(password)
      vi.mocked(connectTransport).mockRejectedValueOnce(new Error("Connection refused"))

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await expect(ssh.connect()).rejects.toThrow(/password authentication failed/v)
      expect(getRegisteredSecrets()).not.toContain(password)
    })

    it("throws a clear error when SSH_AUTH_SOCK is unset, passwordFallback is enabled and password auth fails", async () => {
      // Regression: previously the error said "Failed to connect to … on
      // ports …", which mis-attributed the cause to the agent connect loop —
      // however no agent connect was attempted. With the fix, the error names
      // both root causes (no agent + failed password auth).
      vi.mocked(promptTerminal).mockResolvedValueOnce("wrong-password")
      vi.mocked(connectTransport).mockRejectedValue(new Error("All-Auth Failed"))

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await expect(ssh.connect()).rejects.toThrow(
        /No SSH agent \(SSH_AUTH_SOCK is not set\) and password authentication failed/v
      )
    })

    it("throws when SSH_AUTH_SOCK is set to an empty string", async () => {
      process.env.SSH_AUTH_SOCK = ""

      const ssh = makeSshInstanceWithAgent()

      await expect(ssh.connect()).rejects.toThrow(
        "No privateKey configured and SSH_AUTH_SOCK is not set"
      )
      expect(connectTransport).not.toHaveBeenCalled()
    })

    it("falls back directly to interactive password auth when SSH_AUTH_SOCK is empty and passwordFallback is enabled", async () => {
      process.env.SSH_AUTH_SOCK = ""
      vi.mocked(connectTransport).mockResolvedValueOnce()
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()

      expect(promptTerminal).toHaveBeenCalledOnce()
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.agent).toBeUndefined()
      expect(callArgs.password).toBe("secret-password")
    })

    it("throws when SSH_AUTH_SOCK points to a non-existent path", async () => {
      vi.mocked(stat).mockRejectedValueOnce(new Error("ENOENT"))
      process.env.SSH_AUTH_SOCK = "/no/such/socket"

      const ssh = makeSshInstanceWithAgent()

      await expect(ssh.connect()).rejects.toThrow(
        "SSH_AUTH_SOCK points to non-existent path: /no/such/socket"
      )
      expect(connectTransport).not.toHaveBeenCalled()
    })

    it("falls back to interactive password auth when SSH_AUTH_SOCK points to a non-existent path and passwordFallback is enabled", async () => {
      vi.mocked(stat).mockRejectedValueOnce(new Error("ENOENT"))
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")
      vi.mocked(connectTransport).mockResolvedValueOnce()
      process.env.SSH_AUTH_SOCK = "/no/such/socket"

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()

      expect(promptTerminal).toHaveBeenCalledOnce()
      expect(connectTransport).toHaveBeenCalledOnce()
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.agent).toBeUndefined()
      expect(callArgs.password).toBe("secret-password")
      expect(callArgs.privateKey).toBeUndefined()
      expect(ssh.getConnectionInfo().authMethod).toBe("password")
      expect(ssh.getConnectionInfo().agentSocket).toBeUndefined()
    })

    it("throws when SSH_AUTH_SOCK is set but all port connections fail", async () => {
      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ ports: [22, 2222] })

      await expect(ssh.connect()).rejects.toThrow(
        /Could not connect to 1\.2\.3\.4 via SSH agent on ports 22, 2222/v
      )
      // Must have tried each configured port
      expect(connectTransport).toHaveBeenCalledTimes(2)
    })

    it("passes agentForward: true to connectTransport when configured", async () => {
      vi.mocked(connectTransport).mockResolvedValueOnce()
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ agentForward: true })
      await ssh.connect()

      const [callArgsForward] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgsForward.agentForward).toBe(true)
    })

    it("passes agentForward: undefined to connectTransport on key-auth path (backwards compatibility)", async () => {
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = makeSshInstance()
      await ssh.connect()

      const [callArgsKeyAuth] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgsKeyAuth.agentForward).toBeUndefined()
    })

    it("connects on second attempt when agent-only fails and passwordFallback is true", async () => {
      // Arrange: first call (agent-only) rejects, second call (password-only) resolves
      vi.mocked(connectTransport)
        .mockRejectedValueOnce(new Error("Agent auth failed"))
        .mockResolvedValueOnce()
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      // Act
      await ssh.connect()

      // Assert: connectTransport called twice — once without password, once with
      expect(connectTransport).toHaveBeenCalledTimes(2)
      const [, secondCallArgs] = vi.mocked(connectTransport).mock.calls as [
        Parameters<typeof connectTransport>,
        Parameters<typeof connectTransport>,
      ]
      expect(secondCallArgs[0].password).toBe("secret-password")
      expect(secondCallArgs[0].agent).toBeUndefined()
      expect(promptTerminal).toHaveBeenCalledOnce()
    })

    it("does not expose agentSocket after agent failure and password fallback", async () => {
      vi.mocked(connectTransport)
        .mockRejectedValueOnce(new Error("Agent auth failed"))
        .mockResolvedValueOnce()
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()

      expect(ssh.getConnectionInfo()).toMatchObject({
        host: "1.2.3.4",
        port: 22,
        user: "root",
      })
      expect(ssh.getConnectionInfo().agentSocket).toBeUndefined()
      expect(ssh.getConnectionInfo().privateKeyPath).toBeUndefined()
    })

    it("returns a failed result with a clear error in rsync after agent failure and password fallback", async () => {
      vi.mocked(connectTransport)
        .mockRejectedValueOnce(new Error("Agent auth failed"))
        .mockResolvedValueOnce()
      vi.mocked(promptTerminal).mockResolvedValueOnce("secret-password")
      mockExecFile.mockImplementation((...callArguments: unknown[]) => {
        const callback = callArguments.at(-1) as (
          error: null,
          stdout: string,
          stderr: string
        ) => void
        callback(null, "", "")
        return undefined as never
      })
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      await ssh.connect()
      const result = await rsync
        .sync({ dest: "/remote/dest", src: "/local/src" })
        .apply(ssh, emptyEnv)

      expect(result.status).toBe("failed")
      expect(String(result.error)).toContain(
        "[rsync.sync] apply requires agent or private-key SSH authentication; password fallback sessions are not supported"
      )
      expect(mockExecFile).not.toHaveBeenCalled()
    })

    it("throws when agent-only fails and passwordFallback second attempt also fails", async () => {
      // Arrange: both attempts fail
      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))
      vi.mocked(promptTerminal).mockResolvedValueOnce("wrong-password")
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ passwordFallback: true })

      // Act & Assert
      await expect(ssh.connect()).rejects.toThrow(
        /Could not connect to 1\.2\.3\.4 via SSH agent on ports 22/v
      )
      // Prompt must have been shown once (fallback was attempted)
      expect(promptTerminal).toHaveBeenCalledOnce()
      // Both agent-only and password-only attempts must have been made
      expect(connectTransport).toHaveBeenCalledTimes(2)
    })

    it("throws immediately without prompting when agent-only fails and passwordFallback is disabled", async () => {
      // Arrange: agent-only attempt fails, passwordFallback not set
      vi.mocked(connectTransport).mockRejectedValueOnce(new Error("Permission denied"))
      process.env.SSH_AUTH_SOCK = AGENT_SOCKET

      const ssh = makeSshInstanceWithAgent({ passwordFallback: false })

      // Act & Assert
      await expect(ssh.connect()).rejects.toThrow(
        /Could not connect to 1\.2\.3\.4 via SSH agent on ports 22/v
      )
      // No prompt must have been shown
      expect(promptTerminal).not.toHaveBeenCalled()
      // Only one attempt (no fallback)
      expect(connectTransport).toHaveBeenCalledTimes(1)
    })
  })

  describe("native authentication policy (#257)", () => {
    it("replaces complete handshake evidence on reconnect and preserves it after a rejected attempt", async () => {
      const algorithm = Buffer.from("ssh-ed25519")
      const length = Buffer.alloc(4)
      length.writeUInt32BE(algorithm.length)
      const leaf = Buffer.concat([length, algorithm, Buffer.from("certified-leaf")])
      const publicKey = `ssh-ed25519 ${leaf.toString("base64")}`
      const first = {
        authorityPublicKey: "ssh-rsa first-authority",
        explicitPins: false,
        host: "1.2.3.4",
        kind: "certificate" as const,
        port: 22,
        publicKey,
        revocations: [],
      }
      const second = {
        ...first,
        authorityPublicKey: "ssh-ed25519 second-authority",
        explicitPins: true,
        revocations: ["ssh-rsa revoked-alternative"],
      }
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier)
        .mockResolvedValueOnce({
          evidence: () => first,
          hostCertificates: true,
          hostVerifier: () => true,
        })
        .mockResolvedValueOnce({
          evidence: () => second,
          hostCertificates: true,
          hostVerifier: () => true,
        })
      connectTransport.mockImplementation(async (options) => {
        await options.verifyHostKey(leaf)
      })
      const ssh = makeSshInstance({ ports: [22, 2222] })
      await ssh.connect()
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(first)
      await ssh.reconnect()
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(second)
      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(publicKey)
      const rejected = new HostKeyVerificationError("certificate rejected")
      vi.mocked(buildHostVerifier).mockResolvedValue({
        evidence: () => first,
        hostVerifier() {
          throw rejected
        },
      })
      connectTransport.mockClear()
      await expect(ssh.reconnect()).rejects.toBe(rejected)
      expect(connectTransport).toHaveBeenCalledOnce()
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(second)
      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(publicKey)
    })

    it("commits a rotated CA leaf only after authentication and preserves it after rejection", async () => {
      const algorithm = Buffer.from("ssh-ed25519")
      const length = Buffer.alloc(4)
      length.writeUInt32BE(algorithm.length)
      const leaf = (value: string): Buffer => Buffer.concat([length, algorithm, Buffer.from(value)])
      const initialLeaf = leaf("initial")
      const rotatedLeaf = leaf("rotated")
      const rejectedLeaf = leaf("rejected")
      const publicKey = (key: Buffer): string => `${algorithm.toString()} ${key.toString("base64")}`
      const evidence = (key: Buffer) => ({
        authorityPublicKey: "ssh-ed25519 authority",
        explicitPins: false,
        host: "1.2.3.4",
        kind: "certificate" as const,
        port: 22,
        publicKey: publicKey(key),
        revocations: [],
      })
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier).mockImplementation(async () => {
        let accepted: ReturnType<typeof evidence> | undefined
        await Promise.resolve()
        return {
          evidence: () => accepted,
          hostCertificates: true,
          hostVerifier(key) {
            accepted = evidence(key)
            return true
          },
        }
      })
      connectTransport.mockImplementation(async (options) => {
        await options.verifyHostKey(initialLeaf)
      })
      const ssh = makeSshInstance({ ports: [22] })
      await ssh.connect()
      connectTransport.mockImplementation(async (options) => {
        await options.verifyHostKey(rotatedLeaf)
        throw new HostKeyVerificationError("authentication failed after verification")
      })
      await expect(ssh.reconnect()).rejects.toThrow("authentication failed after verification")
      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(publicKey(initialLeaf))
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(evidence(initialLeaf))
      connectTransport.mockImplementation(async (options) => {
        await options.verifyHostKey(rotatedLeaf)
      })
      await ssh.reconnect()
      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(publicKey(rotatedLeaf))
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(evidence(rotatedLeaf))
      vi.mocked(buildHostVerifier).mockResolvedValue({
        hostVerifier() {
          throw new HostKeyVerificationError("certificate rejected")
        },
      })
      connectTransport.mockImplementation(async (options) => {
        await options.verifyHostKey(rejectedLeaf)
      })
      await expect(ssh.reconnect()).rejects.toThrow("certificate rejected")
      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(publicKey(rotatedLeaf))
      expect(ssh.getConnectionInfo().hostVerificationEvidence).toStrictEqual(evidence(rotatedLeaf))
    })

    it.each([
      "certificate-invalid",
      "certificate-key-mismatch",
      "certificate-expired",
      "certificate-not-yet-valid",
    ])("stops ports and reconnect retries for local %s", async (detail) => {
      const failure = new TransportError(
        "AUTH_FAILED",
        Object.assign(new Error("Certificate rejected [AUTH_FAILED]"), { detail })
      )
      connectTransport.mockRejectedValue(failure)
      const ssh = new SshConnectionImpl("1.2.3.4", {
        certificate: "~/.ssh/id-cert.pub",
        ports: [22, 2222],
        privateKey: "/dev/null",
        user: "root",
      })
      await expect(ssh.connect()).rejects.toBe(failure)
      expect(connectTransport).toHaveBeenCalledOnce()
      connectTransport.mockClear()
      await expect(ssh.reconnect()).rejects.toBe(failure)
      expect(connectTransport).toHaveBeenCalledOnce()
      expect(promptTerminal).not.toHaveBeenCalled()
      expect(ssh.getConnectionInfo().certificatePath).toBeUndefined()
    })

    it("continues through ports on ordinary server authentication rejection", async () => {
      connectTransport
        .mockRejectedValueOnce(
          new TransportError("AUTH_FAILED", new Error("Authentication rejected [AUTH_FAILED]"))
        )
        .mockResolvedValueOnce()
      await makeSshInstance({ ports: [22, 2222] }).connect()
      expect(connectTransport).toHaveBeenCalledTimes(2)
    })

    it("reloads renewed certificates on reconnect and exposes only successful file metadata", async () => {
      const buffers = ["key1", "cert1", "key2", "cert2"].map((value) => Buffer.from(value))
      for (const buffer of buffers) vi.mocked(readFile).mockResolvedValueOnce(buffer)
      const seen: string[] = []
      connectTransport.mockImplementation(async (options) => {
        await Promise.resolve()
        seen.push(String(options.certificate))
      })
      const ssh = new SshConnectionImpl("1.2.3.4", {
        certificate: "~/.ssh/cert directory/id-cert.pub",
        ports: [22],
        privateKey: "~/.ssh/id",
        user: "root",
      })
      expect(ssh.getConnectionInfo().certificatePath).toBeUndefined()
      await ssh.connect()
      expect(ssh.getConnectionInfo().certificatePath).toBe(
        join(homedir(), ".ssh/cert directory/id-cert.pub")
      )
      await ssh.reconnect()
      expect(seen).toStrictEqual(["cert1", "cert2"])
      expect(readFile).toHaveBeenNthCalledWith(
        2,
        join(homedir(), ".ssh/cert directory/id-cert.pub")
      )
      expect(readFile).toHaveBeenNthCalledWith(
        4,
        join(homedir(), ".ssh/cert directory/id-cert.pub")
      )
      for (const buffer of buffers) expect(buffer).toStrictEqual(Buffer.alloc(buffer.length))
      ssh.disconnect()
      expect(ssh.getConnectionInfo().certificatePath).toBeUndefined()
    })

    it("does not silently reuse the previous certificate after it expires on reconnect", async () => {
      vi.mocked(readFile).mockImplementation(async () => {
        await Promise.resolve()
        return Buffer.from("file material")
      })
      const failure = new TransportError(
        "AUTH_FAILED",
        Object.assign(new Error("Certificate expired"), { detail: "certificate-expired" })
      )
      connectTransport.mockResolvedValueOnce().mockRejectedValue(failure)
      const ssh = new SshConnectionImpl("1.2.3.4", {
        certificate: "/certificate",
        ports: [22, 2222],
        privateKey: "/key",
        user: "root",
      })
      await ssh.connect()
      await expect(ssh.reconnect()).rejects.toBe(failure)
      expect(connectTransport).toHaveBeenCalledTimes(2)
      expect(readFile).toHaveBeenCalledTimes(4)
      expect(ssh.getConnectionInfo().certificatePath).toBeUndefined()
    })

    it("scrubs key and certificate after all ports fail", async () => {
      const key = Buffer.from("private key")
      const certificate = Buffer.from("certificate")
      vi.mocked(readFile).mockResolvedValueOnce(key).mockResolvedValueOnce(certificate)
      connectTransport.mockImplementation(async (options) => {
        await Promise.resolve()
        expect(options.privateKey).toBe(key)
        expect(options.certificate?.toString()).toBe("certificate")
        throw new TransportError("CONNECT_FAILED", new Error("Connection refused"))
      })
      const ssh = new SshConnectionImpl("1.2.3.4", {
        certificate: "/cert",
        ports: [22, 2222],
        privateKey: "/key",
        user: "root",
      })
      await expect(ssh.connect()).rejects.toThrow("Connection refused")
      expect(connectTransport).toHaveBeenCalledTimes(2)
      expect(key).toStrictEqual(Buffer.alloc(key.length))
      expect(certificate).toStrictEqual(Buffer.alloc(certificate.length))
    })

    it("scrubs the private key when loading the certificate fails", async () => {
      const key = Buffer.from("private key")
      vi.mocked(readFile).mockResolvedValueOnce(key).mockRejectedValueOnce(new Error("ENOENT"))
      const ssh = new SshConnectionImpl("1.2.3.4", {
        certificate: "/cert",
        ports: [22],
        privateKey: "/key",
        user: "root",
      })
      await expect(ssh.connect()).rejects.toThrow("ENOENT")
      expect(key).toStrictEqual(Buffer.alloc(key.length))
      expect(connectTransport).not.toHaveBeenCalled()
    })

    it("does not prompt after a configured private key is rejected", async () => {
      connectTransport.mockRejectedValue(
        new TransportError("AUTH_FAILED", new Error("Key rejected [AUTH_FAILED]"))
      )
      const ssh = makeSshInstance({ passwordFallback: true })
      await expect(ssh.connect()).rejects.toThrow("Key rejected [AUTH_FAILED]")
      expect(promptTerminal).not.toHaveBeenCalled()
      expect(connectTransport).toHaveBeenCalledOnce()
    })

    it.each(["ENCRYPTED_KEY", "KEY_DECRYPT_FAILED", "UNSUPPORTED_KEY"] as const)(
      "stops immediately for %s, including reconnect",
      async (code) => {
        const failure = new TransportError(code, new Error(`Cannot read key [${code}]`))
        connectTransport.mockRejectedValue(failure)
        const ssh = makeSshInstance({ ports: [22, 2222] })
        await expect(ssh.connect()).rejects.toBe(failure)
        expect(connectTransport).toHaveBeenCalledOnce()
        connectTransport.mockClear()
        await expect(ssh.reconnect()).rejects.toBe(failure)
        expect(connectTransport).toHaveBeenCalledOnce()
        expect(promptTerminal).not.toHaveBeenCalled()
      }
    )

    it("keeps the original key readable through all ports and scrubs it after success", async () => {
      const original = Buffer.from("private-key-material")
      vi.mocked(readFile).mockResolvedValueOnce(original)
      connectTransport
        .mockImplementationOnce(async (options) => {
          expect(options.privateKey).toStrictEqual(Buffer.from("private-key-material"))
          await Promise.resolve()
          throw new TransportError(
            "CONNECT_FAILED",
            new Error("Connection refused [CONNECT_FAILED]")
          )
        })
        .mockImplementationOnce(async (options) => {
          expect(options.privateKey).toStrictEqual(Buffer.from("private-key-material"))
          await Promise.resolve()
        })
      await makeSshInstance({ ports: [22, 2222] }).connect()
      expect(original).toStrictEqual(Buffer.alloc(original.length))
    })

    it.each([undefined, "", "/missing/agent.sock"])(
      "rejects forwarding without a usable agent (%s) before ports or prompt",
      async (socket) => {
        vi.stubEnv("SSH_AUTH_SOCK", socket)
        vi.mocked(stat).mockRejectedValueOnce(new Error("ENOENT"))
        try {
          await expect(
            makeSshInstanceWithAgent({ agentForward: true, passwordFallback: true }).connect()
          ).rejects.toThrow("agentForward requires authentication through an SSH agent")
          expect(connectTransport).not.toHaveBeenCalled()
          expect(promptTerminal).not.toHaveBeenCalled()
        } finally {
          vi.unstubAllEnvs()
        }
      }
    )

    it("rejects forwarding before prompting after a failed agent login", async () => {
      vi.stubEnv("SSH_AUTH_SOCK", "/working/agent.sock")
      connectTransport.mockRejectedValueOnce(
        new TransportError("AUTH_FAILED", new Error("Agent rejected [AUTH_FAILED]"))
      )
      try {
        await expect(
          makeSshInstanceWithAgent({ agentForward: true, passwordFallback: true }).connect()
        ).rejects.toThrow("agentForward requires authentication through an SSH agent")
        expect(connectTransport).toHaveBeenCalledOnce()
        expect(promptTerminal).not.toHaveBeenCalled()
      } finally {
        vi.unstubAllEnvs()
      }
    })

    it.each([
      {
        create: () => makeSshInstance({ ports: [22, 2222] }),
        method: "key",
        prefix: "Failed to connect to 1.2.3.4 on ports: 22, 2222",
        socket: undefined,
      },
      {
        create: () => makeSshInstanceWithAgent({ ports: [22, 2222] }),
        method: "agent",
        prefix: "Could not connect to 1.2.3.4 via SSH agent on ports 22, 2222",
        socket: "/working/agent.sock",
      },
      {
        create: () => makeSshInstanceWithAgent({ passwordFallback: true, ports: [22, 2222] }),
        method: "password",
        prefix:
          "No SSH agent (SSH_AUTH_SOCK is not set) and password authentication failed for root@1.2.3.4",
        socket: undefined,
      },
    ])(
      "preserves the failure prefix and last port cause for $method authentication",
      async ({ create, prefix, socket }) => {
        const first = new Error("First port refused [CONNECT_FAILED]")
        const last = new Error("Last port timed out [TIMEOUT]")
        connectTransport
          .mockRejectedValueOnce(new TransportError("CONNECT_FAILED", first))
          .mockRejectedValueOnce(new TransportError("TIMEOUT", last))
        vi.mocked(promptTerminal).mockResolvedValueOnce("login-password")
        vi.stubEnv("SSH_AUTH_SOCK", socket)
        try {
          const ssh = create()
          const error = await expectRejectedError(ssh.connect())
          expect(error.message).toBe(
            `${prefix}; last error on port 2222: Last port timed out [TIMEOUT]`
          )
          expect(error.cause).toBe(last)
        } finally {
          vi.unstubAllEnvs()
        }
      }
    )
  })

  // -------------------------------------------------------------------------
  // connect — private key auth and memory sanitization
  // -------------------------------------------------------------------------

  describe("connect (private key auth)", () => {
    it("reads the private key as a Buffer (no utf8 encoding)", async () => {
      // Arrange: readFile mock returns a Buffer to simulate binary-safe read
      const fakeKeyBuffer = Buffer.from("fake-pem-key-content")
      vi.mocked(readFile).mockResolvedValueOnce(fakeKeyBuffer)
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = makeSshInstance()

      // Act
      await ssh.connect()

      // Assert: readFile was called with just the path — no "utf8" encoding option
      expect(readFile).toHaveBeenCalledOnce()
      const [calledPath, calledOptions] = vi.mocked(readFile).mock.calls[0] as [string, unknown]
      expect(calledPath).toBe("/dev/null")
      // Must NOT pass an encoding so the result is a Buffer, not a string
      expect(calledOptions).toBeUndefined()
    })

    // R-0000521: native transport copies each key before connecting, so the
    // original can be scrubbed after success as well as after failure.
    it("zeroes the private key Buffer after a successful connection", async () => {
      // Arrange
      const fakeKeyBuffer = Buffer.from("sensitive-private-key")
      vi.mocked(readFile).mockResolvedValueOnce(fakeKeyBuffer)
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = makeSshInstance()

      // Act
      await ssh.connect()

      expect(fakeKeyBuffer.every((byte) => byte === 0)).toBe(true)
    })

    it("zeroes the private key Buffer even when the connection fails (finally-block on error)", async () => {
      // Arrange
      const fakeKeyBuffer = Buffer.from("sensitive-private-key")
      vi.mocked(readFile).mockResolvedValueOnce(fakeKeyBuffer)
      // All ports fail — tryConnectOnPorts returns false, connect() throws
      vi.mocked(connectTransport).mockRejectedValue(new Error("Connection refused"))

      const ssh = makeSshInstance({ ports: [22] })

      // Act: expect the connect to fail
      await expect(ssh.connect()).rejects.toThrow(/Failed to connect/v)

      // Assert: buffer must still be zeroed despite the error
      expect(fakeKeyBuffer.every((byte) => byte === 0)).toBe(true)
    })

    it("passes the Buffer directly to connectTransport as privateKey", async () => {
      // Arrange
      const fakeKeyBuffer = Buffer.from("my-rsa-key")
      vi.mocked(readFile).mockResolvedValueOnce(fakeKeyBuffer)
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = makeSshInstance()

      // Act
      await ssh.connect()

      // Assert: the Buffer was forwarded unchanged to connectTransport
      expect(connectTransport).toHaveBeenCalledOnce()
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.privateKey).toBe(fakeKeyBuffer)
      expect(Buffer.isBuffer(callArgs.privateKey)).toBe(true)
    })

    it("aborts an in-flight initial connect and does not try the next port", async () => {
      const abortController = new AbortController()
      const abortError = new Error("Interrupted by SIGINT")
      vi.mocked(connectTransport).mockImplementationOnce(
        async ({ signal: abortSignal }) =>
          new Promise<void>((_resolve, reject) => {
            abortSignal?.addEventListener(
              "abort",
              () => {
                reject(abortError)
              },
              { once: true }
            )
          })
      )

      const ssh = makeSshInstance({ ports: [22, 2222] })
      const connectPromise = ssh.connect({ abortSignal: abortController.signal })
      connectPromise.catch(() => {
        /* handled below */
      })
      await vi.waitFor(() => {
        expect(connectTransport).toHaveBeenCalledOnce()
      })

      // R-0000669: performConnectAttemptOnPort now combines the prompt-level
      // abort signal with the connection-level abort signal, so the value
      // passed to connectTransport is a composite. Verify the composite signal
      // honors the caller-provided abort source instead of asserting identity.
      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      expect(callArgs.signal).toBeInstanceOf(AbortSignal)
      expect(callArgs.signal?.aborted).toBe(false)

      abortController.abort(abortError)

      await expect(connectPromise).rejects.toThrow("Interrupted by SIGINT")
      expect(connectTransport).toHaveBeenCalledOnce()
    })

    it("aborts an in-flight initial connect when disconnect() is called (R-0000669)", async () => {
      // R-0000669: every attempt subscribes to the connection-level abort
      // signal. Reject from any call that observes the abort so the test
      // covers the multi-port loop as well as the first attempt.
      vi.mocked(connectTransport).mockImplementation(
        async ({ signal: abortSignal }) =>
          new Promise<void>((_resolve, reject) => {
            abortSignal?.addEventListener(
              "abort",
              () => {
                reject(new Error("SSH connect aborted"))
              },
              { once: true }
            )
          })
      )

      const ssh = makeSshInstance({ ports: [22] })
      const connectPromise = ssh.connect()
      connectPromise.catch(() => {
        /* handled below */
      })
      await vi.waitFor(() => {
        expect(connectTransport).toHaveBeenCalledOnce()
      })

      // Programmatic disconnect without first aborting any prompt-level
      // signal must still cancel the in-flight connect via the
      // connection-level abort controller. The composite signal observed by
      // connectTransport must fire so the connect attempt rejects instead of
      // running with the now-orphaned client reference.
      ssh.disconnect()

      // The connect-loop wraps the per-port rejection into a generic
      // "Failed to connect" error after every port has failed; the important
      // observable behavior is that the in-flight attempt was settled (and
      // the mock recorded only one attempt).
      await expect(connectPromise).rejects.toThrow(/Failed to connect|SSH connect aborted/v)
      expect(connectTransport).toHaveBeenCalledOnce()
    })

    it("expands ~/ privateKey paths for connect() and getConnectionInfo()", async () => {
      const expandedPrivateKeyPath = join(homedir(), ".ssh", "id_ed25519")
      vi.mocked(connectTransport).mockResolvedValueOnce()

      const ssh = new SshConnectionImpl("1.2.3.4", {
        ports: [22],
        privateKey: "~/.ssh/id_ed25519",
        user: "root",
      })

      await ssh.connect()

      expect(readFile).toHaveBeenCalledWith(expandedPrivateKeyPath)
      expect(ssh.getConnectionInfo()).toMatchObject({
        host: "1.2.3.4",
        port: 22,
        privateKeyPath: expandedPrivateKeyPath,
        user: "root",
      })
    })
  })

  // -------------------------------------------------------------------------
  // exec
  // -------------------------------------------------------------------------

  describe("exec", () => {
    it("rejects redaction-placeholder secrets before starting a remote command", async () => {
      const execSpy = vi.fn()
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await expect(
        ssh.exec("echo should-not-run", { secrets: ["bad[REDACTED]secret"] })
      ).rejects.toThrow(/redaction placeholder/v)

      expect(execSpy).not.toHaveBeenCalled()
    })

    it("rejects with timeout error when stream never closes", async () => {
      vi.useFakeTimers()

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Stream never emits 'close' — simulates a hanging command
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      const execPromise = ssh.exec("sleep infinity", { timeout: 5000 })

      // Register rejection handler before advancing timers to prevent unhandled rejection
      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      await vi.advanceTimersByTimeAsync(5001)

      await expect(execPromise).rejects.toThrow(/Command timed out after 5000ms/v)
    })

    it("closes the late ssh2 stream when client.exec callback fires after timeout (R-0000025 regression)", async () => {
      // Regression: the timer can fire before client.exec invokes its callback. When
      // the stream eventually arrives, the wrapped resolve/reject are no-ops, but
      // collectStreamOutput would still attach listeners — leaving the stream open
      // and accumulating data in the ssh2 client. The fix closes the late stream
      // immediately and skips listener registration.
      vi.useFakeTimers()

      let pendingCallback: ChannelDelivery | undefined
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        // Capture the callback so the test can invoke it manually after the timeout fires
        pendingCallback = callback
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      const collectMock = vi.mocked(collectStreamOutput)
      collectMock.mockClear()

      const execPromise = ssh.exec("sleep infinity", { timeout: 5000 })
      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      // Fire the timeout before ssh2 has invoked its exec callback
      await vi.advanceTimersByTimeAsync(5001)

      await expect(execPromise).rejects.toThrow(/Command timed out after 5000ms/v)

      // Now the ssh2 client finally hands us a stream — it must be closed
      // immediately and no listeners must be attached via collectStreamOutput.
      expect(pendingCallback).toBeDefined()
      const lateStream = makeStream()
      pendingCallback!(lateStream)

      expect(lateStream.close).toHaveBeenCalledOnce()
      expect(collectMock).not.toHaveBeenCalled()
    })

    it("masks secrets in the timeout error message (regression: raw command was interpolated)", async () => {
      // Regression: before the fix, the timeout error interpolated `command`
      // directly without calling maskSecrets, leaking secrets into error messages.
      vi.useFakeTimers()

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Stream never emits 'close' — simulates a hanging command
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      const secret = "super-secret-token"
      const execPromise = ssh.exec(`echo ${secret}`, { secrets: [secret], timeout: 5000 })

      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      await vi.advanceTimersByTimeAsync(5001)

      const error = await expectRejectedError(execPromise)
      expect(error.message).not.toContain(secret)
      expect(error.message).toContain("[REDACTED]")
    })

    // R-0000054 regression: when the timer fires between `isSettled()` and
    // the input write, an EPIPE on the stream must not surface as an
    // Unhandled error event. The promise carries the timeout reason, and
    // a subsequent EPIPE on the closed stream is dropped silently.
    it("does not surface an unhandled error event when stream errors after timeout", async () => {
      // R-0000054: a late stream failure must preserve the already settled timeout.
      vi.useFakeTimers()

      let capturedStream: FakeExecChannel | undefined
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      // R-0000127: simulate a confirmed passwordless-sudo probe so
      // `sudoCommand()` may safely combine cached sudoPassword + caller
      // input without fail-closed rejection — this test focuses on the
      // post-timeout EPIPE swallowing path, not the fail-closed branch.
      ;(ssh as unknown as Record<string, unknown>).passwordlessSudo = true

      // Track unhandled errors on the process so we can assert none escape.
      const unhandledErrors: unknown[] = []
      const errorListener = (error: unknown): void => {
        unhandledErrors.push(error)
      }
      process.on("uncaughtException", errorListener)

      const execPromise = ssh.exec("sleep infinity", {
        input: "stdin payload\n",
        timeout: 5000,
      })

      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()
      await vi.advanceTimersByTimeAsync(5001)

      // The timer has already fired and rejected the promise. Now simulate
      // the stream emitting an EPIPE error after the close. With the fix,
      // the dedicated `stream.once("error", ...)` listener swallows the
      // event so it never propagates as Unhandled.
      expect(capturedStream).toBeDefined()
      capturedStream?.stdout.fail(new Error("write EPIPE"))

      await expect(execPromise).rejects.toThrow(/Command timed out after 5000ms/v)

      // Allow the microtask queue to flush so any unhandled error would
      // have surfaced by now.
      await Promise.resolve()
      process.off("uncaughtException", errorListener)
      expect(unhandledErrors).toHaveLength(0)
    })

    it("does not surface an unhandled error when stderr emits 'error' during writeStreamInput (R-0000140 regression)", async () => {
      // Regression: writeStreamInput attached a defensive `once("error")`
      // listener on `stream` but not on `stream.stderr`. ssh2 forwards
      // channel-level errors (e.g. an EPIPE while the sudo password is being
      // written) to stderr too. Without the listener, that synchronous
      // stderr `error` would crash the process via uncaughtException and
      // the channel could otherwise hang silently until the 120s watchdog.
      let capturedStream: FakeExecChannel | undefined
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      const unhandledErrors: unknown[] = []
      const errorListener = (error: unknown): void => {
        unhandledErrors.push(error)
      }
      process.on("uncaughtException", errorListener)

      const execPromise = ssh.exec("true")
      execPromise.catch(() => {
        /* handled below */
      })

      await Promise.resolve()

      expect(capturedStream).toBeDefined()
      // Emit synchronous stderr 'error' as ssh2 would for an EPIPE during
      // the sudo password write. With the fix, the defensive once-error
      // listener on stream.stderr consumes the event silently.
      capturedStream?.stderr.fail(new Error("stderr EPIPE"))

      // Settle the exec so the test does not hang on the watchdog.
      capturedStream?.finish(0)
      await execPromise.catch(() => {
        /* handled */
      })

      await Promise.resolve()
      process.off("uncaughtException", errorListener)
      expect(unhandledErrors).toHaveLength(0)
    })

    it("masks shell-quoted secrets in timeout error messages", async () => {
      vi.useFakeTimers()

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      const secret = "don't-print-this"
      const escapedSecret = shellQuote(secret)
      const execPromise = ssh.exec(`printf %s ${escapedSecret}`, {
        secrets: [secret],
        timeout: 5000,
      })

      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      await vi.advanceTimersByTimeAsync(5001)

      const error = await expectRejectedError(execPromise)
      expect(error.message).not.toContain(secret)
      expect(error.message).not.toContain(escapedSecret)
      expect(error.message).toContain("[REDACTED]")
    })

    it("prefixes sudo command with SUDO_PROMPT='' to suppress username disclosure in stderr", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      await ssh.exec("whoami")

      const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
      expect(executedCommand).toContain("SUDO_PROMPT=''")
      expect(executedCommand).toMatch(/^SUDO_PROMPT='' sudo -S bash -c /v)
    })

    it("writes sudo password to stdin for non-root user with cachedSudoPassword", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Verify write was called before close
        expect(stream.stdin.write).toHaveBeenCalledWith(Buffer.from("my-sudo-pass"))
        expect(stream.stdin.write).toHaveBeenCalledWith("\n")
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      await ssh.exec("whoami")

      expect(execSpy).toHaveBeenCalledOnce()
    })

    it("closes sudo stdin after writing the password when no command input is provided", async () => {
      let capturedStream: FakeExecChannel | null = null
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      await ssh.exec("whoami")

      expect(capturedStream).not.toBeNull()
      const execStream = capturedStream as unknown as FakeExecChannel
      expect(execStream.stdin.write).toHaveBeenCalledWith(Buffer.from("my-sudo-pass"))
      expect(execStream.stdin.write).toHaveBeenCalledWith("\n")
      expect(execStream.stdin.end).toHaveBeenCalledOnce()
      expect(execStream.stdin.end).toHaveBeenCalledWith()
    })

    it("uses passwordless sudo and writes only command input when stdin is provided", async () => {
      let capturedStream: null | ReturnType<typeof makeStream> = null
      const endCalls: unknown[][] = []
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        Object.assign(stream.stdin, {
          end(...args: unknown[]) {
            endCalls.push(args)
            return stream
          },
        })
        capturedStream = stream
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })
      // The probe path in `hasPasswordlessSudo` would set this on a real host;
      // simulate it explicitly so `sudoCommand()` may safely use `sudo -n`.
      ;(ssh as unknown as Record<string, unknown>).passwordlessSudo = true

      await ssh.exec("tee /etc/config", { input: "payload\n" })

      const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
      const execStream = capturedStream as unknown as ReturnType<typeof makeStream>
      expect(executedCommand).toMatch(/^sudo -n bash -c /v)
      expect(execStream.stdin.write).not.toHaveBeenCalledWith(Buffer.from("my-sudo-pass"))
      expect(execStream.stdin.write).not.toHaveBeenCalledWith("\n")
      expect(endCalls).toContainEqual(["payload\n"])
    })

    it("rejects exec with input when sudo requires a password and passwordless sudo was not confirmed", async () => {
      // R-0000127: a single SSH channel cannot multiplex `sudo -S` password
      // input and a caller-provided stdin payload. Without a confirmed
      // passwordless-sudo probe, the connection must fail-closed with a clear
      // message instead of emitting `sudo -n bash -c` that would break at
      // runtime on hosts that actually require a password.
      const execSpy = vi.fn()
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      const error = await expectRejectedError(ssh.exec("tee /etc/config", { input: "payload\n" }))

      expect(error).toBeInstanceOf(SudoInputUnsupportedError)
      expect(error.message).toContain(
        "exec with input is not supported when sudo requires a password"
      )
      expect(execSpy).not.toHaveBeenCalled()
    })

    it("materializes cached sudo passwords before starting exec output handling", async () => {
      const passwordBuffer = Buffer.from("my-sudo-pass")
      const toStringSpy = vi.spyOn(passwordBuffer, "toString")

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = passwordBuffer

      await ssh.exec("whoami")

      expect(toStringSpy).toHaveBeenCalledOnce()
    })

    it("reuses prepared cached sudo password variants on timeout masking paths", async () => {
      vi.useFakeTimers()

      const passwordBuffer = Buffer.from("my-sudo-pass")
      const toStringSpy = vi.spyOn(passwordBuffer, "toString")

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = passwordBuffer

      const execPromise = ssh.exec("printf %s 'my-sudo-pass'", { timeout: 5000 })
      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      expect(toStringSpy).toHaveBeenCalledOnce()

      await vi.advanceTimersByTimeAsync(5001)

      const error = await expectRejectedError(execPromise)
      expect(error.message).toContain("[REDACTED]")
      expect(toStringSpy).toHaveBeenCalledOnce()
    })

    it("registers stream listeners (collectStreamOutput) before writing sudo password to stdin (regression: race condition)", async () => {
      // Root cause: stream.stdin.write(sudoPassword) was called before collectStreamOutput,
      // so listeners were registered after the password was already written.
      // Fix: collectStreamOutput must be called first to register listeners,
      // then stream.stdin.write sends the password.
      let capturedStream: FakeExecChannel | null = null

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        stream.finish(0)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "deploy" })

      await ssh.exec("whoami")

      expect(capturedStream).not.toBeNull()
      const capturedExecStream = capturedStream as unknown as FakeExecChannel
      expect(vi.mocked(collectStreamOutput)).toHaveBeenCalledOnce()
      expect(vi.mocked(capturedExecStream.stdin.write)).toHaveBeenCalledWith(
        Buffer.from("my-sudo-pass")
      )
      expect(vi.mocked(capturedExecStream.stdin.write)).toHaveBeenCalledWith("\n")

      // collectStreamOutput must be invoked before stream.stdin.write so that all
      // stream event listeners are registered before the sudo password is sent
      const collectOrder = vi.mocked(collectStreamOutput).mock.invocationCallOrder[0]
      const writeOrder = vi.mocked(capturedExecStream.stdin.write).mock.invocationCallOrder[0]
      expect(collectOrder).toBeDefined()
      expect(writeOrder).toBeDefined()
      expect(collectOrder).toBeLessThan(writeOrder)
    })

    it("does not write sudo password to stdin when user is root (needsPassword: false)", async () => {
      // Arrange: root user with a sudoPassword set — sudoCommand() returns needsPassword: false
      let capturedStream: FakeExecChannel | null = null
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      // sudoPassword is set but user is root → needsPassword must be false
      const ssh = makeConnectedSsh(client, { sudoPassword: "my-sudo-pass", user: "root" })

      // Act
      await ssh.exec("whoami")

      // Assert: stream.stdin.write must never have been called with the password
      expect(capturedStream).not.toBeNull()
      expect(capturedStream!.stdin.write).not.toHaveBeenCalled()
    })

    it("does not write sudo password to stdin when cachedSudoPassword is null (non-root, no password)", async () => {
      // Arrange: non-root user without a sudoPassword — cachedSudoPassword is null
      let capturedStream: FakeExecChannel | null = null
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      // No sudoPassword → cachedSudoPassword is null → needsPassword is false
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      // Act
      await ssh.exec("whoami")

      // Assert: stream.stdin.write must never have been called
      expect(capturedStream).not.toBeNull()
      expect(capturedStream!.stdin.write).not.toHaveBeenCalled()
    })

    it("rejects pending exec() immediately when client emits 'close'", async () => {
      let capturedStream: FakeExecChannel | null = null
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        // Stream intentionally never emits 'close' — the exec() Promise stays pending
      })

      const client = new FakeTransportConnection({
        execute: execSpy,
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(client, {})

      const execPromise = ssh.exec("sleep infinity")
      await Promise.resolve()

      // Ensure the stream was handed to exec() before we emit 'close'
      expect(capturedStream).not.toBeNull()

      // Simulate an unexpected connection drop
      client.disconnect()

      await expect(execPromise).rejects.toThrow("SSH connection closed unexpectedly")
    })

    it("rejects pending exec() immediately when connected client emits 'error'", async () => {
      let capturedStream: FakeExecChannel | null = null
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        capturedStream = stream
        callback(stream)
        // Stream intentionally never emits 'close' — the exec() Promise stays pending
      })

      const client = new FakeTransportConnection({
        execute: execSpy,
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(client, {})

      const execPromise = ssh.exec("sleep infinity")
      await Promise.resolve()

      expect(capturedStream).not.toBeNull()

      client.disconnect(new TransportError("DISCONNECTED", new Error("socket failure")))

      await expect(execPromise).rejects.toThrow("socket failure")
    })

    it("carries the DISCONNECTED transport code to the pending exec() rejection for reboot and restart detection (#257)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback(makeStream())
        // Stream intentionally never emits 'close' — the exec() Promise stays pending
      })
      const client = new FakeTransportConnection({ execute: execSpy, onClose: vi.fn() })
      const ssh = makeConnectedSsh(client, {})
      const execPromise = ssh.exec("shutdown -r now")
      await Promise.resolve()
      expect(execSpy).toHaveBeenCalledOnce()
      // Deliberately none of the message phrases the text heuristics match.
      const cause = new Error("transport went away")

      client.disconnect(new TransportError("DISCONNECTED", cause))
      const rejection = await expectRejectedError(execPromise)

      expect(rejection).toBe(cause)
      expect(rejection).toHaveProperty("transportCode", "DISCONNECTED")
      expect(Object.getOwnPropertyDescriptor(rejection, "transportCode")).toMatchObject({
        enumerable: false,
      })
      expect(Object.keys(rejection)).not.toContain("transportCode")
      expect(isRebootDisconnect(rejection)).toBe(true)
      expect(isRestartDisconnect(rejection)).toBe(true)
      expect(isRebootDisconnect(new Error("transport went away"))).toBe(false)
      expect(isRestartDisconnect(new Error("transport went away"))).toBe(false)
    })

    it("still rejects pending exec() with a frozen disconnect cause that cannot carry the transport code (#257)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback(makeStream())
      })
      const client = new FakeTransportConnection({ execute: execSpy, onClose: vi.fn() })
      const ssh = makeConnectedSsh(client, {})
      const execPromise = ssh.exec("sleep infinity")
      await Promise.resolve()
      const cause = Object.freeze(new Error("frozen failure"))

      expect(() => {
        client.disconnect(new TransportError("DISCONNECTED", cause))
      }).not.toThrow()
      const rejection = await expectRejectedError(execPromise)

      expect(rejection).toBe(cause)
      expect(rejection).not.toHaveProperty("transportCode")
    })

    it("still rejects pending exec() when the disconnect cause refuses the transport code property (#257)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback(makeStream())
      })
      const client = new FakeTransportConnection({ execute: execSpy, onClose: vi.fn() })
      const ssh = makeConnectedSsh(client, {})
      const execPromise = ssh.exec("sleep infinity")
      await Promise.resolve()
      const cause = new Proxy(new Error("refusing failure"), { defineProperty: () => false })

      expect(() => {
        client.disconnect(new TransportError("DISCONNECTED", cause))
      }).not.toThrow()
      const rejection = await expectRejectedError(execPromise)

      expect(rejection).toBe(cause)
      expect(rejection).not.toHaveProperty("transportCode")
    })

    it("still rejects pending exec() with a primitive disconnect cause (#257)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback(makeStream())
      })
      const client = new FakeTransportConnection({ execute: execSpy, onClose: vi.fn() })
      const ssh = makeConnectedSsh(client, {})
      const execPromise = ssh.exec("sleep infinity")
      await Promise.resolve()

      expect(() => {
        client.disconnect(new TransportError("DISCONNECTED", "primitive failure"))
      }).not.toThrow()

      await expect(execPromise).rejects.toBe("primitive failure")
    })

    it("rejects when client.exec callback receives an error", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback.fail(new Error("SSH channel open failed"))
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await expect(ssh.exec("whoami")).rejects.toThrow("SSH channel open failed")
    })

    it("cleans up timeout and pending reject when client.exec throws synchronously", async () => {
      vi.useFakeTimers()

      const execSpy = vi.fn().mockImplementation(() => {
        throw new Error("ssh2 exec failed before callback")
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)
      const pendingRejects = (ssh as unknown as Record<string, unknown>).pendingRejects as Set<
        (reason: Error) => void
      >

      await expect(ssh.exec("whoami")).rejects.toThrow("ssh2 exec failed before callback")

      expect(pendingRejects.size).toBe(0)
      expect(vi.getTimerCount()).toBe(0)
    })

    it("registers the close handler exactly once even on error+close double-fire (R-0000143 regression)", async () => {
      // Regression: ssh2 emits both `error` and `close` for one disconnect
      // (e.g. error escalation followed by close). The close handler used to
      // be registered with `client.on(...)` so any subsequent close (or a
      // close that immediately follows an error) would fire the cleanup
      // handler twice and produce duplicate operator-visible logs. The fix
      // installs the close handler with `client.once(...)` so it executes at
      // most once.
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Stream never emits close — promise stays pending until rejection.
      })

      const client = new FakeTransportConnection({
        execute: execSpy,
        onClose: vi.fn(),
      })

      const ssh = makeConnectedSsh(client, {})

      // Exactly one close listener should be registered, and it must be a
      // once-style listener (no second invocation after an error+close).
      expect(client.disconnectListenerCount()).toBe(1)

      const execPromise = ssh.exec("sleep infinity")
      execPromise.catch(() => {
        /* handled below */
      })
      await Promise.resolve()

      // First disconnect — error path runs the cleanup, then close arrives.
      client.disconnect(new TransportError("DISCONNECTED", new Error("socket failure")))
      client.disconnect()

      await expect(execPromise).rejects.toThrow("socket failure")

      // After the disconnect, the once-listener must have detached itself.
      expect(client.disconnectListenerCount()).toBe(0)

      // A late spurious close emission must not run the cleanup handler again.
      client.disconnect()
      // Listener count stays at zero.
      expect(client.disconnectListenerCount()).toBe(0)
    })

    // -------------------------------------------------------------------------
    // env option — buildEnvPrefix validation
    // -------------------------------------------------------------------------

    describe("env option", () => {
      it("throws synchronously for an env key containing a semicolon (injection attempt)", async () => {
        const client = makeConnectionWithClose(vi.fn())
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { "FOO;rm -rf /": "val" } })).rejects.toThrow(
          "Invalid environment variable name: FOO;rm -rf /"
        )
      })

      it("throws for an env key that starts with a digit", async () => {
        const client = makeConnectionWithClose(vi.fn())
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { "1INVALID": "val" } })).rejects.toThrow(
          "Invalid environment variable name: 1INVALID"
        )
      })

      it("throws for an env key containing a space", async () => {
        const client = makeConnectionWithClose(vi.fn())
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { "MY VAR": "val" } })).rejects.toThrow(
          "Invalid environment variable name: MY VAR"
        )
      })

      it("throws for an env key containing a dollar sign", async () => {
        const client = makeConnectionWithClose(vi.fn())
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { $SECRET: "val" } })).rejects.toThrow(
          "Invalid environment variable name: $SECRET"
        )
      })

      it("accepts a simple uppercase key (MY_VAR)", async () => {
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { MY_VAR: "hello" } })).resolves.toBeDefined()

        const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
        expect(executedCommand).toContain("MY_VAR=")
      })

      it("accepts an underscore-prefixed key (_foo)", async () => {
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client)

        await expect(ssh.exec("whoami", { env: { _foo: "bar" } })).resolves.toBeDefined()

        const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
        expect(executedCommand).toContain("_foo=")
      })

      it("accepts the conventional PATH key", async () => {
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client)

        await expect(
          ssh.exec("whoami", { env: { PATH: "/usr/local/bin:/usr/bin" } })
        ).resolves.toBeDefined()

        const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
        expect(executedCommand).toContain("PATH=")
      })

      it("shell-quotes the env value to prevent injection", async () => {
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client)

        await ssh.exec("whoami", { env: { GREETING: "hello world; rm -rf /" } })

        const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
        // Value must be wrapped in single quotes, not interpolated raw
        expect(executedCommand).toContain("GREETING='hello world; rm -rf /'")
      })

      it("places env vars INSIDE the bash -c argument for non-root user with sudo (regression: env before sudo)", async () => {
        // Regression test: env vars must appear inside `bash -c '...'`, not before
        // the sudo call. Previously, the command was:
        //   MY_VAR='val' SUDO_PROMPT='' sudo -S bash -c 'whoami'
        // which is wrong because sudo strips env vars by default.
        // The correct form is:
        //   SUDO_PROMPT='' sudo -S bash -c 'MY_VAR='\''val'\'' whoami'
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client, { sudoPassword: "secret", user: "deploy" })

        await ssh.exec("whoami", { env: { MY_VAR: "val" } })

        const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]

        // The outer command must NOT start with env vars — sudo must come first
        expect(executedCommand).toMatch(/^SUDO_PROMPT='' sudo -S bash -c /v)

        // MY_VAR must appear inside the quoted bash -c argument (i.e. after `bash -c '`)
        const bashCArgument = executedCommand.replace(/^SUDO_PROMPT='' sudo -S bash -c /v, "")
        expect(bashCArgument).toContain("MY_VAR=")
      })

      it("places env vars INSIDE the bash -c argument for non-root user without sudo password (passwordless sudo)", async () => {
        // Same regression test for the passwordless-sudo branch (no cachedSudoPassword).
        // The correct form is:
        //   sudo -n bash -c 'MY_VAR='\''val'\'' whoami'
        const execSpy = vi
          .fn()
          .mockImplementation((_command: string, callback: ChannelDelivery) => {
            const stream = makeStream()
            callback(stream)
            stream.finish(0)
          })
        const client = makeConnectionWithExecScenario(execSpy)
        // No sudoPassword — triggers the noninteractive sudo branch
        const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

        await ssh.exec("whoami", { env: { MY_VAR: "val" } })

        const [executedCommand] = execSpy.mock.calls.at(-1) as [string, ...unknown[]]

        // The outer command must NOT start with env vars — sudo must come first
        expect(executedCommand).toMatch(/^sudo -n bash -c /v)

        // MY_VAR must appear inside the quoted bash -c argument
        const bashCArgument = executedCommand.replace(/^sudo -n bash -c /v, "")
        expect(bashCArgument).toContain("MY_VAR=")
      })
    })
  })

  // -------------------------------------------------------------------------
  // sha256
  // -------------------------------------------------------------------------

  describe("sha256", () => {
    it("returns null when the file does not exist", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(1) // file does not exist
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      const result = await ssh.sha256("/nonexistent")

      expect(result).toBeNull()
    })

    it("returns the hash when the file exists", async () => {
      const execSpy = vi
        .fn()
        // First call: test() — file exists, exit 0
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: sha256sum output
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stdout.send(Buffer.from("abc123def456  /etc/hosts\n"))
          stream.finish(0)
        })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      const result = await ssh.sha256("/etc/hosts")

      expect(result).toBe("abc123def456")
    })
  })

  // -------------------------------------------------------------------------
  // lines
  // -------------------------------------------------------------------------

  describe("lines", () => {
    it("returns an empty array for empty output", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.from("   \n"))
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      const result = await ssh.lines("echo ''")

      expect(result).toStrictEqual([])
    })
  })

  // -------------------------------------------------------------------------
  // readFile
  // -------------------------------------------------------------------------

  describe("readFile", () => {
    it("uses sudo prefix for non-root user", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.from("file content"))
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      await ssh.readFile("/etc/shadow")

      const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
      expect(executedCommand).toContain("sudo")
      expect(executedCommand).toContain("cat")
      expect(executedCommand).toContain("/etc/shadow")
    })

    it("does not use sudo prefix for root user", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.from("file content"))
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "root" })

      await ssh.readFile("/etc/hosts")

      const [executedCommand] = execSpy.mock.calls[0] as [string, ...unknown[]]
      expect(executedCommand).not.toContain("sudo")
      expect(executedCommand).toContain("cat")
    })

    it("preserves leading spaces, trailing whitespace, and final newline", async () => {
      const fileContent = "  leading\nvalue=1  \n"
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.from(fileContent))
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "root" })

      const result = await ssh.readFile("/etc/app.conf")

      expect(result).toBe(fileContent)
    })
  })

  // -------------------------------------------------------------------------
  // uploadFile
  // -------------------------------------------------------------------------

  describe("uploadFile", () => {
    it("stages upload temp files in /tmp for non-root users before privileged finalization", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()

      const tempPath = "/tmp/paratix-upload.ABCDEF"
      const remotePath = "/etc/my-app/config.yml"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await ssh.uploadFile("/local/file.txt", remotePath)

      // #82: exactly three exec round-trips besides the SFTP transfer —
      // prep (mktemp), stage (chmod+stat) and finalize (mv+sha256sum). A
      // successful finalize consumes the staged temp, so no `rm -f` runs.
      expect(executedCommands).toHaveLength(3)
      expect(executedCommands[0]).toBe("mktemp -p /tmp -- 'paratix-upload.XXXXXX'")
      // R-0000150 + R-0000266: the staged chmod and size read run in one raw
      // (non-sudo) round-trip so an expired sudo cache cannot mask a mismatch.
      expect(executedCommands[1]).toBe(`chmod '0600' '${tempPath}' && stat -c '%s' '${tempPath}'`)
      // Finalize bundles the folded dirname-symlink guard, the privileged
      // move and the post-finalize sha256sum, wrapped in sudo.
      const finalize = executedCommands[2]
      expect(finalize).toMatch(/^sudo -n bash -c /v)
      expect(finalize).toContain("realpath -m --")
      expect(finalize).toContain("target_temp=$(mktemp")
      // R-0000565: directory and template are passed via `mktemp -p <dir> -- <template>`.
      expect(finalize).toContain("'/etc/my-app'")
      expect(finalize).toContain("'.config.yml.paratix.XXXXXX'")
      expect(finalize).toContain("[ ! -d")
      expect(finalize).toContain("[ ! -L")
      expect(finalize).toContain("mv -T -- ")
      expect(finalize).toContain(`'${tempPath}'`)
      expect(finalize).toContain('"$target_temp"')
      expect(finalize).toContain("chmod ")
      expect(finalize).toContain("'0600'")
      expect(finalize).toContain('chown "$target_owner" "$target_temp"')
      expect(finalize).toContain(`'${remotePath}'`)
      // R-0000599: the destination is hashed inside the same privileged script.
      expect(finalize).toContain("sha256sum --")
      expect(vi.mocked(sftpUpload)).toHaveBeenCalledWith(
        client,
        "/local/file.txt",
        tempPath,
        expect.any(Number),
        expect.any(AbortSignal),
        // R-0000689: prepared-secret bridge for masking the remote-path
        // interpolation in any sftp error reason.
        expect.objectContaining({ variants: expect.any(Array) })
      )
    })

    it("rejects non-root uploadFile when final target dirname resolves through a symlink", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()
      vi.mocked(stat).mockResolvedValueOnce({ size: 11 } as never)

      const tempPath = "/tmp/paratix-upload.SYMLNK"
      const remotePath = "/etc/my-app/config.yml"
      const executedCommands: string[] = []
      // #82: the finalize script's folded dirname-symlink guard rejects the
      // attacker-controlled directory with the marker + exit 20.
      const execSpy = makeFinalizeSymlinkExec(
        executedCommands,
        tempPath,
        "/var/tmp/attacker/my-app"
      )

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await expect(ssh.uploadFile("/local/file.txt", remotePath)).rejects.toThrow(
        /at least one path component is a symbolic link/v
      )

      const finalize = executedCommands.find((cmd) => cmd.includes("sha256sum"))
      expect(finalize).toContain("realpath -m --")
      // The dirname guard is ordered before the in-destination mktemp.
      expect(finalize!.indexOf("realpath")).toBeLessThan(finalize!.indexOf("target_temp=$(mktemp"))
      // The staged temp survives the failed finalize, so the finally block rm's it.
      expect(executedCommands).toContain(`rm -f -- '${tempPath}'`)
    })

    it("applies restrictive mode 0600 to the temp file before mv when no mode option is provided", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()

      const tempPath = "/remote/paratix-upload.ABCDEF"
      const remotePath = "/remote/path"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.uploadFile("/local/file.txt", remotePath)

      const chmodIndex = executedCommands.findIndex((cmd) =>
        cmd.includes(`chmod '0600' '${tempPath}'`)
      )
      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      expect(chmodIndex).toBeGreaterThan(-1)
      expect(mvIndex).toBeGreaterThan(-1)
      expect(chmodIndex).toBeLessThan(mvIndex)
    })

    it("runs chmod on temp file before mv when mode option is provided", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()

      const tempPath = "/remote/paratix-upload.ABCDEF"
      const remotePath = "/remote/path"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.uploadFile("/local/file.txt", remotePath, { mode: "0644" })

      const chmodCommand = executedCommands.find((cmd) => cmd.includes("chmod"))
      expect(chmodCommand).toBeDefined()
      expect(chmodCommand).toContain("0644")
      expect(chmodCommand).toContain(tempPath)
      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      const chmodIndex = executedCommands.findIndex((cmd) => cmd.includes("chmod"))
      expect(chmodIndex).toBeLessThan(mvIndex)
    })

    it("uses restrictive chmod 0600 when no mode option is provided", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()

      const tempPath = "/remote/paratix-upload.ABCDEF"
      const remotePath = "/remote/path"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.uploadFile("/local/file.txt", remotePath)

      expect(executedCommands.some((cmd) => cmd.includes(`chmod '0600' '${tempPath}'`))).toBe(true)
    })

    it("cleans up the temporary remote file when mv fails", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()

      const tempPath = "/remote/paratix-upload.ABCDEF"
      const remotePath = "/remote/file.txt"
      const executedCommands: string[] = []
      // Finalize fails (e.g. mv rejected) with a generic non-zero exit.
      const execSpy = makeFinalizeFailExec(executedCommands, tempPath)

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await expect(ssh.uploadFile("/local/file.txt", remotePath)).rejects.toThrow("Command failed")

      const cleanupCommand = executedCommands.find((cmd) => cmd.includes("rm -f"))
      expect(cleanupCommand).toBeDefined()
      expect(cleanupCommand).toContain(tempPath)
    })

    it("fails when the finalized remote file size does not match the local source", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()
      vi.mocked(stat).mockResolvedValueOnce({ size: 42 } as never)

      const tempPath = "/remote/paratix-upload.ABCDEF"
      const remotePath = "/remote/file.txt"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        dfOutput:
          "Filesystem     1024-blocks    Used Available Capacity Mounted on\n/dev/sda1        10000000  5000000   5000000      50% /",
        // staged size reads back as 0 while the local source is 42 bytes
        remotePath,
        size: 0,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await expect(ssh.uploadFile("/local/file.txt", remotePath)).rejects.toThrow(
        "remote file size mismatch after upload"
      )

      // R-0000150: the size check runs on the staged temp path, before finalize.
      expect(executedCommands.some((cmd) => commandStatsPath(cmd, tempPath))).toBe(true)
      expect(executedCommands.some((cmd) => cmd.includes("df -Pk"))).toBe(true)
      expect(executedCommands.some((cmd) => cmd.includes("mv -T"))).toBe(false)
      expect(executedCommands.some((cmd) => cmd.includes("rm -f"))).toBe(true)
    })

    it("verifies the staged temp size BEFORE the privileged mv to avoid TOCTOU (R-0000150 regression)", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()
      vi.mocked(stat).mockResolvedValueOnce({ size: 11 } as never)

      const tempPath = "/remote/paratix-upload.STAGED"
      const remotePath = "/remote/file.txt"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.uploadFile("/local/file.txt", remotePath)

      const statIndex = executedCommands.findIndex((cmd) => cmd.includes("stat -c '%s'"))
      expect(statIndex).toBeGreaterThan(-1)
      expect(executedCommands[statIndex]).toContain(tempPath)
      expect(executedCommands[statIndex]).not.toContain(remotePath)

      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      expect(mvIndex).toBeGreaterThan(statIndex)
    })

    it("runs stat -c '%s' on the user-owned temp path without sudo wrapping for non-root users (R-0000266 regression)", async () => {
      const { sftpUpload } = await import("../src/sftp.js")
      vi.mocked(sftpUpload).mockResolvedValue()
      vi.mocked(stat).mockResolvedValueOnce({ size: 11 } as never)

      const tempPath = "/tmp/paratix-upload.ABCDEF"
      const remotePath = "/etc/my-app/config.yml"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: MOCK_LOCAL_UPLOAD_SHA256,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      const internals = ssh as unknown as Record<string, unknown>
      internals.cachedSudoPassword = null
      internals.sudoReady = true

      await ssh.uploadFile("/local/file.txt", remotePath)

      const statIndex = executedCommands.findIndex((cmd) => cmd.includes("stat -c '%s'"))
      expect(statIndex).toBeGreaterThan(-1)
      // Must reference the user-owned staged temp path.
      expect(executedCommands[statIndex]).toContain(tempPath)
      // Must NOT be wrapped in sudo (raw exec via outputWithoutSudo).
      expect(executedCommands[statIndex]).not.toMatch(/^sudo /v)
      expect(executedCommands[statIndex]).not.toMatch(/^SUDO_PROMPT=/v)
      // The privileged finalize (mv) step must still be wrapped in sudo.
      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      expect(mvIndex).toBeGreaterThan(-1)
      expect(executedCommands[mvIndex]).toMatch(/^sudo -n bash -c /v)
    })
  })

  // -------------------------------------------------------------------------
  // writeFile
  // -------------------------------------------------------------------------

  describe("writeFile", () => {
    it("stages write temp files in /tmp for non-root users before privileged finalization", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const tempPath = "/tmp/paratix-write.ABCDEF"
      const remotePath = "/etc/systemd/system/my-app.service"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: HELLO_WORLD_SHA256_HEX,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await ssh.writeFile(remotePath, "hello world", { mode: "0600" })

      // #82: prep, stage and finalize — three round-trips, no trailing rm.
      expect(executedCommands).toHaveLength(3)
      expect(executedCommands[0]).toBe("mktemp -p /tmp -- 'paratix-write.XXXXXX'")
      expect(executedCommands[1]).toBe(`chmod '0600' '${tempPath}' && stat -c '%s' '${tempPath}'`)
      const finalize = executedCommands[2]
      expect(finalize).toMatch(/^sudo -n bash -c /v)
      expect(finalize).toContain("realpath -m --")
      expect(finalize).toContain("target_temp=$(mktemp")
      expect(finalize).toContain("'/etc/systemd/system'")
      expect(finalize).toContain("'.my-app.service.paratix.XXXXXX'")
      expect(finalize).toContain("[ ! -d")
      expect(finalize).toContain("[ ! -L")
      expect(finalize).toContain("mv -T -- ")
      expect(finalize).toContain(`'${tempPath}'`)
      expect(finalize).toContain('"$target_temp"')
      expect(finalize).toContain("chmod ")
      expect(finalize).toContain("'0600'")
      expect(finalize).toContain('chown "$target_owner" "$target_temp"')
      expect(finalize).toContain(`'${remotePath}'`)
      expect(finalize).toContain("sha256sum --")
      expect(vi.mocked(sftpUploadContent)).toHaveBeenCalledOnce()
    })

    it("rejects non-root writeFile when final target dirname resolves through a symlink", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const tempPath = "/tmp/paratix-write.SYMLNK"
      const remotePath = "/etc/systemd/system/my-app.service"
      const executedCommands: string[] = []
      const execSpy = makeFinalizeSymlinkExec(
        executedCommands,
        tempPath,
        "/var/tmp/attacker/system"
      )

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await expect(ssh.writeFile(remotePath, "hello world", { mode: "0600" })).rejects.toThrow(
        /at least one path component is a symbolic link/v
      )

      const finalize = executedCommands.find((cmd) => cmd.includes("sha256sum"))
      expect(finalize).toContain("realpath -m --")
      expect(finalize!.indexOf("realpath")).toBeLessThan(finalize!.indexOf("target_temp=$(mktemp"))
      expect(executedCommands).toContain(`rm -f -- '${tempPath}'`)
      expect(vi.mocked(sftpUploadContent)).toHaveBeenCalledOnce()
    })

    it("applies restrictive mode 0600 to the remote temp file before mv when no mode option is provided", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const tempPath = "/remote/paratix-write.ABCDEF"
      const remotePath = "/remote/plain.txt"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: HELLO_WORLD_SHA256_HEX,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.writeFile(remotePath, "hello world", { mode: "0600" })

      const chmodIndex = executedCommands.findIndex((cmd) =>
        cmd.includes(`chmod '0600' '${tempPath}'`)
      )
      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      expect(chmodIndex).toBeGreaterThan(-1)
      expect(mvIndex).toBeGreaterThan(-1)
      expect(chmodIndex).toBeLessThan(mvIndex)
    })

    it("always uses atomic SFTP path (write-to-temp + mv) for all content", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const tempPath = "/remote/paratix-write.ABCDEF"
      const remotePath = "/remote/plain.txt"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: HELLO_WORLD_SHA256_HEX,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.writeFile(remotePath, "hello world", { mode: "0600" })

      expect(vi.mocked(sftpUploadContent)).toHaveBeenCalledOnce()
      expect(executedCommands.some((cmd) => isContentTransportPrintf(cmd))).toBe(false)
      expect(executedCommands.some((cmd) => cmd.includes("mktemp"))).toBe(true)
      expect(executedCommands.some((cmd) => cmd.includes(`chmod '0600' '${tempPath}'`))).toBe(true)
      expect(executedCommands.some((cmd) => cmd.includes("mv -T"))).toBe(true)
    })

    it("runs chmod on temp file before mv when mode option is provided", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const tempPath = "/remote/paratix-write.ABCDEF"
      const remotePath = "/remote/path"
      const executedCommands: string[] = []
      const execSpy = makeStagedExec(executedCommands, {
        finalizeHash: HELLO_WORLD_SHA256_HEX,
        remotePath,
        size: 11,
        tempPath,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await ssh.writeFile(remotePath, "hello world", { mode: "0755" })

      expect(vi.mocked(sftpUploadContent)).toHaveBeenCalledOnce()
      const chmodCommand = executedCommands.find((cmd) => cmd.includes("chmod"))
      expect(chmodCommand).toBeDefined()
      expect(chmodCommand).toContain("0755")
      expect(chmodCommand).toContain(tempPath)
      const mvIndex = executedCommands.findIndex((cmd) => cmd.includes("mv -T"))
      const chmodIndex = executedCommands.findIndex((cmd) => cmd.includes("chmod"))
      expect(chmodIndex).toBeLessThan(mvIndex)
    })

    it("uses a privileged destination temp path for the shell fallback instead of /tmp for non-root users", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const initialTempPath = "/tmp/paratix-write.ABCDEF"
      const fallbackTempPath = "/etc/apt/sources.list.d/paratix-write.FALLBACK"
      const remotePath = "/etc/apt/sources.list.d/docker.list"
      const destinationDirectory = "/etc/apt/sources.list.d"
      const executedCommands: string[] = []
      // Finalize verdict is "empty" → shell fallback; the post-fallback
      // re-verification settles on "matches".
      const execSpy = makeStagedExec(executedCommands, {
        fallbackTempPath,
        finalizeHash: EMPTY_FILE_SHA256_HEX,
        remotePath,
        size: 11,
        tempPath: initialTempPath,
        verifyHash: HELLO_WORLD_SHA256_HEX,
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
      ;(ssh as unknown as Record<string, unknown>).sudoReady = true

      await expect(
        ssh.writeFile(remotePath, "hello world", { mode: "0644" })
      ).resolves.toBeUndefined()

      // The shell-fallback mktemp targets the destination directory, not /tmp.
      const fallbackMktemp = executedCommands.find((cmd) =>
        isFallbackMktempCommand(cmd, destinationDirectory)
      )
      expect(fallbackMktemp).toBeDefined()
      expect(executedCommands.some((cmd) => cmd.includes("base64 -d"))).toBe(true)
      // The (empty) finalize already consumed the initial staged temp via `mv`,
      // so no standalone cleanup ever removes it. `cleanupRemoteTempFile` runs
      // raw (non-sudo) for the connecting user, so the literal command would be
      // unescaped — assert it never appears.
      expect(executedCommands).not.toContain(`rm -f -- '${initialTempPath}'`)
      // The privileged fallback temp IS cleaned up via a standalone `rm -f`
      // (sudo-wrapped, hence quote-escaped, and distinct from the finalize
      // script that also references the path alongside `mv`).
      expect(executedCommands.some((cmd) => commandRemovesPath(cmd, fallbackTempPath))).toBe(true)
    })

    it("rejects writeFile when a destination dirname component is a symlink (R-0000141 regression)", async () => {
      const { sftpUploadContent } = await import("../src/sftp.js")
      vi.mocked(sftpUploadContent).mockResolvedValue()

      const remotePath = "/etc/sudoers.d/paratix.conf"

      // #82: the R-0000141 dirname-symlink guard is folded into the combined
      // prep script; a symlinked component aborts the prep round-trip with the
      // marker + exit 20 before any staged temp is created.
      const execSpy = makePrepSymlinkExec("/var/tmp/attacker/sudoers.d")

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await expect(ssh.writeFile(remotePath, "x", { mode: "0440" })).rejects.toThrow(
        /at least one path component is a symbolic link/v
      )
      expect(vi.mocked(sftpUploadContent)).not.toHaveBeenCalled()
    })
  })

  // -------------------------------------------------------------------------
  // downloadFile
  // -------------------------------------------------------------------------

  describe("downloadFile", () => {
    // #184: a non-root download stages into a private mktemp -d directory, so
    // the mocked command sequence is mktemp -d, mktemp, sudo cat, cleanup.
    const DOWNLOAD_STAGING_DIRECTORY = "/tmp/paratix-download.STAGING"

    function stagedPathFor(suffix: string): string {
      return `${DOWNLOAD_STAGING_DIRECTORY}/paratix-download.${suffix}`
    }

    /**
     * The three calls every successful non-root staging makes before cleanup.
     *
     * @param executedCommands - Sink that records each executed command.
     * @param stagedPath - Path the staged-file `mktemp` should report.
     * @returns A spy prepared with the staging calls, ready for a cleanup handler.
     */
    function makeStagingExecSpy(
      executedCommands: string[],
      stagedPath: string
    ): ReturnType<typeof vi.fn<ExecScenario>> {
      return vi
        .fn()
        .mockImplementationOnce(makeExecHandler(executedCommands, DOWNLOAD_STAGING_DIRECTORY))
        .mockImplementationOnce(makeExecHandler(executedCommands, stagedPath))
        .mockImplementationOnce(makeExecHandler(executedCommands, ""))
    }

    it("downloads directly via SFTP for root user", async () => {
      const execSpy = vi.fn()
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "root" })

      await ssh.downloadFile("/var/log/syslog", "/tmp/local-syslog")

      expect(vi.mocked(sftpDownload)).toHaveBeenCalledWith(
        client,
        "/var/log/syslog",
        "/tmp/local-syslog",
        expect.any(Number),
        expect.any(AbortSignal),
        // R-0000689: prepared-secret bridge for masking the remote-path
        // interpolation in any sftp error reason.
        expect.objectContaining({ variants: expect.any(Array) })
      )
      // No exec calls for cp/chmod/rm
      expect(execSpy).not.toHaveBeenCalled()
    })

    it("creates the temporary copy without sudo and copies into it via sudo for non-root user", async () => {
      const executedCommands: string[] = []
      const stagedPath = stagedPathFor("ABCDEF")

      const execSpy = makeStagingExecSpy(executedCommands, stagedPath)
        // Fourth call: bounded cleanup
        .mockImplementationOnce((cmd: string, callback: ChannelDelivery) => {
          executedCommands.push(cmd)
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      await ssh.downloadFile("/var/log/secure", "/tmp/local-secure")

      // #184: the staging directory is allocated first so the root-written copy
      // never lands in the world-writable sticky /tmp that fs.protected_regular
      // guards; the staged file inside it stays owned by the connecting user.
      expect(executedCommands[0]).toBe("mktemp -d -p /tmp -- 'paratix-download.XXXXXX'")
      expect(executedCommands[1]).toBe(
        `mktemp -p '${DOWNLOAD_STAGING_DIRECTORY}' -- 'paratix-download.XXXXXX'`
      )
      expect(executedCommands[2]).toMatch(/^(?:SUDO_PROMPT='' sudo -S|sudo) bash -c /v)
      expect(executedCommands[2]).toContain("cat ")
      expect(executedCommands[2]).toContain("/var/log/secure")
      expect(executedCommands[2]).toContain(stagedPath)
      expect(executedCommands[3]).toBe(
        `rm -f -- '${stagedPath}' && rmdir -- '${DOWNLOAD_STAGING_DIRECTORY}'`
      )
    })

    it("uses user-owned temp file plus sudo copy, sftp, and user cleanup for non-root user", async () => {
      const executedCommands: string[] = []
      const stagedPath = stagedPathFor("ABCDEF")

      const execSpy = makeStagingExecSpy(executedCommands, stagedPath)
        // Fourth call: bounded cleanup
        .mockImplementationOnce(makeExecHandler(executedCommands, ""))

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      await ssh.downloadFile("/var/log/secure", "/tmp/local-secure")

      expect(executedCommands[0]).toBe("mktemp -d -p /tmp -- 'paratix-download.XXXXXX'")
      expect(executedCommands[2]).toMatch(/^(?:SUDO_PROMPT='' sudo -S|sudo) bash -c /v)
      expect(executedCommands[2]).toContain("cat ")
      expect(vi.mocked(sftpDownload)).toHaveBeenCalledWith(
        client,
        stagedPath,
        "/tmp/local-secure",
        expect.any(Number),
        expect.any(AbortSignal),
        // R-0000689: prepared-secret bridge for masking the remote-path
        // interpolation in any sftp error reason.
        expect.objectContaining({ variants: expect.any(Array) })
      )
      expect(executedCommands[3]).toBe(
        `rm -f -- '${stagedPath}' && rmdir -- '${DOWNLOAD_STAGING_DIRECTORY}'`
      )
    })

    it("removes the staging directory when the staged file was never allocated (#184)", async () => {
      // #184: the two allocations open a window the single-allocation code did
      // not have — a failing inner mktemp must not orphan the directory.
      const executedCommands: string[] = []

      const execSpy = vi
        .fn()
        .mockImplementationOnce(makeExecHandler(executedCommands, DOWNLOAD_STAGING_DIRECTORY))
        // Second call: the staged-file mktemp fails
        .mockImplementationOnce((cmd: string, callback: ChannelDelivery) => {
          executedCommands.push(cmd)
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })
        .mockImplementationOnce(makeExecHandler(executedCommands, ""))

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      await expect(ssh.downloadFile("/var/log/secure", "/tmp/local-secure")).rejects.toThrow(
        "Command failed"
      )

      // The directory is still removed, and without an rm for a file that
      // was never created.
      expect(executedCommands[2]).toBe(`rmdir -- '${DOWNLOAD_STAGING_DIRECTORY}'`)
    })

    it("cleans up the remote temp file even when sftpDownload rejects (regression)", async () => {
      // Arrange
      const stagedPath = stagedPathFor("CLEANUP")
      const executedCommands: string[] = []

      const execSpy = makeStagingExecSpy(executedCommands, stagedPath)
        // Fourth call: bounded cleanup in the finally
        .mockImplementationOnce(makeExecHandler(executedCommands, ""))

      vi.mocked(sftpDownload).mockRejectedValueOnce(new Error("SFTP transfer failed"))

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "nonroot" })

      // Act
      await expect(ssh.downloadFile("/var/log/secure", "/tmp/local-secure")).rejects.toThrow(
        "SFTP transfer failed"
      )

      // Assert: the staging directory must be removed despite the SFTP error
      const rmCommand = executedCommands.find((cmd) => cmd.includes("rmdir"))
      expect(rmCommand).toBeDefined()
      expect(rmCommand).toContain(stagedPath)
      expect(rmCommand).toContain(DOWNLOAD_STAGING_DIRECTORY)
    })

    it("uses raw non-sudo cleanup for non-root download temp files", async () => {
      const stagedPath = stagedPathFor("MASKSECRET")
      const executedCommands: string[] = []

      const execSpy = makeStagingExecSpy(executedCommands, stagedPath).mockImplementationOnce(
        (_cmd: string, callback: ChannelDelivery) => {
          executedCommands.push(_cmd)
          callback.fail(new Error(`permission denied: rmdir ${DOWNLOAD_STAGING_DIRECTORY}`))
        }
      )

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })

      const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true)

      await ssh.downloadFile("/var/log/secure", "/tmp/local-secure")

      await vi.waitFor(() => {
        expect(stderrSpy).toHaveBeenCalled()
      })

      const stderrOutput = stderrSpy.mock.calls.map((args) => String(args[0])).join("")
      expect(executedCommands[3]).toBe(
        `rm -f -- '${stagedPath}' && rmdir -- '${DOWNLOAD_STAGING_DIRECTORY}'`
      )
      expect(stderrOutput).toContain(
        `failed to remove temp directory ${DOWNLOAD_STAGING_DIRECTORY}`
      )
      expect(stderrOutput).not.toContain("sudo")

      stderrSpy.mockRestore()
    })

    it("masks globally registered secrets in cleanup warnings (R-0000092 regression)", async () => {
      // Regression: buildSecrets() only contributed the cached sudo password,
      // so cleanup-warning paths could leak op tokens, signed download URLs,
      // and other globally-registered secret material into stderr. The fix
      // merges getRegisteredSecrets() into buildSecrets() so every consumer
      // benefits from the shared sink.
      const { registerSecret, unregisterSecret } = await import("../src/secretSink.js")
      const opToken = "op-token-DO-NOT-LEAK"
      const stagedPath = stagedPathFor("LEAKTEST")
      const executedCommands: string[] = []

      registerSecret(opToken)
      try {
        const execSpy = makeStagingExecSpy(executedCommands, stagedPath).mockImplementationOnce(
          (_cmd: string, callback: ChannelDelivery) => {
            executedCommands.push(_cmd)
            callback.fail(new Error(`cleanup failed: ${opToken} surfaced in error`))
          }
        )

        const client = makeConnectionWithExecScenario(execSpy)
        const ssh = makeConnectedSsh(client, { user: "deploy" })
        const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true)

        await ssh.downloadFile("/var/log/secure", "/tmp/local-secure")

        await vi.waitFor(() => {
          expect(stderrSpy).toHaveBeenCalled()
        })

        const stderrOutput = stderrSpy.mock.calls.map((args) => String(args[0])).join("")
        expect(stderrOutput).toContain(
          `failed to remove temp directory ${DOWNLOAD_STAGING_DIRECTORY}`
        )
        // The globally-registered secret must NOT appear verbatim in the
        // warning; it must be replaced by the redaction marker.
        expect(stderrOutput).not.toContain(opToken)
        expect(stderrOutput).toContain("[REDACTED]")

        stderrSpy.mockRestore()
      } finally {
        unregisterSecret(opToken)
      }
    })

    it("preserves the original SFTP error when temp-file cleanup fails (R-0000196 regression)", async () => {
      // Regression: cleanupRemoteTempFile previously called this.exec without
      // ignoreExitCode and propagated rm failures. A transient rm error in
      // the finally block would overwrite the original SFTP diagnostic with
      // the misleading rm trace. The fix swallows rm errors and writes a
      // best-effort warning to stderr instead.
      const stagedPath = stagedPathFor("ROOTCLEAN")
      const executedCommands: string[] = []

      const execSpy = makeStagingExecSpy(executedCommands, stagedPath).mockImplementationOnce(
        (_cmd: string, callback: ChannelDelivery) => {
          executedCommands.push(_cmd)
          callback.fail(new Error("cleanup failed unexpectedly"))
        }
      )

      vi.mocked(sftpDownload).mockRejectedValueOnce(new Error("Original SFTP failure"))

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { user: "deploy" })
      const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true)

      await expect(ssh.downloadFile("/var/log/secure", "/tmp/local-secure")).rejects.toThrow(
        "Original SFTP failure"
      )

      const stderrOutput = stderrSpy.mock.calls.map((args) => String(args[0])).join("")
      expect(stderrOutput).toContain(
        `failed to remove temp directory ${DOWNLOAD_STAGING_DIRECTORY}`
      )

      stderrSpy.mockRestore()
    })
  })

  // -------------------------------------------------------------------------
  // constructor — sudoPassword newline validation
  // -------------------------------------------------------------------------

  describe("constructor sudoPassword newline validation", () => {
    it("throws when sudoPassword contains \\n", () => {
      // Arrange & Act & Assert
      expect(
        () =>
          new SshConnectionImpl("1.2.3.4", {
            ports: [22],
            privateKey: "/dev/null",
            sudoPassword: "pass\nword",
            user: "deploy",
          })
      ).toThrow("newline")
    })

    it("throws when sudoPassword contains \\r", () => {
      // Arrange & Act & Assert
      expect(
        () =>
          new SshConnectionImpl("1.2.3.4", {
            ports: [22],
            privateKey: "/dev/null",
            sudoPassword: "pass\rword",
            user: "deploy",
          })
      ).toThrow("newline")
    })

    it("does not throw when sudoPassword contains no newline characters", () => {
      // Arrange & Act & Assert
      expect(
        () =>
          new SshConnectionImpl("1.2.3.4", {
            ports: [22],
            privateKey: "/dev/null",
            sudoPassword: "s3cret-password!",
            user: "deploy",
          })
      ).not.toThrow()
    })

    it("does not throw when sudoPassword is undefined", () => {
      // Arrange & Act & Assert
      expect(
        () =>
          new SshConnectionImpl("1.2.3.4", {
            ports: [22],
            privateKey: "/dev/null",
            user: "deploy",
          })
      ).not.toThrow()
    })
  })

  // -------------------------------------------------------------------------
  // probeSudo
  // -------------------------------------------------------------------------

  describe("probeSudo", () => {
    it("lazily probes sudo on the first privileged exec instead of requiring bootstrap probing", async () => {
      const execSpy = vi
        .fn()
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stdout.send(Buffer.from("ok\n"))
          stream.finish(0)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.exec("echo ok", { silent: true })).resolves.toMatchObject({
        code: 0,
        stdout: "ok\n",
      })

      expect(execSpy).toHaveBeenNthCalledWith(1, "command -v sudo", expect.any(Function))
      // R-0000138: passwordless probe uses `sudo -n true` so it cannot block
      // on a real interactive prompt.
      expect(execSpy).toHaveBeenNthCalledWith(2, "sudo -n true", expect.any(Function))
      expect(execSpy).toHaveBeenNthCalledWith(
        3,
        expect.stringContaining("sudo -n bash -c"),
        expect.any(Function)
      )
      expect(promptTerminal).not.toHaveBeenCalled()
    })

    it("invalidates stale passwordless sudo state when the noninteractive command reports a sudo auth error", async () => {
      vi.mocked(promptTerminal).mockResolvedValueOnce("entered-sudo-password")

      const execSpy = vi
        .fn()
        // Initial probe: sudo exists.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Initial probe: `sudo -n true` succeeds only because a remote sudo
        // timestamp is still fresh.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Later privileged command: the timestamp has expired, so `sudo -n`
        // fails fast instead of hanging on a prompt.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stderr.send(Buffer.from("sudo: a password is required\n"))
          stream.finish(1)
        })
        // Re-probe after invalidation: sudo still exists.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Re-probe after invalidation: no passwordless sudo.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })
        // Interactive validation with the prompted password succeeds.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // The retried caller command now uses the password-backed sudo path.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stdout.send(Buffer.from("recovered\n"))
          stream.finish(0)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.exec("touch /root/file", { silent: true })).rejects.toThrow(
        "sudo: a password is required"
      )

      const internals = ssh as unknown as Record<string, unknown>
      expect(internals.sudoReady).toBe(false)
      expect(internals.passwordlessSudo).toBe(false)
      expect(internals.credentialCachePrimed).toBe(false)

      await expect(ssh.exec("echo recovered", { silent: true })).resolves.toMatchObject({
        code: 0,
        stdout: "recovered\n",
      })

      expect(execSpy).toHaveBeenNthCalledWith(
        3,
        expect.stringContaining("sudo -n bash -c"),
        expect.any(Function)
      )
      expect(execSpy).toHaveBeenNthCalledWith(4, "command -v sudo", expect.any(Function))
      expect(execSpy).toHaveBeenNthCalledWith(5, "sudo -n true", expect.any(Function))
      expect(execSpy).toHaveBeenNthCalledWith(
        7,
        expect.stringContaining("SUDO_PROMPT='' sudo -S bash -c"),
        expect.any(Function)
      )
      expect(promptTerminal).toHaveBeenCalledOnce()
    })

    it("keeps sudo readiness when a noninteractive sudo command fails for a normal command error", async () => {
      const execSpy = vi
        .fn()
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stderr.send(Buffer.from("application failed\n"))
          stream.finish(2)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.exec("false", { silent: true })).rejects.toThrow("application failed")

      const internals = ssh as unknown as Record<string, unknown>
      expect(internals.sudoReady).toBe(true)
      expect(internals.passwordlessSudo).toBe(true)
      expect(promptTerminal).not.toHaveBeenCalled()
    })

    it("uses non-blocking 'sudo -n true' probe so hosts with a real sudo password fail fast (R-0000138 regression)", async () => {
      // Regression: hasPasswordlessSudo previously routed through execPrepared
      // / sudoCommand and—without a cached sudo password—issued the probe via
      // `sudo bash -c true`. On hosts that actually require a sudo password
      // this hung on a real interactive prompt inside the SSH channel until
      // the 10s watchdog fired and recorded auth.log failure entries. The fix
      // runs the probe via execRaw with `sudo -n true`, which exits non-zero
      // in a single round trip without provoking a prompt.
      const execSpy = vi
        .fn()
        // First call: execRaw "command -v sudo" — sudo is installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: passwordless probe — must be `sudo -n true` so it
        // exits non-zero without blocking on a sudo prompt.
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })
      vi.mocked(promptTerminal).mockResolvedValueOnce("entered-sudo-password")

      // Third call: cacheAndValidateSudoPassword runs `sudo -S bash -c true`
      // with the cached password — succeed so the probe completes.
      execSpy.mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(0)
      })

      await expect(ssh.probeSudo()).resolves.toBeUndefined()

      expect(execSpy).toHaveBeenNthCalledWith(1, "command -v sudo", expect.any(Function))
      expect(execSpy).toHaveBeenNthCalledWith(2, "sudo -n true", expect.any(Function))
      // The probe step itself must NOT use `sudo bash -c` (the blocking path).
      expect(execSpy.mock.calls[1][0]).not.toContain("sudo bash -c")
    })

    it("aborts an interactive sudo prompt via abortSignal on the first shutdown signal (regression)", async () => {
      const abortError = new Error("Terminal prompt interrupted by SIGINT")

      vi.mocked(promptTerminal).mockImplementationOnce(
        async (_question: string, _hidden = false, options?: { abortSignal?: AbortSignal }) =>
          new Promise((_, reject) => {
            const abortSignal = options?.abortSignal
            abortSignal?.throwIfAborted()
            abortSignal?.addEventListener(
              "abort",
              () => {
                reject(abortError)
              },
              { once: true }
            )
          })
      )

      const execSpy = vi
        .fn()
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })
      const abortController = new AbortController()
      const probePromise = ssh.probeSudo({ abortSignal: abortController.signal })

      abortController.abort(abortError)

      await expect(probePromise).rejects.toThrow("Terminal prompt interrupted by SIGINT")
      expect(promptTerminal).toHaveBeenCalledOnce()
    })

    it("treats undefined ssh2 close code as exit code 0 in execWithoutSudo (regression)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(undefined)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(
        (ssh as unknown as PrivateSshConnection).execWithoutSudo("true")
      ).resolves.toBeUndefined()
    })

    it("rejects signal-closed execRaw streams instead of treating them as success", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(null, "SIGKILL")
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(
        (ssh as unknown as PrivateSshConnection).execWithoutSudo("true")
      ).rejects.toThrow("Command failed with signal SIGKILL")
    })

    it("truncates execRaw stdout with the capture marker when it exceeds the limit", async () => {
      // After the #86 consolidation execRaw delegates capping to
      // collectStreamOutput: stdout is capped at DEFAULT_MAX_OUTPUT_BYTES and
      // suffixed with the shared capture-truncation marker (instead of the old
      // manual reject-on-overflow path), so the raw path and the sudo path emit
      // one identical truncation output.
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.alloc(DEFAULT_MAX_OUTPUT_BYTES + 1, "a"))
        stream.finish(0)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      const output = await (ssh as unknown as PrivateSshConnection).outputWithoutSudo(
        "printf large-output"
      )

      expect(output.endsWith(CAPTURE_TRUNCATION_MARKER)).toBe(true)
      expect(output).toBe(`${"a".repeat(DEFAULT_MAX_OUTPUT_BYTES)}${CAPTURE_TRUNCATION_MARKER}`)
    })

    it("treats undefined ssh2 close code as exit code 0 in outputWithoutSudo (regression)", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.send(Buffer.from(" hello \n"))
        stream.finish(undefined)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(
        (ssh as unknown as PrivateSshConnection).outputWithoutSudo("echo hello")
      ).resolves.toBe("hello")
    })

    it("treats undefined ssh2 close code as exit code 0 in probeSudo (regression)", async () => {
      const execSpy = vi
        .fn()
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(undefined)
        })
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(undefined)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.probeSudo()).resolves.toBeUndefined()
      expect(promptTerminal).not.toHaveBeenCalled()
    })

    it("primes the remote sudo timestamp so subsequent input-bearing exec calls succeed (R-0000152 regression)", async () => {
      // Regression: sudoCommand previously fail-closed for any exec with
      // caller-provided stdin on hosts that required a sudo password. Once
      // cacheAndValidateSudoPassword has authenticated via `sudo -S`, the
      // remote sudo timestamp is fresh and `sudo -n` can run with caller
      // input on the same channel without sharing stdin with the password.
      vi.mocked(promptTerminal).mockResolvedValueOnce("entered-sudo-password")

      const execSpy = vi
        .fn()
        // Probe: command -v sudo
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Probe: sudo -n true (passwordless probe fails)
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })
        // Validation: SUDO_PROMPT='' sudo -S bash -c 'true'
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Subsequent exec with input: must use sudo -n bash -c
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await ssh.probeSudo()

      // After the validation, the credential cache is primed. Calling exec
      // with caller-provided input must succeed (not fail-closed) and must
      // use the `sudo -n bash -c …` path, NOT `SUDO_PROMPT='' sudo -S`.
      await expect(ssh.exec("base64 -d > /tmp/file", { input: "data" })).resolves.toMatchObject({
        code: 0,
      })

      const inputCommand = execSpy.mock.calls[3][0] as string
      expect(inputCommand).toMatch(/^sudo -n bash -c /v)
      expect(inputCommand).not.toContain("sudo -S")
    })

    it("registers the sudo password in the secret sink during validation (R-0000146 regression)", async () => {
      // Regression: cacheAndValidateSudoPassword wrapped only the direct
      // error message via maskSecrets([password]), so the cause-chain
      // printed by printCauseChain (which only masks sink-registered
      // values) could leak the plaintext password to stderr. The fix
      // wraps the probe in withRegisteredSecrets so the global mask
      // covers any thrown diagnostic for the duration of the probe.
      const { getRegisteredSecrets } = await import("../src/secretSink.js")
      const password = "leak-prone-sudo-pw"
      vi.mocked(promptTerminal).mockResolvedValueOnce(password)

      let registeredDuringProbe: string[] = []
      const execSpy = vi
        .fn()
        // First call: command -v sudo — installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: sudo -n true — passwordless probe fails
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })
        // Third call: sudo -S validation — succeed and snapshot the sink
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          registeredDuringProbe = getRegisteredSecrets()
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await ssh.probeSudo()

      // While the validation runs, the entered password sits in the sink.
      expect(registeredDuringProbe).toContain(password)
      // R-0000785: a successful probe caches the password; the rotation-aware
      // sink registration keeps the value in place until the cache clears.
      expect(getRegisteredSecrets()).toContain(password)

      // Disconnecting clears the cached password and releases the sink entry.
      ssh.disconnect()
      expect(getRegisteredSecrets()).not.toContain(password)
    })

    it("masks the sudo password in the error message when authentication fails (regression)", async () => {
      // Arrange
      const password = "s3cret-pw"
      vi.mocked(promptTerminal).mockResolvedValueOnce(password)

      const execSpy = vi
        .fn()
        // First call: execRaw "command -v sudo" — sudo is installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: passwordless sudo probe — fails (sudo requires a password)
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })
        // Third call: sudo with password — fails with the password in stderr
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.stderr.send(Buffer.from(`Authentication failed: ${password} invalid`))
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act
      const error = await expectRejectedError(ssh.probeSudo())

      // Assert: error is thrown
      expect(error).toBeInstanceOf(Error)
      // The error message must start with the expected prefix
      expect(error.message).toContain("Sudo authentication failed")
      // The plain-text password must NOT appear in the error message
      expect(error.message).not.toContain(password)
      // The password must be replaced with the mask token
      expect(error.message).toContain("[REDACTED]")
    })

    it("throws when the interactively entered sudo password contains \\n (regression)", async () => {
      // Arrange
      vi.mocked(promptTerminal).mockResolvedValueOnce("pass\nword")

      const execSpy = vi
        .fn()
        // First call: execRaw "command -v sudo" — sudo is installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: passwordless sudo probe fails so probeSudo prompts for a password
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act & Assert
      await expect(ssh.probeSudo()).rejects.toThrow("newline")
    })

    it("throws when the interactively entered sudo password contains \\r (regression)", async () => {
      // Arrange
      vi.mocked(promptTerminal).mockResolvedValueOnce("pass\rword")

      const execSpy = vi
        .fn()
        // First call: execRaw "command -v sudo" — sudo is installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(0)
        })
        // Second call: passwordless sudo probe fails so probeSudo prompts for a password
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act & Assert
      await expect(ssh.probeSudo()).rejects.toThrow("newline")
    })

    it("throws 'sudo is not installed' when command -v sudo exits with non-zero code (regression)", async () => {
      // Arrange: execRaw("command -v sudo") returns exit code 1 — sudo is absent
      const execSpy = vi
        .fn()
        // Only call: execRaw "command -v sudo" — sudo is NOT installed
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act & Assert
      await expect(ssh.probeSudo()).rejects.toThrow("sudo is not installed")
      // Verify exactly one exec call was made (command -v sudo only, no further probing)
      expect(execSpy).toHaveBeenCalledOnce()
    })

    it("rejects with timeout error when execRaw stream never closes (regression)", async () => {
      // Arrange
      vi.useFakeTimers()

      // The stream is created but close is never emitted — simulating a hanging command
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Intentionally omit stream.finish( ...) to simulate a hang
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act
      const probePromise = ssh.probeSudo()

      // Register rejection handler before advancing timers to prevent unhandled rejection
      probePromise.catch(() => {
        /* handled below */
      })

      // Trigger the COMMAND_TIMEOUT (120 000 ms) in execRaw
      await vi.advanceTimersByTimeAsync(120_001)

      // Assert
      await expect(probePromise).rejects.toThrow(/Command timed out after 120000ms/v)
    })

    it("closes the late ssh2 stream when execRaw client.exec callback fires after timeout (R-0000025 regression)", async () => {
      // Regression: in execRaw the timer can fire before client.exec invokes its
      // callback. When the stream eventually arrives, the wrapped resolve/reject
      // are no-ops and listener registration would leave the stream open in ssh2.
      // The fix closes the late stream immediately and skips listener registration.
      vi.useFakeTimers()

      let pendingCallback: ChannelDelivery | undefined
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        // Capture the callback so the test can invoke it manually after the timeout fires
        pendingCallback = callback
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // probeSudo -> ensureSudoInstalled -> execRaw is the only execRaw call site,
      // which has a 120 000 ms COMMAND_TIMEOUT.
      const probePromise = ssh.probeSudo()
      probePromise.catch(() => {
        /* handled below */
      })

      // Fire the timeout before ssh2 has invoked its exec callback
      await vi.advanceTimersByTimeAsync(120_001)
      await expect(probePromise).rejects.toThrow(/Command timed out after 120000ms/v)

      // The ssh2 client now finally hands us a stream — it must be closed
      // immediately. No data/close listeners may be attached, otherwise the late
      // stream would accumulate buffered data forever.
      expect(pendingCallback).toBeDefined()
      const lateStream = makeStream()
      const dataListenerSpy = vi.spyOn(lateStream.stdout, "on")
      const stderrListenerSpy = vi.spyOn(lateStream.stderr, "on")
      pendingCallback!(lateStream)

      expect(lateStream.close).toHaveBeenCalledOnce()
      expect(dataListenerSpy).not.toHaveBeenCalled()
      expect(stderrListenerSpy).not.toHaveBeenCalled()
    })

    it("cleans up timeout and pending reject when execRaw client.exec throws synchronously", async () => {
      vi.useFakeTimers()

      const execSpy = vi.fn().mockImplementation(() => {
        throw new Error("ssh2 exec failed before callback")
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })
      const pendingRejects = (ssh as unknown as Record<string, unknown>).pendingRejects as Set<
        (reason: Error) => void
      >

      await expect(ssh.probeSudo()).rejects.toThrow("ssh2 exec failed before callback")

      expect(pendingRejects.size).toBe(0)
      expect(vi.getTimerCount()).toBe(0)
    })

    it("rejects immediately when disconnectTransport() is called while execRaw is pending — R-005 regression", async () => {
      // Regression: execRaw did not register its wrappedReject in pendingRejects,
      // so a disconnect during an ongoing execRaw call would never settle the
      // Promise. The caller (ensureSudoInstalled / probeSudo) would hang until the
      // 120-second COMMAND_TIMEOUT expired instead of failing fast.
      //
      // Fix: execRaw now registers wrappedReject in pendingRejects, exactly as
      // exec() does. disconnectTransport() iterates pendingRejects and rejects all
      // of them, so the Promise settles immediately.

      // Arrange: exec callback receives the stream but the stream never emits 'close'
      // — the execRaw Promise stays pending until something externally rejects it.
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        // Intentionally omit stream.finish( ...) to keep execRaw pending
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // Act: start probeSudo (which internally calls ensureSudoInstalled → execRaw)
      const probePromise = ssh.probeSudo()

      // Attach rejection handler early so the unhandled-rejection detector does not
      // fire before the assertion below.
      probePromise.catch(() => {
        /* handled below */
      })

      // Assert precondition: execRaw must have been called and pendingRejects must
      // contain the registered wrappedReject — if the set is empty the bug is present.
      const pendingRejects = (ssh as unknown as Record<string, unknown>).pendingRejects as Set<
        (reason: Error) => void
      >
      expect(pendingRejects.size).toBe(1)

      // Simulate a disconnect while execRaw is waiting for the stream to close.
      // disconnectTransport() is private — call it via the public disconnect() API.
      ssh.disconnect()

      // The Promise must reject immediately with "SSH connection closed", not after
      // 120 000 ms (COMMAND_TIMEOUT).  No fake timers needed — if pendingRejects was
      // empty the Promise would never settle here and the test would time out.
      await expect(probePromise).rejects.toThrow("SSH connection closed")

      // After disconnect the pendingRejects set must have been cleared.
      expect(pendingRejects.size).toBe(0)
    })

    it("rejects when the execRaw stream emits 'error' (R-0000089 regression)", async () => {
      // Regression: execRaw did not listen for `error` on the stream, so an
      // EPIPE during the sudo-probe path would crash the process via an
      // unhandled `error` event. The fix attaches error listeners on both the
      // stream and its stderr channel that clear the timer and reject.
      const epipeError = new Error("write EPIPE")
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stdout.fail(epipeError)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.probeSudo()).rejects.toThrow("write EPIPE")
    })

    it("rejects when execRaw stream.stderr emits 'error' (R-0000089 regression)", async () => {
      // Regression: execRaw did not listen for `error` on stream.stderr; ssh2
      // forwards channel errors there too, so the process would crash. The
      // fix mirrors collectStreamOutput by attaching an error listener that
      // rejects via the wrapped reject path.
      const stderrError = new Error("stderr channel error")
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.stderr.fail(stderrError)
      })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      await expect(ssh.probeSudo()).rejects.toThrow("stderr channel error")
    })

    it("caches a failed sudo probe so subsequent exec calls do not re-prompt (R-0000145 regression)", async () => {
      // Regression: when probeSudo failed (e.g. sudo not installed), the next
      // ensureSudoReady call would launch a fresh probe and re-prompt the
      // user, producing an effective prompt loop on hosts without working
      // sudo. The fix records the failure reason and re-throws it on
      // subsequent calls without re-running the probe.
      const execSpy = vi
        .fn()
        // First exec call: command -v sudo — sudo NOT installed (exit 1)
        .mockImplementationOnce((_command: string, callback: ChannelDelivery) => {
          const stream = makeStream()
          callback(stream)
          stream.finish(1)
        })

      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })

      // First exec: probe runs and fails with "sudo is not installed".
      await expect(ssh.exec("whoami")).rejects.toThrow("sudo is not installed")
      expect(execSpy).toHaveBeenCalledOnce()
      expect(promptTerminal).not.toHaveBeenCalled()

      // Second exec: must rethrow the cached reason WITHOUT re-running the
      // probe and WITHOUT prompting for a sudo password.
      await expect(ssh.exec("whoami")).rejects.toThrow("sudo is not installed")
      expect(execSpy).toHaveBeenCalledOnce()
      expect(promptTerminal).not.toHaveBeenCalled()
    })

    it("clears the cached sudo probe reason when the transport disconnects so a reconnect to a working host re-probes (R-0000258 regression)", () => {
      // Regression: disconnectTransport (used internally by reconnect() and
      // updateHost-after-reboot paths) did NOT reset sudoProbeFailedReason.
      // After a successful reconnect to a different host with working sudo,
      // ensureSudoReady would still throw the cached probe failure from the
      // previous host. The fix mirrors the public disconnect() semantics in
      // the internal teardown path.
      const ssh = makeConnectedSsh(makeConnectionWithClose(vi.fn()), {
        sudoPassword: null,
        user: "deploy",
      })
      const internals = ssh as unknown as Record<string, unknown>
      // Simulate a previous probe failure plus stale sudo flags.
      internals.sudoProbeFailedReason = new Error("sudo is not installed")
      internals.sudoReady = true
      internals.credentialCachePrimed = true
      internals.passwordlessSudo = true

      // Simulate disconnectTransport (the internal teardown reconnect()
      // performs before opening a new transport on a different host).
      ;(ssh as unknown as { disconnectTransport: () => void }).disconnectTransport()

      expect(internals.sudoProbeFailedReason).toBeNull()
      expect(internals.sudoReady).toBe(false)
      expect(internals.credentialCachePrimed).toBe(false)
      expect(internals.passwordlessSudo).toBe(false)
    })

    it("propagates exec callback errors from test()", async () => {
      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        callback.fail(new Error("channel open failed"))
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client)

      await expect(ssh.test("test -f /etc/passwd")).rejects.toThrow("channel open failed")
    })

    // R-0000785: when `cacheAndValidateSudoPassword` rotates the cached
    // password, the previous registration in the process-wide secret sink
    // must be released before the new value enters the sink. Otherwise the
    // orphaned counter keeps masking the now-irrelevant old password while
    // the fresh value is missing from the sink, leaking through diagnostics.
    it("rotates the cached sudo password registration in the global secret sink (R-0000785)", async () => {
      const { clearRegisteredSecrets, getRegisteredSecrets } = await import("../src/secretSink.js")
      clearRegisteredSecrets()

      const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
        const stream = makeStream()
        callback(stream)
        stream.finish(0)
      })
      const client = makeConnectionWithExecScenario(execSpy)
      const ssh = makeConnectedSsh(client, { sudoPassword: null, user: "deploy" })
      const internals = ssh as unknown as {
        cacheAndValidateSudoPassword: (password: string) => Promise<void>
        clearCachedPassword: () => void
      }

      await internals.cacheAndValidateSudoPassword("first-cached-password")
      expect(getRegisteredSecrets()).toContain("first-cached-password")

      await internals.cacheAndValidateSudoPassword("second-cached-password")
      const afterRotation = getRegisteredSecrets()
      expect(afterRotation).toContain("second-cached-password")
      expect(afterRotation).not.toContain("first-cached-password")

      internals.clearCachedPassword()
      expect(getRegisteredSecrets()).not.toContain("second-cached-password")
    })
  })

  // -------------------------------------------------------------------------
  // tryConnectOnPorts — hostVerifier and strictHostKeyChecking propagation
  // -------------------------------------------------------------------------

  describe("tryConnectOnPorts (hostVerifier + strictHostKeyChecking)", () => {
    // Re-establish the buildHostVerifier mock return value after each resetAllMocks() call.
    // vi.resetAllMocks() wipes mockReturnValue, causing destructuring of the result to throw.
    beforeEach(async () => {
      const knownHosts = await import("../src/knownHosts.js")
      vi.mocked(knownHosts.buildHostVerifier).mockResolvedValue({})
      vi.mocked(connectTransport).mockResolvedValue()
      const fsp = await import("node:fs/promises")
      vi.mocked(fsp.readFile).mockResolvedValue(Buffer.from("fake-private-key"))
    })

    it("calls buildHostVerifier with default mode 'yes' when strictHostKeyChecking is not set", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22] })

      await ssh.connect()

      expect(buildHostVerifier).toHaveBeenCalledWith(
        "yes",
        { host: "1.2.3.4", port: 22 },
        {
          // R-0000479: SshConnectionImpl threads its per-instance HostKeyCache.
          cache: expect.any(Map),
          expectedHostFingerprint: undefined,
          expectedHostPublicKey: undefined,
        }
      )
    })

    it("calls buildHostVerifier with mode 'no' when strictHostKeyChecking is 'no'", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const config = {
        ports: [22],
        privateKey: "/dev/null",
        strictHostKeyChecking: "no" as const,
        user: "root",
      }
      const ssh = new SshConnectionImpl("1.2.3.4", config)

      await ssh.connect()

      expect(buildHostVerifier).toHaveBeenCalledWith(
        "no",
        { host: "1.2.3.4", port: 22 },
        {
          cache: expect.any(Map),
          expectedHostFingerprint: undefined,
          expectedHostPublicKey: undefined,
        }
      )
    })

    it("calls buildHostVerifier with mode 'yes' when strictHostKeyChecking is 'yes'", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const config = {
        ports: [22],
        privateKey: "/dev/null",
        strictHostKeyChecking: "yes" as const,
        user: "root",
      }
      const ssh = new SshConnectionImpl("1.2.3.4", config)

      await ssh.connect()

      expect(buildHostVerifier).toHaveBeenCalledWith(
        "yes",
        { host: "1.2.3.4", port: 22 },
        {
          cache: expect.any(Map),
          expectedHostFingerprint: undefined,
          expectedHostPublicKey: undefined,
        }
      )
    })

    it("passes expected host trust anchors to buildHostVerifier", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const ssh = new SshConnectionImpl("1.2.3.4", {
        expectedHostFingerprint: "SHA256:trusted-fingerprint",
        expectedHostPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItrusted",
        ports: [22],
        privateKey: "/dev/null",
        user: "root",
      })

      await ssh.connect()

      expect(buildHostVerifier).toHaveBeenCalledWith(
        "yes",
        { host: "1.2.3.4", port: 22 },
        {
          cache: expect.any(Map),
          expectedHostFingerprint: "SHA256:trusted-fingerprint",
          expectedHostPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItrusted",
        }
      )
    })

    it("exposes the verified host public key when a verifier-backed session accepts the host key", async () => {
      const algorithm = Buffer.from("ssh-ed25519")
      const algorithmLength = Buffer.alloc(4)
      algorithmLength.writeUInt32BE(algorithm.length)
      const acceptedHostKey = Buffer.concat([
        algorithmLength,
        algorithm,
        Buffer.from("accepted-host-key"),
      ])
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier).mockResolvedValue({
        hostVerifier: vi.fn().mockReturnValue(true),
      })
      vi.mocked(connectTransport).mockImplementationOnce(
        async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(acceptedHostKey)
          await Promise.resolve()
        }
      )

      const ssh = new SshConnectionImpl("1.2.3.4", {
        expectedHostFingerprint: "SHA256:trusted-fingerprint",
        ports: [22],
        privateKey: "/dev/null",
        user: "root",
      })

      await ssh.connect()

      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(
        `ssh-ed25519 ${acceptedHostKey.toString("base64")}`
      )
    })

    it("passes a wrapped hostVerifier that delegates to buildHostVerifier's verifier", async () => {
      const fakeVerifier = vi.fn().mockReturnValue(true)
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier).mockResolvedValue({ hostVerifier: fakeVerifier })

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22] })

      await ssh.connect()

      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      // The hostVerifier is now a wrapper that delegates to the original
      expect(callArgs.verifyHostKey).not.toBe(fakeVerifier)
      expect(callArgs.verifyHostKey).toBeTypeOf("function")
      // Calling the wrapper should invoke the original verifier
      const testKey = Buffer.from("test-key")
      await callArgs.verifyHostKey(testKey)
      expect(fakeVerifier).toHaveBeenCalledWith(testKey)
    })

    it("calls buildHostVerifier once per port when connecting across multiple ports", async () => {
      vi.mocked(connectTransport)
        .mockRejectedValueOnce(new Error("Connection refused on port 22"))
        .mockResolvedValueOnce()

      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })

      await ssh.connect()

      // One call per port attempted (22 failed, 2222 succeeded)
      expect(buildHostVerifier).toHaveBeenCalledTimes(2)
      expect(buildHostVerifier).toHaveBeenNthCalledWith(
        1,
        "yes",
        { host: "1.2.3.4", port: 22 },
        {
          // R-0000479: SshConnectionImpl threads its per-instance HostKeyCache
          // through the options bag rather than as a separate argument.
          cache: expect.any(Map),
          expectedHostFingerprint: undefined,
          expectedHostPublicKey: undefined,
        }
      )
      expect(buildHostVerifier).toHaveBeenNthCalledWith(
        2,
        "yes",
        { host: "1.2.3.4", port: 2222 },
        {
          cache: expect.any(Map),
          expectedHostFingerprint: undefined,
          expectedHostPublicKey: undefined,
        }
      )
    })

    it("passes a wrapper hostVerifier even when mode is 'no' (for host-key pinning)", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      // mode "no" returns empty object — no hostVerifier from buildHostVerifier
      vi.mocked(buildHostVerifier).mockResolvedValue({})

      const config = {
        ports: [22],
        privateKey: "/dev/null",
        strictHostKeyChecking: "no" as const,
        user: "root",
      }
      const ssh = new SshConnectionImpl("1.2.3.4", config)

      await ssh.connect()

      const [callArgs] = vi.mocked(connectTransport).mock.calls[0]
      // The wrapper is always present for host-key pinning, even without an original verifier
      expect(callArgs.verifyHostKey).toBeTypeOf("function")
    })

    it("does not expose a verified host public key when no verifier-backed trust check ran", async () => {
      const hostKey = Buffer.from("accepted-without-verifier")
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier).mockResolvedValue({})
      vi.mocked(connectTransport).mockImplementationOnce(
        async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(hostKey)
          await Promise.resolve()
        }
      )

      const ssh = new SshConnectionImpl("1.2.3.4", {
        ports: [22],
        privateKey: "/dev/null",
        strictHostKeyChecking: "no",
        user: "root",
      })

      await ssh.connect()

      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBeUndefined()
    })

    it("awaits pendingPersist when accept-new sets it during host verification", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      let resolvePersist: (() => void) | undefined
      const pendingPersist = new Promise<void>((resolve) => {
        resolvePersist = resolve
      })
      const verifierResult: {
        hostVerifier: (key: Buffer) => boolean
        pendingPersist?: Promise<void>
      } = {
        hostVerifier: vi.fn((key: Buffer) => {
          verifierResult.pendingPersist = pendingPersist
          return key.length > 0
        }),
      }
      vi.mocked(buildHostVerifier).mockResolvedValue(verifierResult)
      vi.mocked(connectTransport).mockImplementationOnce(
        async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(Buffer.from("accepted-host-key"))
          await Promise.resolve()
        }
      )

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22] })
      let connected = false
      const connectPromise = ssh.connect().then(() => {
        connected = true
      })

      await Promise.resolve()
      await Promise.resolve()
      expect(connected).toBe(false)

      resolvePersist?.()
      await connectPromise
      expect(connected).toBe(true)
    })

    it("handles client error events while persisting an accepted host key", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const transitionError = new Error("socket closed during host-key persist")
      let emitThrew = false
      const commitAcceptedHostKey = vi.fn(async () => {
        const client = attempts.at(-1)!
        try {
          client.disconnect(new TransportError("CONNECT_FAILED", transitionError))
        } catch {
          emitThrew = true
        }
        await Promise.resolve()
      })
      vi.mocked(buildHostVerifier)
        .mockResolvedValueOnce({
          commitAcceptedHostKey,
          hostVerifier: vi.fn().mockReturnValue(true),
        })
        .mockResolvedValueOnce({
          commitAcceptedHostKey: vi.fn().mockResolvedValue(undefined),
          hostVerifier: vi.fn().mockReturnValue(true),
        })
      vi.mocked(connectTransport).mockResolvedValue()
      vi.mocked(closeTransport).mockClear()

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })
      await ssh.connect()

      expect(emitThrew).toBe(false)
      expect(commitAcceptedHostKey).toHaveBeenCalledOnce()
      expect(connectTransport).toHaveBeenCalledTimes(2)
      expect(closeTransport).toHaveBeenCalledOnce()
    })

    it("captures client errors emitted immediately after ready before registration", async () => {
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const transitionError = new Error("socket closed after ready")
      let emitThrew = false
      vi.mocked(buildHostVerifier).mockResolvedValue({
        hostVerifier: vi.fn().mockReturnValue(true),
      })
      vi.mocked(connectTransport)
        .mockImplementationOnce(async () => {
          try {
            attempts.at(-1)!.disconnect(new TransportError("CONNECT_FAILED", transitionError))
          } catch {
            emitThrew = true
          }
          await Promise.resolve()
        })
        .mockResolvedValueOnce()
      vi.mocked(closeTransport).mockClear()

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })
      await ssh.connect()

      expect(emitThrew).toBe(false)
      expect(connectTransport).toHaveBeenCalledTimes(2)
      expect(closeTransport).toHaveBeenCalledOnce()
      expect(ssh.getConnectionInfo().port).toBe(2222)
    })

    it("commits host-key trust only for the port that completes the SSH handshake", async () => {
      const firstKey = makeWireHostKey("ssh-ed25519", "failed-port-key")
      const secondKey = makeWireHostKey("ssh-ed25519", "successful-port-key")
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier).mockResolvedValue({
        hostVerifier: vi.fn().mockReturnValue(true),
      })
      vi.mocked(connectTransport)
        .mockImplementationOnce(async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(firstKey)
          await Promise.resolve()
          throw new Error("first port failed after host verification")
        })
        .mockImplementationOnce(async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(secondKey)
          await Promise.resolve()
        })

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })

      await ssh.connect()

      expect(ssh.getConnectionInfo().verifiedHostPublicKey).toBe(
        `ssh-ed25519 ${secondKey.toString("base64")}`
      )
      expect((ssh as unknown as { pinnedHostKey: Buffer | null }).pinnedHostKey).toStrictEqual(
        secondKey
      )
    })

    it("defers accept-new persistence until a port completes the SSH handshake", async () => {
      const firstCommitAcceptedHostKey = vi.fn().mockResolvedValue(undefined)
      const secondCommitAcceptedHostKey = vi.fn().mockResolvedValue(undefined)
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      vi.mocked(buildHostVerifier)
        .mockResolvedValueOnce({
          commitAcceptedHostKey: firstCommitAcceptedHostKey,
          hostVerifier: vi.fn().mockReturnValue(true),
        })
        .mockResolvedValueOnce({
          commitAcceptedHostKey: secondCommitAcceptedHostKey,
          hostVerifier: vi.fn().mockReturnValue(true),
        })
      vi.mocked(connectTransport)
        .mockImplementationOnce(async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(makeWireHostKey("ssh-ed25519", "failed-port-key"))
          await Promise.resolve()
          throw new Error("first port failed after host verification")
        })
        .mockImplementationOnce(async ({ verifyHostKey: hostVerifier }) => {
          await hostVerifier(makeWireHostKey("ssh-ed25519", "successful-port-key"))
          await Promise.resolve()
        })

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })

      await ssh.connect()

      expect(firstCommitAcceptedHostKey).not.toHaveBeenCalled()
      expect(secondCommitAcceptedHostKey).toHaveBeenCalledOnce()
    })

    it("cleans up exactly once when commitAcceptedHostKey fails after a successful handshake (R-0000198 regression)", async () => {
      // Regression: when connectTransport resolved on port A but
      // commitAcceptedHostKey then threw (e.g. ENOSPC on the known_hosts
      // append), the outer catch in tryConnectOnPorts called
      // closeTransport on a client whose lifecycle was already
      // governed elsewhere — and connectTransport did NOT invoke cleanup
      // for ports it had already failed. The fix flips the responsibility:
      // the inner connect handles cleanup on its own rejection paths, and
      // the outer catch only cleans up when a downstream step fails on an
      // established (but unregistered) client. Net effect: exactly one
      // cleanup per failed iteration.
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const failingCommit = vi.fn().mockRejectedValue(new Error("ENOSPC: known_hosts full"))
      const succeedingCommit = vi.fn().mockResolvedValue(undefined)
      vi.mocked(buildHostVerifier)
        .mockResolvedValueOnce({
          commitAcceptedHostKey: failingCommit,
          hostVerifier: vi.fn().mockReturnValue(true),
        })
        .mockResolvedValueOnce({
          commitAcceptedHostKey: succeedingCommit,
          hostVerifier: vi.fn().mockReturnValue(true),
        })
      vi.mocked(connectTransport).mockResolvedValue()
      vi.mocked(closeTransport).mockClear()

      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22, 2222] })

      await ssh.connect()

      // First port: connectTransport resolved, commit threw, outer catch
      // performs the single cleanup. Second port: success path, no cleanup.
      expect(closeTransport).toHaveBeenCalledTimes(1)
      expect(succeedingCommit).toHaveBeenCalledOnce()
    })

    it("rethrows the original commit-failure cause even when an abort signal fires concurrently (R-0000256 regression)", async () => {
      // Regression: when commitAcceptedHostKey threw (e.g. TOFU persist
      // failure during graceful shutdown) and the prompt abort signal fired
      // simultaneously, the outer catch in tryConnectOnPorts checked the
      // abort first and overwrote the actual diagnostic with
      // "SSH operation aborted". The fix orders the catch so that
      // post-handshake commit failures rethrow with the original error as
      // cause BEFORE the abort path runs.
      const { buildHostVerifier } = await import("../src/knownHosts.js")
      const persistError = new Error("ENOSPC: known_hosts append failed")
      const failingCommit = vi.fn().mockRejectedValue(persistError)
      vi.mocked(buildHostVerifier).mockResolvedValueOnce({
        commitAcceptedHostKey: failingCommit,
        hostVerifier: vi.fn().mockReturnValue(true),
      })
      vi.mocked(connectTransport).mockResolvedValue()

      const abortController = new AbortController()
      const ssh = makeSshInstance({ host: "1.2.3.4", ports: [22] })
      // Inject the abort signal before connect so the catch path observes it.
      ;(ssh as unknown as { promptAbortSignal?: AbortSignal }).promptAbortSignal =
        abortController.signal
      // Fire the abort BEFORE invoking connect, simulating a graceful shutdown
      // racing with the persist failure inside tryConnectOnPorts.
      abortController.abort(new Error("SSH operation aborted"))

      let caughtError: unknown
      try {
        await ssh.connect()
      } catch (error) {
        caughtError = error
      }

      // The caller must see the actual persist-failure message, not the
      // abort reason that would otherwise mask the diagnostic.
      expect(caughtError).toBeInstanceOf(Error)
      expect((caughtError as Error).message).toContain("ENOSPC")
      expect((caughtError as Error).message).not.toContain("SSH operation aborted")
      expect((caughtError as Error).cause).toBe(persistError)
    })
  })
})

// ---------------------------------------------------------------------------
// Session channel cap (issue #178)
// ---------------------------------------------------------------------------

/**
 * The documented per-connection channel cap from `ssh.ts`. Deliberately
 * duplicated rather than exported: the value is part of the contract described
 * in `docs/user-guide/troubleshooting.md`, so changing it should break a test
 * and force the documentation to be revisited.
 */
const EXPECTED_SESSION_CHANNEL_CAP = 4

/** Flush every pending microtask and immediate callback. */
async function flushPending(): Promise<void> {
  await new Promise<void>((resolve) => {
    setImmediate(resolve)
  })
}

function makeReadySsh(client: FakeTransportConnection): SshConnectionImpl {
  const ssh = makeConnectedSsh(client, { user: "deploy" })
  ;(ssh as unknown as Record<string, unknown>).cachedSudoPassword = null
  ;(ssh as unknown as Record<string, unknown>).sudoReady = true
  return ssh
}

const failOnce = (_command: string, callback: ChannelDelivery): void => {
  callback.fail(new Error("boom"))
}

const succeed = (_command: string, callback: ChannelDelivery): void => {
  const stream = makeStream()
  callback(stream)
  setImmediate(() => {
    stream.finish(0)
  })
}

describe("SshConnectionImpl session channel cap", () => {
  it("never holds more concurrent session channels open than the cap", async () => {
    // Issue #178: `exec` opens one ssh2 session channel each, and OpenSSH caps
    // them per connection via MaxSessions (default 10). Module fan-outs used to
    // issue 8 at once and exhausted the ceiling on archives with many members.
    let concurrent = 0
    let peak = 0
    const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
      concurrent += 1
      peak = Math.max(peak, concurrent)
      const stream = makeStream()
      callback(stream)
      setImmediate(() => {
        concurrent -= 1
        stream.finish(0)
      })
    })
    const ssh = makeReadySsh(makeConnectionWithExecScenario(execSpy))

    const requestCount = 12
    const results = await Promise.all(
      Array.from({ length: requestCount }, async (_value, index) =>
        ssh.exec(`echo ${String(index)}`, { silent: true })
      )
    )

    expect(results).toHaveLength(requestCount)
    expect(execSpy).toHaveBeenCalledTimes(requestCount)
    expect(peak).toBe(EXPECTED_SESSION_CHANNEL_CAP)
  })

  it("runs callers queued behind the cap against the reconnected client", async () => {
    // The wait can outlive a reconnect, so a queued caller must resolve the
    // client after acquiring its slot. Capturing it beforehand would hand the
    // waiter the client `reconnect()` already replaced.
    const heldStreams: FakeExecChannel[] = []
    const firstExec = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
      const stream = makeStream()
      heldStreams.push(stream)
      callback(stream)
    })
    const secondExec = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
      const stream = makeStream()
      callback(stream)
      setImmediate(() => {
        stream.finish(0)
      })
    })

    const ssh = makeReadySsh(makeConnectionWithExecScenario(firstExec))
    const requestCount = EXPECTED_SESSION_CHANNEL_CAP * 2
    const pending = Array.from({ length: requestCount }, async (_value, index) =>
      ssh.exec(`echo ${String(index)}`, { silent: true })
    )

    await flushPending()
    // Exactly the cap is in flight; the rest are queued on the semaphore.
    expect(firstExec).toHaveBeenCalledTimes(EXPECTED_SESSION_CHANNEL_CAP)

    // Reconnect underneath the queued callers, then let the in-flight ones finish.
    ;(
      ssh as unknown as {
        registerConnectedClient: (connection: TransportConnection, port: number) => void
      }
    ).registerConnectedClient(makeConnectionWithExecScenario(secondExec), 22)
    for (const stream of heldStreams) stream.finish(0)

    await expect(Promise.all(pending)).resolves.toHaveLength(requestCount)
    expect(secondExec).toHaveBeenCalledTimes(EXPECTED_SESSION_CHANNEL_CAP)
  })

  it("releases the slot when a command fails so later callers still run", async () => {
    // The first `cap` calls fail, the rest succeed. Queued as one-shot
    // implementations rather than a branch inside the spy, so the test stays
    // free of conditionals.
    const execSpy = vi.fn().mockImplementation(succeed)
    for (const _slot of Array.from({ length: EXPECTED_SESSION_CHANNEL_CAP })) {
      execSpy.mockImplementationOnce(failOnce)
    }
    const ssh = makeReadySsh(makeConnectionWithExecScenario(execSpy))

    const settled = await Promise.allSettled(
      Array.from({ length: EXPECTED_SESSION_CHANNEL_CAP * 2 }, async (_value, index) =>
        ssh.exec(`echo ${String(index)}`, { silent: true })
      )
    )

    // A leaked slot would leave the trailing calls pending forever, so the mere
    // fact that all of them settled is the assertion that matters here.
    expect(settled.filter((entry) => entry.status === "rejected")).toHaveLength(
      EXPECTED_SESSION_CHANNEL_CAP
    )
    expect(settled.filter((entry) => entry.status === "fulfilled")).toHaveLength(
      EXPECTED_SESSION_CHANNEL_CAP
    )
  })

  it("names MaxSessions when the server refuses a session channel, with the command masked", async () => {
    const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
      callback.fail(
        new TransportError(
          "CHANNEL_OPEN_FAILED",
          new Error("(SSH) Channel open failure: open failed")
        )
      )
    })
    const ssh = makeReadySsh(makeConnectionWithExecScenario(execSpy))

    const error = await expectRejectedError(
      ssh.exec("echo hunter2-token", { secrets: ["hunter2-token"], silent: true })
    )

    expect(error.message).toContain("Channel open failure")
    expect(error.message).toContain("MaxSessions")
    expect(error.message).toContain(String(EXPECTED_SESSION_CHANNEL_CAP))
    // R-0000667: the added diagnosis must not widen what a failure discloses.
    expect(error.message).not.toContain("hunter2-token")
  })

  it("leaves an unrelated exec error untouched", async () => {
    const execSpy = vi.fn().mockImplementation((_command: string, callback: ChannelDelivery) => {
      callback.fail(new Error("some other transport problem"))
    })
    const ssh = makeReadySsh(makeConnectionWithExecScenario(execSpy))

    const error = await expectRejectedError(ssh.exec("echo hi", { silent: true }))

    expect(error.message).toBe("some other transport problem")
    expect(error.message).not.toContain("MaxSessions")
  })
})

// ---------------------------------------------------------------------------
// validateMktempPath
// ---------------------------------------------------------------------------

describe("validateMktempPath", () => {
  it("accepts a normal mktemp path", () => {
    expect(() =>
      validateMktempPath("/tmp", "/tmp/paratix-write.ABCDEF", "paratix-write")
    ).not.toThrow()
  })

  it("rejects an embedded LF in the mktemp output", () => {
    expect(() =>
      validateMktempPath("/tmp", "/tmp/paratix-write.AB\nCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp output/v)
  })

  it("rejects an embedded CR in the mktemp output (R-0000155 regression)", () => {
    // Regression: validateMktempPath only blocked LF. A remote host emitting
    // CRLF or a misconfigured shell that smuggled a stray CR into the path
    // could otherwise inject control characters that break downstream
    // argument parsing.
    expect(() =>
      validateMktempPath("/tmp", "/tmp/paratix-write.AB\rCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp output/v)
  })

  it("rejects an mktemp output that does not match the expected prefix", () => {
    expect(() =>
      validateMktempPath("/tmp", "/var/tmp/paratix-write.ABCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp output/v)
  })

  it("rejects an mktemp output that ends with a slash", () => {
    expect(() => validateMktempPath("/tmp", "/tmp/paratix-write.ABCDEF/", "paratix-write")).toThrow(
      /Unexpected mktemp output/v
    )
  })

  it("rejects a directory with a trailing slash (R-0000202)", () => {
    expect(() => validateMktempPath("/tmp/", "/tmp/paratix-write.ABCDEF", "paratix-write")).toThrow(
      /Unexpected mktemp directory/v
    )
  })

  it("rejects a directory containing a newline (R-0000202)", () => {
    expect(() =>
      validateMktempPath("/tmp\nfoo", "/tmp\nfoo/paratix-write.ABCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp directory/v)
  })

  it("rejects a directory containing a carriage return (R-0000202)", () => {
    expect(() =>
      validateMktempPath("/tmp\rfoo", "/tmp\rfoo/paratix-write.ABCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp directory/v)
  })

  it("rejects a directory containing a backslash (R-0000202)", () => {
    expect(() =>
      validateMktempPath("/tmp\\foo", "/tmp\\foo/paratix-write.ABCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp directory/v)
  })

  it("rejects a directory containing double slashes (R-0000202)", () => {
    expect(() =>
      validateMktempPath("/tmp//foo", "/tmp//foo/paratix-write.ABCDEF", "paratix-write")
    ).toThrow(/Unexpected mktemp directory/v)
  })

  it("rejects an empty directory (R-0000202)", () => {
    expect(() => validateMktempPath("", "/paratix-write.ABCDEF", "paratix-write")).toThrow(
      /Unexpected mktemp directory/v
    )
  })

  it("accepts the root directory as a special case", () => {
    expect(() => validateMktempPath("/", "/paratix-write.ABCDEF", "paratix-write")).not.toThrow()
  })
})

describe("transport public error compatibility", () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  it("rejects a pending public exec with the identical raw disconnect error", async () => {
    const client = new FakeTransportConnection({
      execute: vi.fn(),
      onClose: vi.fn(),
    })
    const ssh = makeConnectedSsh(client)
    const raw = Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })
    const pending = ssh.exec("sleep infinity", { silent: true })
    const failure = pending.catch((error: unknown) => error)
    await vi.waitFor(() => {
      expect(client.exec).toHaveBeenCalledOnce()
    })
    client.disconnect(new TransportError("DISCONNECTED", raw))
    client.disconnect()
    expect(await failure).toBe(raw)
  })

  it("keeps the identical raw error as the channel refusal cause", async () => {
    const raw = Object.assign(new Error("(SSH) Channel open failure: open failed"), { code: 1 })
    const exec = vi.fn((_command: string, callback: ChannelDelivery) => {
      callback.fail(new TransportError("CHANNEL_OPEN_FAILED", raw))
    })
    const ssh = makeConnectedSsh(makeConnectionWithExecScenario(exec))
    const error = await expectRejectedError(ssh.exec("true", { silent: true }))
    expect(error.cause).toBe(raw)
    expect(error.message).toContain("the SSH server refused a new session channel")
  })

  it("preserves the public exec error message and errno code", async () => {
    const raw = Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })
    const exec = vi.fn((_command: string, callback: ChannelDelivery) => {
      callback.fail(new TransportError("INTERNAL", raw))
    })
    const ssh = makeConnectedSsh(makeConnectionWithExecScenario(exec))
    const error = await expectRejectedError(ssh.exec("true", { silent: true }))
    expect(error).toBe(raw)
    expect(error.message).toBe("read ECONNRESET")
    expect(Reflect.get(error, "code")).toBe("ECONNRESET")
  })

  it("collects data and exit once when a transport only returns a Promise", async () => {
    const stream = makeStream()
    const exec = vi.fn((_command: string, callback: ChannelDelivery) => {
      callback(stream)
      stream.stdout.send(Buffer.from("out"))
      stream.stderr.send(Buffer.from("err"))
      stream.finish(0)
    })
    const client = new FakeTransportConnection({ execute: exec, promiseOnly: true })
    const ssh = makeConnectedSsh(client)
    const result = await ssh.exec("true", { input: "payload", silent: true })
    expect(result).toStrictEqual({ code: 0, stderr: "err", stdout: "out" })
    expect(stream.stdin.end).toHaveBeenCalledExactlyOnceWith("payload")
    expect(exec).toHaveBeenCalledOnce()
  })
})
