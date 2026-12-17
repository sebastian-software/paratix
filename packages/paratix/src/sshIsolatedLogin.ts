/**
 * Isolated login check for `ssh.verifyLogin` (issue #315).
 *
 * The check opens a fresh SSH connection next to the main session, offers
 * exactly one identity (a private key file, optionally with its passphrase)
 * and closes the connection again in every path. Its promises are enforced
 * here, on the CLI side, not in the module:
 *
 * - no agent, no agent forwarding, no password and no certificate reach the
 *   transport, because the native binding prefers an agent when both are set;
 * - only the port the main session is connected to, with exactly one attempt:
 *   repeated failed logins could trigger fail2ban or sshguard and lock out the
 *   existing access;
 * - the host check of the server definition plus a pin on the raw host key
 *   bound to the main session, so the check always talks to the same host,
 *   also with `strictHostKeyChecking: "no"` and without pins; nothing is
 *   written to `known_hosts`;
 * - `id -un` and the sudo test run unwrapped on the check connection, never
 *   through the main session's sudo wrapper or its interactive sudo prompt;
 * - no command runs unless the server accepted the expected key (not a
 *   certificate), because a foreign key's `command=` would run instead;
 * - the sudo test runs only for the server definition's account and only when
 *   `id -un` printed that account, with the run-known sudo password on stdin
 *   or as `sudo -n true`; module code never sees the password.
 */
import { timingSafeEqual } from "node:crypto"

import type {
  IsolatedLoginFailureReason,
  IsolatedLoginOutcome,
  IsolatedLoginRequest,
} from "./sshInternalAccess.js"
import type { Transport, TransportConnection } from "./transport.js"
import type { ExecResult, SshConfig } from "./types.js"

import {
  buildHostVerifier,
  type HostKeyCache,
  HostKeyVerificationError,
  type HostVerifierResult,
} from "./knownHosts.js"
import { collectStreamOutput, maskPreparedSecrets, type PreparedSecrets } from "./sshHelpers.js"
import { TransportError, unwrapTransportError } from "./transport.js"

/** Connect budget of the check connection, like a single regular connect attempt. */
const ISOLATED_LOGIN_TIMEOUT = 10_000
/** Budget of `id -un` and of the sudo test; neither ever waits for input. */
const ISOLATED_COMMAND_TIMEOUT = 30_000
/** `id -un` and the sudo test print a few bytes at most. */
const COMMAND_OUTPUT = { ignoreExitCode: true, maxOutputBytes: 4096, silent: true }
const ACCOUNT_COMMAND = "id -un"
const SUDO_PASSWORD_COMMAND = "sudo -S -p '' true"
const SUDO_NONINTERACTIVE_COMMAND = "sudo -n true"
const REQUEST_FIELDS = new Set([
  "expectedFingerprint",
  "loginOnly",
  "passphrase",
  "privateKey",
  "sudo",
  "user",
])
const KEY_FILE_CODES = new Set(["ENCRYPTED_KEY", "KEY_DECRYPT_FAILED", "UNSUPPORTED_KEY"])

/** What the main session hands to one isolated login check. */
export type IsolatedLoginContext = {
  /** Raw host key bound to the main session (`pinnedHostKey ?? verifiedHostKey`). */
  readonly bindingHostKey: Buffer | null
  readonly config: Pick<
    SshConfig,
    "expectedHostFingerprint" | "expectedHostPublicKey" | "strictHostKeyChecking" | "user"
  >
  readonly host: string
  /** The main session's in-memory host key cache; only read, never written. */
  readonly hostKeyCache: HostKeyCache
  /** The port the main session is connected to; `0` when it is not connected. */
  readonly port: number
  /** Read the private key file; the caller expands `~`. */
  readonly readPrivateKey: (path: string) => Promise<Buffer>
  /** Prepared secret variants for masking, including `extra`. */
  readonly secrets: (extra: string[]) => PreparedSecrets
  readonly signal: AbortSignal
  /** A fresh copy of the run-known sudo password, or `null`; zero-filled by the caller. */
  readonly sudoPassword: () => Buffer | null
  readonly transportFactory: () => Transport & TransportConnection
}

/** A failure to read the key file, classified as a key-file problem. */
class KeyFileReadError extends Error {
  public constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause), { cause })
    this.name = "KeyFileReadError"
  }
}

function readStringField(request: object, field: string): string {
  const value: unknown = Reflect.get(request, field)
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`isolated login: ${field} must be a non-empty string`)
  }
  return value
}

function readBooleanField(request: object, field: string): boolean {
  const value: unknown = Reflect.get(request, field)
  if (typeof value !== "boolean") throw new TypeError(`isolated login: ${field} must be a boolean`)
  return value
}

/**
 * Copy the request field by field and reject anything else, so no caller can
 * smuggle an agent, a password, a certificate or a port into the check.
 *
 * @param request - The untrusted request from the module side.
 * @returns A validated copy.
 */
function readRequest(request: unknown): IsolatedLoginRequest {
  if (typeof request !== "object" || request === null) {
    throw new TypeError("isolated login: the request must be an object")
  }
  for (const field of Object.keys(request)) {
    if (!REQUEST_FIELDS.has(field)) {
      throw new TypeError(`isolated login: unsupported field ${JSON.stringify(field)}`)
    }
  }
  const passphrase: unknown = Reflect.get(request, "passphrase")
  if (passphrase !== undefined && typeof passphrase !== "string") {
    throw new TypeError("isolated login: passphrase must be a string")
  }
  return {
    expectedFingerprint: readStringField(request, "expectedFingerprint"),
    loginOnly: readBooleanField(request, "loginOnly"),
    passphrase,
    privateKey: readStringField(request, "privateKey"),
    sudo: readBooleanField(request, "sudo"),
    user: readStringField(request, "user"),
  }
}

function classifyFailure(error: unknown): IsolatedLoginFailureReason {
  if (error instanceof KeyFileReadError) return "key-file"
  if (unwrapTransportError(error) instanceof HostKeyVerificationError) return "host-key"
  if (!(error instanceof TransportError)) return "connect-failed"
  if (error.transportCode === "HOST_KEY_REJECTED") return "host-key"
  if (error.transportCode === "AUTH_FAILED") return "login-rejected"
  return KEY_FILE_CODES.has(error.transportCode) ? "key-file" : "connect-failed"
}

function failureMessage(error: unknown): string {
  const unwrapped = unwrapTransportError(error)
  return unwrapped instanceof Error ? unwrapped.message : String(unwrapped)
}

/**
 * Wrap the server definition's host verifier with the pin on the main
 * session's raw host key. The pin applies in every mode, including `"no"`.
 *
 * @param verifier - The verifier built from the server definition.
 * @param binding - The raw host key bound to the main session.
 * @param location - Host and port, for the message.
 * @param location.host - The target host.
 * @param location.port - The connected port.
 * @returns The transport verifier.
 */
function bindingHostVerifier(
  verifier: HostVerifierResult,
  binding: Buffer,
  location: { host: string; port: number }
): (key: Buffer, info?: Parameters<NonNullable<HostVerifierResult["hostVerifier"]>>[1]) => boolean {
  return (key, info) => {
    if (verifier.hostVerifier != null) {
      const accepted = info == null ? verifier.hostVerifier(key) : verifier.hostVerifier(key, info)
      if (!accepted) return false
    }
    if (key.length !== binding.length || !timingSafeEqual(key, binding)) {
      throw new HostKeyVerificationError(
        `HOST KEY MISMATCH on the verification connection to ${location.host}:${String(location.port)}: ` +
          "the presented host key differs from the key bound to the main session. " +
          "This could indicate a man-in-the-middle attack."
      )
    }
    return true
  }
}

async function closeQuietly(client: TransportConnection): Promise<void> {
  try {
    await client.close()
  } catch {
    /* Closing the check connection must never mask the outcome. */
  }
}

async function readPrivateKey(context: IsolatedLoginContext, path: string): Promise<Buffer> {
  try {
    return await context.readPrivateKey(path)
  } catch (error) {
    throw new KeyFileReadError(error)
  }
}

/**
 * Open the check connection with exactly one identity and one attempt.
 *
 * The key and passphrase buffers exist only for this attempt and are
 * zero-filled afterwards; the transport copies what it needs.
 *
 * @param context - The main session's context.
 * @param request - The validated request.
 * @returns The connected check connection.
 */
async function connectIsolated(
  context: IsolatedLoginContext,
  request: IsolatedLoginRequest
): Promise<TransportConnection> {
  const { host, port } = context
  const privateKey = await readPrivateKey(context, request.privateKey)
  const passphrase =
    request.passphrase === undefined ? undefined : Buffer.from(request.passphrase, "utf8")
  const client = context.transportFactory()
  try {
    const verifier = await buildHostVerifier(
      context.config.strictHostKeyChecking ?? "yes",
      { host, port },
      {
        cache: context.hostKeyCache,
        expectedHostFingerprint: context.config.expectedHostFingerprint,
        expectedHostPublicKey: context.config.expectedHostPublicKey,
      }
    )
    const binding = context.bindingHostKey
    if (binding == null) throw new HostKeyVerificationError("the main session has no host key")
    // Deliberately no `agent`, `agentForward`, `password` or `certificate`.
    await client.connect({
      host,
      hostCertificates: verifier.hostCertificates,
      passphrase,
      port,
      privateKey,
      readyTimeout: ISOLATED_LOGIN_TIMEOUT,
      signal: context.signal,
      username: request.user,
      verifyHostKey: bindingHostVerifier(verifier, binding, { host, port }),
    })
    // No TOFU write: `commitAcceptedHostKey` of the verifier is never called.
    return client
  } catch (error) {
    await closeQuietly(client)
    throw error
  } finally {
    privateKey.fill(0)
    passphrase?.fill(0)
  }
}

/**
 * Run one unwrapped command on the check connection and collect its output.
 *
 * @param client - The check connection.
 * @param command - The command; never wrapped in sudo.
 * @param options - Masking secrets and optional stdin bytes followed by a newline.
 * @param options.input - Bytes written to stdin before it is closed.
 * @param options.secrets - Prepared secrets for output masking.
 * @returns The captured result; a non-zero exit code does not reject.
 */
async function runCommand(
  client: TransportConnection,
  command: string,
  options: { input?: Buffer; secrets: PreparedSecrets }
): Promise<ExecResult> {
  let timer!: NodeJS.Timeout
  // The deadline covers opening the channel too: a server that never
  // acknowledges the exec request must not stall verification.
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      void closeQuietly(client)
      reject(new Error(`Command timed out after ${String(ISOLATED_COMMAND_TIMEOUT)}ms: ${command}`))
    }, ISOLATED_COMMAND_TIMEOUT)
  })
  const opening = client.exec(command)
  try {
    const channel = await Promise.race([opening, deadline])
    const output = new Promise<ExecResult>((resolve, reject) => {
      collectStreamOutput({
        command,
        options: COMMAND_OUTPUT,
        reject,
        resolve,
        secrets: options.secrets,
        stream: channel,
        timer,
      })
      try {
        if (options.input !== undefined) {
          channel.stdin.write(options.input)
          channel.stdin.write("\n")
        }
        channel.stdin.end()
      } catch {
        /* A closed stdin surfaces through the exit status or the deadline. */
      }
    })
    return await Promise.race([output, deadline])
  } finally {
    clearTimeout(timer)
    // Release the channel, also one delivered only after the deadline.
    opening
      .then((channel) => {
        channel.close()
      })
      .catch(() => null)
  }
}

/**
 * Run the sudo test as the server definition's account: with the run-known
 * password on stdin when there is one, otherwise `sudo -n true`. Never prompts.
 *
 * @param context - The main session's context.
 * @param client - The check connection.
 * @param secrets - Prepared secrets for output masking.
 * @returns The exit code and which test ran.
 */
async function runSudoTest(
  context: IsolatedLoginContext,
  client: TransportConnection,
  secrets: PreparedSecrets
): Promise<{ exitCode: number; mode: "noninteractive" | "password" }> {
  const password = context.sudoPassword()
  try {
    // eslint-disable-next-line security/detect-possible-timing-attacks -- presence check, not a secret comparison
    if (password === null) {
      const noninteractive = await runCommand(client, SUDO_NONINTERACTIVE_COMMAND, { secrets })
      return { exitCode: noninteractive.code, mode: "noninteractive" }
    }
    const sudo = await runCommand(client, SUDO_PASSWORD_COMMAND, { input: password, secrets })
    return { exitCode: sudo.code, mode: "password" }
  } finally {
    password?.fill(0)
  }
}

async function inspectLogin(
  context: IsolatedLoginContext,
  client: TransportConnection,
  parameters: { request: IsolatedLoginRequest; secrets: PreparedSecrets }
): Promise<IsolatedLoginOutcome> {
  const { request, secrets } = parameters
  const identity = client.clientIdentity?.()
  const verified = {
    clientFingerprint: identity?.fingerprint,
    host: context.host,
    identityKind: identity?.identityKind,
    port: context.port,
    status: "verified" as const,
  }
  if (request.loginOnly) return verified
  // A foreign key can carry its own `command=`: nothing runs, and above all no
  // sudo password is sent, unless the server accepted exactly the expected key
  // and no certificate. The module reports the wrong identity from the outcome.
  if (
    identity?.fingerprint !== request.expectedFingerprint ||
    identity.identityKind === "certificate"
  ) {
    return verified
  }
  const accountResult = await runCommand(client, ACCOUNT_COMMAND, { secrets })
  const account = accountResult.stdout.trim()
  // The sudo test, and with it the password, only reaches the expected account.
  if (!request.sudo || account !== request.user) return { ...verified, account }
  const sudo = await runSudoTest(context, client, secrets)
  return { ...verified, account, sudoExitCode: sudo.exitCode, sudoMode: sudo.mode }
}

/**
 * Validate a request against the main session; every refusal is a programming
 * error of the caller and throws before any connection is opened.
 *
 * @param context - The main session's context.
 * @param rawRequest - The untrusted request from the module side.
 * @returns The validated request.
 */
function admitRequest(context: IsolatedLoginContext, rawRequest: unknown): IsolatedLoginRequest {
  const request = readRequest(rawRequest)
  if (request.sudo && request.loginOnly) {
    throw new Error("isolated login: loginOnly and sudo exclude each other")
  }
  if (request.sudo && request.user !== context.config.user) {
    throw new Error(
      `isolated login: the sudo test is only allowed for the server definition's account ${context.config.user}`
    )
  }
  if (context.port <= 0) throw new Error("isolated login: the main SSH connection is not connected")
  return request
}

/**
 * Check a login over a fresh, isolated connection.
 *
 * Programming errors (a malformed request, `sudo` for a foreign account, no
 * main session) throw. Every failure of the check itself resolves to a
 * `failed` outcome with a masked message and its classified reason.
 *
 * @param context - The main session's context.
 * @param rawRequest - The untrusted request from the module side.
 * @returns The outcome.
 */
export async function runIsolatedLogin(
  context: IsolatedLoginContext,
  rawRequest: unknown
): Promise<IsolatedLoginOutcome> {
  const request = admitRequest(context, rawRequest)
  const secrets = context.secrets(request.passphrase === undefined ? [] : [request.passphrase])
  const failure = (reason: IsolatedLoginFailureReason, error: unknown): IsolatedLoginOutcome => ({
    detail: maskPreparedSecrets(failureMessage(error), secrets),
    host: context.host,
    port: context.port,
    reason,
    status: "failed",
  })
  let client: TransportConnection
  try {
    client = await connectIsolated(context, request)
  } catch (error) {
    return failure(classifyFailure(error), error)
  }
  try {
    return await inspectLogin(context, client, { request, secrets })
  } catch (error) {
    return failure("command-failed", error)
  } finally {
    await closeQuietly(client)
  }
}
