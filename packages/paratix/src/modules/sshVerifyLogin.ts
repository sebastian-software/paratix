/**
 * `ssh.verifyLogin`: prove that a new key logs in on its own before the key it
 * replaces is removed (issue #315).
 *
 * The module reads `authorized_keys` read-only through the main session and
 * logs in through the isolated check of the runner's real SSH connection,
 * reached via the internal access slot (`sshInternalAccess.ts`). It never
 * changes the target: a passed check is `ok`, a missing key is `needs-apply`
 * in check, a failure in apply and `skipped` in dry-run.
 */
import { createHash } from "node:crypto"

import type {
  IsolatedLoginOutcome,
  SshConnectionInternals,
  SshInternalConnectionInfo,
} from "../sshInternalAccess.js"

import { maskRegisteredSecrets, registerRunScopedSecret } from "../secretSink.js"
import { getSshConnectionInternals } from "../sshInternalAccess.js"
import { type Module, type ModuleResult, NEEDS_APPLY, type SshConnection } from "../types.js"
import { resolveDeferredSecret } from "./deferredSecret.js"
import { parseAuthorizedKeyOptionEntries } from "./sshAuthorizedKeyOptions.js"
import { authorizedKeyEntries } from "./sshAuthorizedKeysContent.js"
import { readAuthorizedKeysReadOnly } from "./sshAuthorizedKeysReadOnly.js"
import {
  resolveVerifyLoginSpec,
  type VerifyLoginOptions,
  type VerifyLoginSpec,
} from "./sshVerifyLoginSpec.js"

export type { VerifyLoginOptions } from "./sshVerifyLoginSpec.js"

/**
 * What the line of the new key says about the check, never option values. A
 * missing key carries the cause apply reports.
 */
type NewKeyLines =
  { cause: string; kind: "missing" } | { hasCommand: boolean; hasFrom: boolean; kind: "present" }

type VerifiedOutcome = Extract<IsolatedLoginOutcome, { status: "verified" }>
type LoginInternals = Required<
  Pick<SshConnectionInternals, "connectionInfo" | "verifyIsolatedLogin">
>

const ACCOUNT_OUTPUT_LIMIT = 64
const NOT_INSTALLED = "new key is not installed in authorized_keys"
function targetOf(conn: SshConnection): string {
  try {
    const { host, port } = conn.getConnectionInfo()
    return `${host}:${String(port)}`
  } catch {
    return "unknown host"
  }
}

/**
 * Build a failure that names account, fingerprints, host and port. Masked,
 * so a registered passphrase can never surface through a cause text.
 *
 * @param spec - The module specification.
 * @param target - `host:port` of the check.
 * @param message - The cause.
 * @returns The error to throw.
 */
function verifyLoginError(spec: VerifyLoginSpec, target: string, message: string): Error {
  return new Error(maskRegisteredSecrets(`[${spec.label}] on ${target}: ${message}`))
}

function optionNamesOf(optionBlock: string, spec: VerifyLoginSpec, conn: SshConnection): string[] {
  if (optionBlock.length === 0) return []
  const entries = parseAuthorizedKeyOptionEntries(optionBlock)
  if (entries === null) {
    throw verifyLoginError(
      spec,
      targetOf(conn),
      "the options of the new key line in authorized_keys are not readable"
    )
  }
  return entries.map(({ name }) => name.toLowerCase())
}

/**
 * Find the line of the new key and whether it carries `command=` or `from=`.
 *
 * @param content - The Latin-1 content, or `null` when the file is missing.
 * @param spec - The module specification.
 * @param conn - The main connection, for the message target.
 * @returns Whether the key is present, with the relevant option names.
 */
function inspectNewKeyLines(
  content: null | string,
  spec: VerifyLoginSpec,
  conn: SshConnection
): NewKeyLines {
  const entries = authorizedKeyEntries(content, spec.identity)
  if (entries.conflictLineNumber !== null) {
    throw verifyLoginError(
      spec,
      targetOf(conn),
      `authorized_keys line ${entries.conflictLineNumber} references the new key but cannot be parsed`
    )
  }
  if (entries.optionBlocks.length === 0) return { cause: NOT_INSTALLED, kind: "missing" }
  const names = new Set(
    entries.optionBlocks.flatMap((optionBlock) => optionNamesOf(optionBlock, spec, conn))
  )
  return { hasCommand: names.has("command"), hasFrom: names.has("from"), kind: "present" }
}

/**
 * Read `authorized_keys` read-only and inspect the line of the new key.
 *
 * @param conn - The main connection.
 * @param spec - The module specification.
 * @returns The content (`null` when missing) and what the new key's line says.
 */
async function readNewKeyState(
  conn: SshConnection,
  spec: VerifyLoginSpec
): Promise<{ content: null | string; lines: NewKeyLines }> {
  const read = await readAuthorizedKeysReadOnly(conn, spec.user)
  if (read.kind === "failed") {
    throw verifyLoginError(spec, targetOf(conn), `cannot read authorized_keys: ${read.message}`)
  }
  if (read.kind === "missing-user") {
    // Like a missing key, check defers to apply: an earlier module of the run may create the account.
    const cause = `account ${spec.user} does not exist or has no safe home directory`
    return { content: null, lines: { cause, kind: "missing" } }
  }
  return { content: read.content, lines: inspectNewKeyLines(read.content, spec, conn) }
}

function requireInternals(conn: SshConnection, spec: VerifyLoginSpec): LoginInternals {
  const internals = getSshConnectionInternals(conn)
  const connectionInfo = internals?.connectionInfo
  const verifyIsolatedLogin = internals?.verifyIsolatedLogin
  if (typeof connectionInfo !== "function" || typeof verifyIsolatedLogin !== "function") {
    throw verifyLoginError(
      spec,
      targetOf(conn),
      "requires the SSH connection of the paratix runner; fakes and wrapped connections cannot open the isolated verification connection"
    )
  }
  return { connectionInfo, verifyIsolatedLogin }
}

/**
 * Refuse what the check cannot prove before any login: a forced command
 * without `loginOnly`, a missing access path, sudo for a foreign account.
 *
 * @param conn - The main connection.
 * @param spec - The module specification.
 * @param lines - What the new key's line says.
 * @param lines.hasCommand - Whether the line carries `command=`.
 * @returns The internals and the main session's facts.
 */
function admitLogin(
  conn: SshConnection,
  spec: VerifyLoginSpec,
  lines: { hasCommand: boolean }
): { info: SshInternalConnectionInfo; internals: LoginInternals } {
  if (lines.hasCommand && !spec.loginOnly) {
    throw verifyLoginError(
      spec,
      targetOf(conn),
      "the line of the new key carries command=, which would run instead of id -un; set loginOnly: true to verify only the login"
    )
  }
  const internals = requireInternals(conn, spec)
  const info = internals.connectionInfo()
  if (spec.sudo && info.account !== spec.user) {
    throw verifyLoginError(
      spec,
      targetOf(conn),
      `sudo: true is only supported for the account of the server definition (${info.account})`
    )
  }
  return { info, internals }
}

async function resolvePassphrase(
  conn: SshConnection,
  spec: VerifyLoginSpec
): Promise<string | undefined> {
  const { passphrase } = spec
  if (passphrase === undefined) return undefined
  if (typeof passphrase === "string") {
    // Second line of defense: the value never enters a message in the first place.
    registerRunScopedSecret(passphrase)
    return passphrase
  }
  try {
    return await resolveDeferredSecret(passphrase)
  } catch (error) {
    // The deferred-secret boundary already reduced the message to a generic text.
    const detail = error instanceof Error ? error.message : "unknown failure"
    throw verifyLoginError(spec, targetOf(conn), `passphrase could not be resolved: ${detail}`)
  }
}

function describeLoginFailure(
  outcome: Extract<IsolatedLoginOutcome, { status: "failed" }>,
  spec: VerifyLoginSpec,
  lines: { hasFrom: boolean }
): string {
  switch (outcome.reason) {
    case "command-failed": {
      return `verification command failed: ${outcome.detail}`
    }
    case "connect-failed": {
      return `verification connection failed: ${outcome.detail}`
    }
    case "host-key": {
      return `host key verification failed: ${outcome.detail}`
    }
    case "key-file": {
      return `private key ${spec.privateKey} could not be used: ${outcome.detail}`
    }
    case "login-rejected": {
      const fromHint = lines.hasFrom
        ? "; the from= option of the new key line may exclude the address of this controller"
        : ""
      return `login rejected for ${spec.user} with key ${spec.newFingerprint}${fromHint}: ${outcome.detail}`
    }
  }
}

function quoteAccountOutput(account: string): string {
  const shortened =
    account.length > ACCOUNT_OUTPUT_LIMIT ? `${account.slice(0, ACCOUNT_OUTPUT_LIMIT)}…` : account
  return JSON.stringify(shortened)
}

function identityProblem(outcome: VerifiedOutcome, spec: VerifyLoginSpec): null | string {
  if (outcome.clientFingerprint === spec.newFingerprint && outcome.identityKind !== "certificate") {
    return null
  }
  return `wrong identity: the server accepted ${outcome.clientFingerprint ?? "an unreported key"}, expected ${spec.newFingerprint}; privateKey does not belong to publicKey`
}

function sudoProblem(outcome: VerifiedOutcome, spec: VerifyLoginSpec): null | string {
  if (!spec.sudo || outcome.sudoExitCode === 0) return null
  const mode =
    outcome.sudoMode === "noninteractive"
      ? "; no sudo password is known in this run, so sudo -n true was used"
      : ""
  return `sudo test failed (exit code ${String(outcome.sudoExitCode ?? "unknown")}${mode})`
}

/**
 * Judge a verified login: identity, account and sudo test.
 *
 * @param outcome - What the check connection reported.
 * @param spec - Expected key, account and sudo setting.
 * @returns The failure cause, or `null` when the login is proven.
 */
function verifiedLoginProblem(outcome: VerifiedOutcome, spec: VerifyLoginSpec): null | string {
  const identity = identityProblem(outcome, spec)
  if (identity !== null) return identity
  if (!spec.loginOnly && outcome.account !== spec.user) {
    return `wrong account: id -un printed ${quoteAccountOutput(outcome.account ?? "")}, expected ${JSON.stringify(spec.user)}; for accounts with a forced command (ForceCommand or a restricted shell) use loginOnly: true`
  }
  return sudoProblem(outcome, spec)
}

/**
 * Resolve the passphrase, run the isolated login and judge its outcome.
 *
 * @param conn - The main connection.
 * @param spec - The module specification.
 * @param parameters - The access path and what the new key's line says.
 * @param parameters.internals - The registered internals of the main connection.
 * @param parameters.lines - What the new key's line says.
 * @param parameters.lines.hasFrom - Whether the line carries `from=`.
 */
async function proveLogin(
  conn: SshConnection,
  spec: VerifyLoginSpec,
  parameters: { internals: LoginInternals; lines: { hasFrom: boolean } }
): Promise<void> {
  const passphrase = await resolvePassphrase(conn, spec)
  // The login runs outside the deferred-secret callback, so its classified causes survive.
  const outcome = await parameters.internals.verifyIsolatedLogin({
    expectedFingerprint: spec.newFingerprint,
    loginOnly: spec.loginOnly,
    ...(passphrase === undefined ? {} : { passphrase }),
    privateKey: spec.privateKey,
    sudo: spec.sudo,
    user: spec.user,
  })
  const target = `${outcome.host}:${String(outcome.port)}`
  if (outcome.status === "failed") {
    throw verifyLoginError(spec, target, describeLoginFailure(outcome, spec, parameters.lines))
  }
  const problem = verifiedLoginProblem(outcome, spec)
  if (problem !== null) throw verifyLoginError(spec, target, problem)
}

function contentDigest(content: null | string): string {
  return createHash("sha256")
    .update(content === null ? "missing" : `present\n${content}`, "latin1")
    .digest("hex")
}

/**
 * Create `ssh.verifyLogin`.
 *
 * @param user - The account to log in as.
 * @param options - The new key, its private key file and the check options.
 * @returns A module that never changes the target.
 */
export function verifyLogin(user: string, options: VerifyLoginOptions): Module {
  const spec = resolveVerifyLoginSpec(user, options)
  // Passed checks per connection and `authorized_keys` digest; failures are never kept.
  const passed = new WeakMap<object, Set<string>>()
  // Connections this instance already warned about.
  const warned = new WeakSet<object>()

  const warnAboutSelfLockout = (conn: SshConnection, info: SshInternalConnectionInfo): void => {
    if (
      spec.replacesFingerprint === undefined ||
      warned.has(conn) ||
      info.account !== spec.user ||
      info.identityKind !== "key" ||
      info.clientFingerprint !== spec.replacesFingerprint
    ) {
      return
    }
    warned.add(conn)
    process.stderr.write(
      maskRegisteredSecrets(
        `Warning: [${spec.label}] the main connection logs in as ${spec.user} with the key being replaced (${spec.replacesFingerprint}); switch the server definition to the new key before removing the old one\n`
      )
    )
  }

  const verify = async (
    conn: SshConnection,
    mode: "apply" | "check"
  ): Promise<"needs-apply" | "ok"> => {
    const { content, lines } = await readNewKeyState(conn, spec)
    if (lines.kind === "missing") {
      if (mode === "check") return NEEDS_APPLY
      throw verifyLoginError(spec, targetOf(conn), lines.cause)
    }
    const digest = contentDigest(content)
    if (passed.get(conn)?.has(digest) === true) return "ok"
    const { info, internals } = admitLogin(conn, spec, lines)
    warnAboutSelfLockout(conn, info)
    await proveLogin(conn, spec, { internals, lines })
    const digests = passed.get(conn) ?? new Set<string>()
    digests.add(digest)
    passed.set(conn, digests)
    return "ok"
  }

  return {
    async _applyDryRun(): Promise<ModuleResult> {
      await Promise.resolve()
      // Dry-run reaches this hook only after check reported a missing key; a
      // preceding ssh.authorizedKeys would install it in a real run.
      return { _dryRunDetail: "(dry-run: new key not installed yet)", status: "skipped" }
    },
    async apply(conn: null | SshConnection): Promise<ModuleResult> {
      if (!conn) throw new Error(`[${spec.label}] SSH connection is required`)
      await verify(conn, "apply")
      return { status: "ok" }
    },
    async check(conn: null | SshConnection): Promise<"needs-apply" | "ok"> {
      if (!conn) return NEEDS_APPLY
      return verify(conn, "check")
    },
    name: spec.label,
  }
}
