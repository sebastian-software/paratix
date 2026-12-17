/* eslint-disable max-lines -- ssh module keeps known_hosts/authorized_keys helpers together */
import { computeFingerprint } from "../knownHosts.js"
import { failed, failedCommand } from "../moduleFailure.js"
import { isValidTcpPort } from "../serverDefinitionValidation.js"
import { shellQuote, validateMktempPath } from "../ssh.js"
import { type Module, type ModuleResult, NEEDS_APPLY, type SshConnection } from "../types.js"
import { assertValidUserName } from "./posixNames.js"
import {
  type AuthorizedKeyOptions,
  serializeAuthorizedKeyOptions,
} from "./sshAuthorizedKeyOptions.js"
import {
  type AuthorizedKeysTarget,
  authorizedKeysTargetLine,
  type SameOptionsGuard,
} from "./sshAuthorizedKeysContent.js"
import { dryRunAuthorizedKeys } from "./sshAuthorizedKeysDryRun.js"
import { applyAuthorizedKeys, checkAuthorizedKeys } from "./sshAuthorizedKeysHelpers.js"
import { authorizedPrincipals } from "./sshAuthorizedPrincipals.js"
import { trustedUserCa } from "./sshCertificateModules.js"
import { hostCertificate } from "./sshHostCertificate.js"
import { hostCertificateSigner } from "./sshHostCertificateSigners.js"
import { knownHostsCertAuthority } from "./sshKnownHostsCertAuthority.js"
import {
  confirmKnownHostsTarget,
  KnownHostsFileError,
  knownHostsTarget,
  withKnownHostsLock,
} from "./sshKnownHostsFiles.js"
import {
  assertAuthorizedKeyValue,
  authorizedKeyFingerprint,
  type AuthorizedKeyIdentity,
  authorizedKeyIdentity,
} from "./sshPublicKeyValidation.js"
import { verifyLogin } from "./sshVerifyLogin.js"

export type { AuthorizedKeyOptions } from "./sshAuthorizedKeyOptions.js"
export type {
  AuthorizedPrincipalsOptions,
  TrustedUserCaOptions,
} from "./sshCertificateValidation.js"

export type {
  HostCertificateOptions,
  HostCertificateRequest,
  HostCertificateSigner,
  LocalHostCertificateSignerOptions,
  StepCaHostCertificateSignerOptions,
} from "./sshHostCertificateTypes.js"
export type { KnownHostsCertAuthorityOptions } from "./sshKnownHostsCaValidation.js"
export type { VerifyLoginOptions } from "./sshVerifyLogin.js"

type KnownHostsOptions = {
  expectedFingerprint?: string
  port?: number
  publicKey?: string
  state?: KnownHostsState
}

type KnownHostsState = "absent" | "present"
type KnownHostsPaths = {
  knownHostsPath: string
  sshDirectoryPath: string
}
type KnownHostsLookupParameters = {
  host: string
  knownHostsPath?: string
  options?: KnownHostsOptions
}
type AuthorizedKeysState = "absent" | "present"

/** Settings for `ssh.authorizedKeys`. */
export type AuthorizedKeysOptions = {
  /**
   * Accept declared `options` that differ from the line of `sameOptionsAs`, for
   * a deliberate change of the restrictions. Only valid together with
   * `sameOptionsAs`; also lifts the refusal for an unreadable option block and
   * for several option variants of that key.
   */
  allowOptionChange?: boolean
  /**
   * Structured key options written in front of the key. When omitted
   * (`undefined`), the key is written without options, but `present` fails if
   * an existing line of the same key carries options; `{}` explicitly removes
   * them.
   */
  options?: AuthorizedKeyOptions
  /**
   * Public key (for example the key being rotated out) whose existing line must
   * carry exactly the declared `options` before this key is written. Compared
   * with option names case-insensitive, values byte-exact and repeats counted;
   * order is ignored unless the line contains `restrict`, where it must match. On a difference, an unreadable option block or several option
   * variants of that key, check, dry-run and apply refuse to write and name
   * only the option names. Inactive when the key is not in the file. Only
   * valid with `state: "present"` and a key blob other than `key`.
   */
  sameOptionsAs?: string
  /** Whether the key should be present or absent. Defaults to `"present"`. */
  state?: AuthorizedKeysState
}

const SSH_KEYSCAN_MIN_FIELDS = 3
const DEFAULT_SSH_PORT = 22
const ASCII_SPACE_CODE_POINT = 0x20
const ASCII_DELETE_CODE_POINT = 0x7f
const KNOWN_HOSTS_TEMPORARY_PREFIX = ".paratix-known-hosts"
const SSH_DIRECTORY_SUFFIX = "/.ssh"
const MUTATION_EXEC_OPTS = { ignoreExitCode: true, silent: true } as const

function assertAuthorizedKeysState(state: unknown): asserts state is AuthorizedKeysState {
  if (state === "absent" || state === "present") return
  throw new Error('ssh.authorizedKeys state must be "present" or "absent"')
}

const AUTHORIZED_KEYS_SETTINGS = new Set(["allowOptionChange", "options", "sameOptionsAs", "state"])

function hasPlainPrototype(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

/**
 * Reject a settings argument that is neither omitted nor a plain object, and
 * unknown top-level settings, so a misplaced key
 * option (for example `{ restrict: true }` instead of
 * `{ options: { restrict: true } }`) or a stray positional value fails at
 * construction instead of being ignored. Only the setting name is reported,
 * never its value.
 *
 * @param options - The untrusted settings bag.
 */
function assertKnownAuthorizedKeysSettings(options: unknown): void {
  if (options === undefined) return
  if (typeof options !== "object" || options === null || !hasPlainPrototype(options)) {
    throw new Error("ssh.authorizedKeys: settings must be a plain object")
  }
  for (const setting of Object.keys(options)) {
    if (!AUTHORIZED_KEYS_SETTINGS.has(setting)) {
      throw new Error(`ssh.authorizedKeys: unsupported setting ${JSON.stringify(setting)}`)
    }
  }
}

function resolveAuthorizedKeysState(options?: AuthorizedKeysOptions): AuthorizedKeysState {
  const state = options?.state ?? "present"
  assertAuthorizedKeysState(state)
  return state
}

/**
 * Validate the `sameOptionsAs` key and return its identity.
 *
 * @param sameOptionsAs - The untrusted setting.
 * @param parameters - The managed key's identity and the resolved state.
 * @param parameters.identity - Identity of the managed key.
 * @param parameters.state - The resolved state.
 * @returns The identity of the comparison key.
 */
function sameOptionsComparisonIdentity(
  sameOptionsAs: unknown,
  parameters: { identity: AuthorizedKeyIdentity; state: AuthorizedKeysState }
): AuthorizedKeyIdentity {
  if (typeof sameOptionsAs !== "string") {
    throw new TypeError("ssh.authorizedKeys: sameOptionsAs must be a public key string")
  }
  if (parameters.state !== "present") {
    throw new Error('ssh.authorizedKeys: sameOptionsAs requires state "present"')
  }
  try {
    assertAuthorizedKeyValue(sameOptionsAs)
  } catch (error) {
    throw new Error("ssh.authorizedKeys: sameOptionsAs must be a valid public key", {
      cause: error,
    })
  }
  const comparison = authorizedKeyIdentity(sameOptionsAs)
  if (comparison.blob === parameters.identity.blob) {
    throw new Error("ssh.authorizedKeys: sameOptionsAs must name a different key than key")
  }
  return comparison
}

/**
 * Validate `sameOptionsAs` and `allowOptionChange` and build the guard.
 *
 * @param parameters - Key identity, settings, state and the serialized option block.
 * @param parameters.identity - Identity of the managed key.
 * @param parameters.optionBlock - The serialized declared option block.
 * @param parameters.options - The settings bag.
 * @param parameters.state - The resolved state.
 * @returns The guard, or `undefined` without `sameOptionsAs`.
 */
function resolveSameOptionsGuard(parameters: {
  identity: AuthorizedKeyIdentity
  optionBlock: string
  options?: AuthorizedKeysOptions
  state: AuthorizedKeysState
}): SameOptionsGuard | undefined {
  const { optionBlock, options } = parameters
  const sameOptionsAs: unknown = options?.sameOptionsAs
  const allowOptionChange: unknown = options?.allowOptionChange
  if (allowOptionChange !== undefined && typeof allowOptionChange !== "boolean") {
    throw new TypeError("ssh.authorizedKeys: allowOptionChange must be a boolean")
  }
  if (sameOptionsAs === undefined) {
    if (allowOptionChange !== undefined) {
      throw new Error("ssh.authorizedKeys: allowOptionChange requires sameOptionsAs")
    }
    return undefined
  }
  return {
    allowOptionChange: allowOptionChange === true,
    declaredOptionBlock: Buffer.from(optionBlock, "utf8").toString("latin1"),
    identity: sameOptionsComparisonIdentity(sameOptionsAs, parameters),
  }
}

function resolveAuthorizedKeysTarget(
  key: string,
  options?: AuthorizedKeysOptions
): AuthorizedKeysTarget {
  assertKnownAuthorizedKeysSettings(options)
  const state = resolveAuthorizedKeysState(options)
  const keyOptions = options?.options
  const optionBlock = keyOptions === undefined ? "" : serializeAuthorizedKeyOptions(keyOptions)
  const identity = authorizedKeyIdentity(key)
  const sameOptions = resolveSameOptionsGuard({ identity, optionBlock, options, state })
  return {
    identity,
    line: authorizedKeysTargetLine(key, optionBlock),
    optionsProvided: keyOptions !== undefined,
    ...(sameOptions === undefined ? {} : { sameOptions }),
    state,
  }
}

function authorizedKeysModuleName(user: string, target: AuthorizedKeysTarget): string {
  const guard = target.sameOptions
  if (guard === undefined) return `ssh.authorizedKeys: ${user} (${target.state})`
  const comparison = authorizedKeyFingerprint(guard.identity)
  const mode = guard.allowOptionChange ? "option change allowed against" : "same options as"
  return `ssh.authorizedKeys: ${user} (${target.state}, ${mode} ${comparison})`
}

function assertKnownHostsState(state: unknown): asserts state is KnownHostsState {
  if (state === "absent" || state === "present") return
  throw new Error('ssh.knownHosts state must be "present" or "absent"')
}

function resolveKnownHostsState(options?: KnownHostsOptions): KnownHostsState {
  let state: unknown = "present"
  if (options?.state !== undefined) {
    state = options.state
  }
  assertKnownHostsState(state)
  return state
}

function normalizePublicKey(publicKey: string): string {
  const parts = publicKey.trim().split(/\s+/v)
  if (parts.length < 2) {
    throw new Error(
      "ssh.knownHosts requires a full public key in the format '<algorithm> <base64>'"
    )
  }
  const [algorithm, key] = parts
  return `${algorithm} ${key}`
}

function parseHostKeyLines(output: string): string[] {
  return output
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#") && !line.startsWith("@"))
}

function scannedLinePublicKey(line: string): string {
  const parts = line.split(/\s+/v)
  if (parts.length < SSH_KEYSCAN_MIN_FIELDS) {
    throw new Error(`ssh.knownHosts received invalid ssh-keyscan output: ${line}`)
  }
  const [, algorithm, key] = parts
  return `${algorithm} ${key}`
}

function scannedLineFingerprint(line: string): string {
  const publicKey = scannedLinePublicKey(line)
  const [, key] = publicKey.split(" ")
  return computeFingerprint(Buffer.from(key, "base64"))
}

function lineMatchesTrustAnchor(line: string, options: KnownHostsOptions): boolean {
  const normalizedExpectedKey =
    options.publicKey == null ? null : normalizePublicKey(options.publicKey)
  const expectedFingerprint = options.expectedFingerprint

  // R-0000252: a malformed line in ~/.ssh/known_hosts (truncated entry,
  // garbage after a partial write, missing algorithm/key fields) makes
  // `scannedLinePublicKey` throw. Callers expect a boolean result so they
  // can treat the line as drift; an uncaught exception escaping past
  // `check`/`apply` would mean a single corrupted entry breaks the entire
  // module. Treat malformed lines as "does not match" so the drift path
  // takes over (ssh-keygen -R replaces them with verified entries).
  try {
    const publicKeyMatches =
      normalizedExpectedKey != null && scannedLinePublicKey(line) === normalizedExpectedKey
    const fingerprintMatches =
      expectedFingerprint != null && scannedLineFingerprint(line) === expectedFingerprint
    return publicKeyMatches || fingerprintMatches
  } catch {
    return false
  }
}

function getVerifiedScannedHostKeyLines(
  host: string,
  scannedLines: string[],
  options: KnownHostsOptions
): string[] {
  const normalizedExpectedKey =
    options.publicKey == null ? null : normalizePublicKey(options.publicKey)
  const expectedFingerprint = options.expectedFingerprint

  if (normalizedExpectedKey == null && expectedFingerprint == null) {
    throw new Error(
      `ssh.knownHosts(${host}) requires expectedFingerprint or publicKey before accepting ssh-keyscan output`
    )
  }

  const verifiedLines = scannedLines.filter((line) => lineMatchesTrustAnchor(line, options))

  if (verifiedLines.length === 0) {
    throw new Error(
      `ssh.knownHosts(${host}) could not verify the scanned host key against the provided trust anchor`
    )
  }

  return verifiedLines
}

function hasKnownHostsTrustAnchor(options?: KnownHostsOptions): boolean {
  return options?.expectedFingerprint != null || options?.publicKey != null
}

function assertKnownHostsPort(host: string, options?: KnownHostsOptions): void {
  if (options?.port === undefined) return
  if (!isValidTcpPort(options.port)) {
    throw new Error(`ssh.knownHosts(${host}) port must be an integer between 1 and 65535`)
  }
}

function hasUnsafeKnownHostsHostCharacter(host: string): boolean {
  for (const character of host) {
    const codePoint = character.codePointAt(0)
    if (codePoint == null) return true
    if (
      codePoint <= ASCII_SPACE_CODE_POINT ||
      codePoint === ASCII_DELETE_CODE_POINT ||
      character.trim().length === 0
    ) {
      return true
    }
  }
  return false
}

function assertKnownHostsHost(host: string): void {
  if (host.length === 0 || host.startsWith("-") || hasUnsafeKnownHostsHostCharacter(host)) {
    throw new Error(
      `ssh.knownHosts host must not be empty, start with '-', or contain whitespace/control characters: ${JSON.stringify(host)}`
    )
  }
}

function knownHostsLookupTarget(host: string, options?: KnownHostsOptions): string {
  const port = options?.port
  if (port == null || port === DEFAULT_SSH_PORT) return host
  return `[${host}]:${port}`
}

function sshKeyscanCommand(host: string, options?: KnownHostsOptions): string {
  const port = options?.port
  if (port == null || port === DEFAULT_SSH_PORT) {
    return `ssh-keyscan -H ${shellQuote(host)}`
  }
  return `ssh-keyscan -p ${port} -H ${shellQuote(host)}`
}

function sshKeygenKnownHostsFileArgument(knownHostsPath?: string): string {
  return knownHostsPath == null ? "" : ` -f ${shellQuote(knownHostsPath)}`
}

function validateKnownHostsHome(home: string): string {
  if (home.length === 0 || home === "/" || !home.startsWith("/")) {
    throw new Error("failed to resolve a safe home directory")
  }
  return home
}

async function resolveKnownHostsPaths(conn: SshConnection): Promise<{
  home: string
  knownHostsPath: string
  sshDirectoryPath: string
}> {
  const home = validateKnownHostsHome(await conn.output("printf '%s' \"$HOME\""))
  const target = knownHostsTarget(home)
  await confirmKnownHostsTarget(conn, target)
  return target
}

async function resolveKnownHostsPathsForState(
  conn: SshConnection,
  parameters: { host: string; state: KnownHostsState }
): Promise<{ failure: ModuleResult; paths: null } | { failure: null; paths: KnownHostsPaths }> {
  const { host, state } = parameters
  try {
    const paths = await resolveKnownHostsPaths(conn)
    return { failure: null, paths }
  } catch (error) {
    if (isKnownHostsPathValidationError(error)) {
      return {
        failure: failed(`[ssh.knownHosts: ${host} (${state})] ${error.message}`),
        paths: null,
      }
    }
    throw error
  }
}

function isKnownHostsPathValidationError(error: unknown): error is Error {
  return (
    error instanceof KnownHostsFileError ||
    (error instanceof Error &&
      (error.message.startsWith("Unexpected mktemp output:") ||
        error.message.startsWith("Unexpected mktemp directory:") ||
        error.message === "failed to resolve a safe home directory"))
  )
}

async function createKnownHostsTemporaryPath(
  conn: SshConnection,
  sshDirectoryPath: string
): Promise<string> {
  // R-0000565 hardening: pass the staging directory via `-p` and separate
  // the template with `--`, mirroring `createAuthorizedKeysTemporaryPath`
  // and `allocateRemoteScriptPath`. Defense-in-depth in case
  // `validateKnownHostsHome` is ever loosened to accept paths without a
  // leading slash, so a future caller-controlled value cannot be parsed
  // as a `mktemp` option.
  const template = `${KNOWN_HOSTS_TEMPORARY_PREFIX}.XXXXXX`
  const temporaryPath = await conn.output(
    `mktemp -p ${shellQuote(sshDirectoryPath)} -- ${shellQuote(template)}`
  )
  return validateMktempPath(sshDirectoryPath, temporaryPath, KNOWN_HOSTS_TEMPORARY_PREFIX)
}

async function ensureSshDirectoryForKnownHosts(
  conn: SshConnection,
  parameters: {
    host: string
    sshDirectoryPath: string
  }
): Promise<ModuleResult | null> {
  const { host, sshDirectoryPath } = parameters
  const directory = shellQuote(sshDirectoryPath)
  const result = await conn.exec(
    `[ ! -L ${directory} ] || { echo '.ssh must not be a symlink' >&2; exit 1; }; if [ -e ${directory} ]; then [ -d ${directory} ] || { echo '.ssh must be a directory' >&2; exit 1; }; else mkdir -p ${directory}; fi; [ -d ${directory} ] && [ ! -L ${directory} ] || { echo '.ssh must be a real directory' >&2; exit 1; }; chmod 700 ${directory}`,
    MUTATION_EXEC_OPTS
  )
  if (result.code !== 0) {
    return failedCommand(
      `[ssh.knownHosts: ${host} (present)] failed to prepare .ssh directory`,
      result
    )
  }
  return null
}

async function ensureKnownHostsIsNotSymlink(
  conn: SshConnection,
  parameters: {
    host: string
    knownHostsPath: string
    state: KnownHostsState
  }
): Promise<ModuleResult | null> {
  const { host, knownHostsPath, state } = parameters
  const result = await conn.exec(
    `[ ! -L ${shellQuote(knownHostsPath)} ] || { echo 'known_hosts must not be a symlink' >&2; exit 1; }`,
    MUTATION_EXEC_OPTS
  )
  if (result.code !== 0) {
    return failedCommand(
      `[ssh.knownHosts: ${host} (${state})] known_hosts symlink check failed`,
      result
    )
  }
  return null
}

/**
 * R-0000173: ssh-keygen -F documents only exit codes 0 (host found) and 1
 * (host not found). Anything else (e.g. 2 for argument errors, 255 for
 * known_hosts file corruption) is an unexpected condition that must surface
 * as a failure instead of being silently coerced into "not found".
 *
 * @param exitCode - The exit code returned by `ssh-keygen -F`.
 * @returns `true` when the exit code is one of the documented values.
 */
function isExpectedSshKeygenLookupExitCode(exitCode: number): boolean {
  return exitCode === 0 || exitCode === 1
}

class SshKeygenLookupError extends Error {
  public readonly exitCode: number
  public readonly stderr: string

  public constructor(host: string, exitCode: number, stderr: string) {
    super(
      `ssh.knownHosts(${host}) ssh-keygen -F exited with unexpected code ${String(exitCode)}: ${stderr.trim() || "no stderr"}`
    )
    this.name = "SshKeygenLookupError"
    this.exitCode = exitCode
    this.stderr = stderr
  }
}

async function hasMatchingKnownHostTrustAnchor(
  conn: SshConnection,
  parameters: { options: KnownHostsOptions } & KnownHostsLookupParameters
): Promise<boolean> {
  const { host, knownHostsPath, options } = parameters
  const result = await conn.exec(
    `ssh-keygen -F ${shellQuote(knownHostsLookupTarget(host, options))}${sshKeygenKnownHostsFileArgument(knownHostsPath)}`,
    {
      ignoreExitCode: true,
      silent: true,
    }
  )
  if (result.code === 1) return false
  // R-0000173: code 0 means a match was found; any other value is a real
  // error that must propagate so the caller can return a failed result.
  if (!isExpectedSshKeygenLookupExitCode(result.code)) {
    throw new SshKeygenLookupError(host, result.code, result.stderr)
  }

  const knownHostLines = parseHostKeyLines(result.stdout)

  if (knownHostLines.length === 0) return false

  return knownHostLines.every((line) => lineMatchesTrustAnchor(line, options))
}

async function getKnownHostLines(
  conn: SshConnection,
  parameters: KnownHostsLookupParameters
): Promise<string[]> {
  const { host, knownHostsPath, options } = parameters
  const result = await conn.exec(
    `ssh-keygen -F ${shellQuote(knownHostsLookupTarget(host, options))}${sshKeygenKnownHostsFileArgument(knownHostsPath)}`,
    {
      ignoreExitCode: true,
      silent: true,
    }
  )
  if (result.code === 1) return []
  // R-0000173: same guard as hasMatchingKnownHostTrustAnchor — refuse to
  // silently treat unexpected codes (corrupted known_hosts, bad argv) as
  // an empty result set.
  if (!isExpectedSshKeygenLookupExitCode(result.code)) {
    throw new SshKeygenLookupError(host, result.code, result.stderr)
  }
  return parseHostKeyLines(result.stdout)
}

async function hasKnownHostEntry(
  conn: SshConnection,
  parameters: KnownHostsLookupParameters
): Promise<boolean> {
  const { host, knownHostsPath, options } = parameters
  const result = await conn.exec(
    `ssh-keygen -F ${shellQuote(knownHostsLookupTarget(host, options))}${sshKeygenKnownHostsFileArgument(knownHostsPath)}`,
    {
      ignoreExitCode: true,
      silent: true,
    }
  )
  if (result.code === 1) return false
  if (!isExpectedSshKeygenLookupExitCode(result.code)) {
    throw new SshKeygenLookupError(host, result.code, result.stderr)
  }
  return parseHostKeyLines(result.stdout).length > 0
}

async function resolveKnownHostsAbsentLookup(
  conn: SshConnection,
  parameters: KnownHostsLookupParameters
): Promise<{ failure: ModuleResult; known: null } | { failure: null; known: boolean }> {
  const { host } = parameters
  try {
    return { failure: null, known: await hasKnownHostEntry(conn, parameters) }
  } catch (error) {
    if (isSshKeygenLookupError(error)) {
      return {
        failure: failed(`[ssh.knownHosts: ${host} (absent)] ${error.message}`),
        known: null,
      }
    }
    throw error
  }
}

function isSshKeygenLookupError(error: unknown): error is SshKeygenLookupError {
  return error instanceof SshKeygenLookupError
}

/**
 * Filter `verifiedLines` down to those that are not yet present in
 * `~/.ssh/known_hosts`. Each verified line is compared against the file with
 * `grep -qxF` (whole-line literal match) so the apply path appends only
 * missing entries. R-0000038: prevents duplicate entries when a re-run lands
 * in `needs-apply` (e.g. trust-anchor mismatch on a single algorithm) but
 * the bulk of the lines are already on disk.
 *
 * @param conn - The SSH connection.
 * @param knownHostsPath - Absolute known_hosts path to inspect.
 * @param verifiedLines - Lines that passed trust-anchor verification.
 * @returns The subset of `verifiedLines` that still need to be appended.
 */
async function filterMissingKnownHostLines(
  conn: SshConnection,
  knownHostsPath: string,
  verifiedLines: string[]
): Promise<string[]> {
  const checks = await Promise.all(
    verifiedLines.map(async (line) =>
      conn.test(`grep -qxF ${shellQuote(line)} ${shellQuote(knownHostsPath)}`)
    )
  )
  return verifiedLines.filter((_line, index) => !checks[index])
}

/**
 * R-0000170: resolve the verified scanned host key lines or convert a
 * verification throw into a failed ModuleResult. Keeps the verification
 * boundary in a single helper so applyKnownHostsPresent stays under the
 * project's max-statements lint cap.
 *
 * @param host - The hostname or IP address being scanned.
 * @param scannedLines - The raw lines returned by ssh-keyscan.
 * @param options - The knownHosts options containing the trust anchor.
 * @returns A tuple of (verifiedLines, failureResult). Exactly one is set.
 */
function resolveVerifiedLines(
  host: string,
  scannedLines: string[],
  options: KnownHostsOptions
): { failure: ModuleResult; verifiedLines: null } | { failure: null; verifiedLines: string[] } {
  try {
    const verifiedLines = getVerifiedScannedHostKeyLines(host, scannedLines, options)
    return { failure: null, verifiedLines }
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return {
      failure: failed(`[ssh.knownHosts: ${host} (present)] ${detail}`),
      verifiedLines: null,
    }
  }
}

/**
 * R-0000173: resolve the existing known_hosts lines or convert an
 * unexpected ssh-keygen exit code (corrupt file, bad argv) into a failed
 * ModuleResult instead of letting it escape as an uncaught exception.
 *
 * @param conn - The SSH connection.
 * @param parameters - Lookup context.
 * @param parameters.host - The hostname being looked up.
 * @param parameters.knownHostsPath - Optional explicit known_hosts path.
 * @param parameters.options - The knownHosts options carrying the optional port.
 * @returns A tuple of (existingLines, failureResult). Exactly one is set.
 */
async function resolveExistingKnownHostLines(
  conn: SshConnection,
  parameters: KnownHostsLookupParameters
): Promise<
  { existingLines: null; failure: ModuleResult } | { existingLines: string[]; failure: null }
> {
  const { host, knownHostsPath } = parameters
  try {
    const existingLines =
      knownHostsPath != null && !(await conn.exists(knownHostsPath))
        ? []
        : await getKnownHostLines(conn, parameters)
    return { existingLines, failure: null }
  } catch (error) {
    if (isSshKeygenLookupError(error)) {
      return {
        existingLines: null,
        failure: failed(`[ssh.knownHosts: ${host} (present)] ${error.message}`),
      }
    }
    throw error
  }
}

/**
 * Compute the lines that still need to be appended to `~/.ssh/known_hosts`,
 * removing any drifted entries first when the existing lines do not match
 * the configured trust anchor.
 *
 * @param conn - The SSH connection.
 * @param parameters - Reconciliation context.
 * @param parameters.host - The hostname being scanned.
 * @param parameters.knownHostsPath - Absolute known_hosts path to reconcile.
 * @param parameters.options - The knownHosts options carrying the trust anchor.
 * @param parameters.existingLines - Lines currently present in known_hosts.
 * @param parameters.verifiedLines - Lines that passed trust-anchor verification.
 * @returns The set of lines that still need to be written.
 */
async function reconcileKnownHostsState(
  conn: SshConnection,
  parameters: {
    existingLines: string[]
    host: string
    knownHostsPath: string
    options?: KnownHostsOptions
    verifiedLines: string[]
  }
): Promise<
  | { failure: ModuleResult; lines: null; mode: null }
  | { failure: null; lines: string[]; mode: "append" | "replace" }
> {
  const { existingLines, knownHostsPath, options, verifiedLines } = parameters
  const hasMismatchedExistingLines = existingLines.some(
    (line) => !lineMatchesTrustAnchor(line, options ?? {})
  )
  if (hasMismatchedExistingLines) {
    return { failure: null, lines: verifiedLines, mode: "replace" }
  }
  return {
    failure: null,
    lines:
      existingLines.length > 0
        ? []
        : await filterMissingKnownHostLines(conn, knownHostsPath, verifiedLines),
    mode: "append",
  }
}

async function runSshKeyscanForKnownHosts(
  conn: SshConnection,
  host: string,
  options?: KnownHostsOptions
): Promise<{ failure: ModuleResult; lines: null } | { failure: null; lines: string[] }> {
  // R-0000214: ssh-keyscan exits non-zero when the host is unreachable, the
  // port is closed, or DNS fails. The previous `conn.output` call propagated
  // that as an uncaught exception even though `2>/dev/null` suppressed the
  // diagnostic. Run with ignoreExitCode and surface a failedCommand result.
  const result = await conn.exec(sshKeyscanCommand(host, options), {
    ignoreExitCode: true,
    silent: true,
  })
  if (result.code !== 0) {
    return {
      failure: failedCommand(`[ssh.knownHosts: ${host} (present)] ssh-keyscan failed`, result),
      lines: null,
    }
  }
  return { failure: null, lines: parseHostKeyLines(result.stdout) }
}

async function ensureKnownHostsPresentPath(
  conn: SshConnection,
  parameters: { host: string; paths: KnownHostsPaths }
): Promise<ModuleResult | null> {
  const { host, paths } = parameters
  const directoryFailure = await ensureSshDirectoryForKnownHosts(conn, {
    host,
    sshDirectoryPath: paths.sshDirectoryPath,
  })
  if (directoryFailure) return directoryFailure

  return ensureKnownHostsIsNotSymlink(conn, {
    host,
    knownHostsPath: paths.knownHostsPath,
    state: "present",
  })
}

async function rewriteReconciledKnownHosts(
  conn: SshConnection,
  parameters: {
    host: string
    options?: KnownHostsOptions
    paths: KnownHostsPaths
    reconciled: { lines: string[]; mode: "append" | "replace" }
  }
): Promise<ModuleResult> {
  const { host, options, paths, reconciled } = parameters
  if (reconciled.lines.length === 0) return { status: "ok" }
  return rewriteKnownHostsFile(conn, {
    host,
    knownHostsPath: paths.knownHostsPath,
    lines: reconciled.lines,
    mode: reconciled.mode,
    options,
    sshDirectoryPath: paths.sshDirectoryPath,
  })
}

/**
 * Apply the `state: "present"` path of `ssh.knownHosts`: scan the host,
 * verify each line against the trust anchor, and append only the lines that
 * are not yet in `~/.ssh/known_hosts` (R-0000038 idempotency).
 *
 * @param conn - The SSH connection.
 * @param parameters - Apply context for the present-state branch.
 * @param parameters.host - The hostname or IP address to scan.
 * @param parameters.options - Configuration including the trust anchor.
 * @param parameters.paths - The canonical paths protected by the shared file lock.
 * @returns A {@link ModuleResult} describing the outcome.
 */
async function applyKnownHostsPresent(
  conn: SshConnection,
  parameters: { host: string; options?: KnownHostsOptions; paths: KnownHostsPaths }
): Promise<ModuleResult> {
  const { host, options, paths } = parameters

  const scan = await runSshKeyscanForKnownHosts(conn, host, options)
  if (scan.failure) return scan.failure
  const verification = resolveVerifiedLines(host, scan.lines, options ?? {})
  if (verification.failure) return verification.failure

  const pathFailure = await ensureKnownHostsPresentPath(conn, {
    host,
    paths,
  })
  if (pathFailure) return pathFailure

  const existing = await resolveExistingKnownHostLines(conn, {
    host,
    knownHostsPath: paths.knownHostsPath,
    options,
  })
  if (existing.failure) return existing.failure

  const reconciled = await reconcileKnownHostsState(conn, {
    existingLines: existing.existingLines,
    host,
    knownHostsPath: paths.knownHostsPath,
    options,
    verifiedLines: verification.verifiedLines,
  })
  if (reconciled.failure) return reconciled.failure
  return rewriteReconciledKnownHosts(conn, {
    host,
    options,
    paths,
    reconciled,
  })
}

function knownHostsStageCommand(parameters: {
  knownHostsPath: string
  lines: string[]
  lookupTarget: string
  mode: "append" | "replace"
  temporaryPath: string
}): string {
  const { knownHostsPath, lines, lookupTarget, mode, temporaryPath } = parameters
  const quotedKnownHostsPath = shellQuote(knownHostsPath)
  const quotedLookupTarget = shellQuote(lookupTarget)
  const quotedTemporaryPath = shellQuote(temporaryPath)
  const quotedTemporaryBackupPath = shellQuote(`${temporaryPath}.old`)
  const existingKnownHostsGuard = `[ ! -L ${quotedKnownHostsPath} ] || { echo 'known_hosts must not be a symlink' >&2; exit 1; }; [ -f ${quotedKnownHostsPath} ] || { echo 'known_hosts must be a regular file' >&2; exit 1; }`
  const ensureSeparator = `if [ -s ${quotedTemporaryPath} ] && [ -n "$(tail -c 1 -- ${quotedTemporaryPath})" ]; then printf '\\n' >> ${quotedTemporaryPath}; fi`
  const writeLines =
    lines.length === 0 ? ":" : `printf '%s\\n' ${lines.map((line) => shellQuote(line)).join(" ")}`
  const copyExistingKnownHosts = `if [ -e ${quotedKnownHostsPath} ]; then ${existingKnownHostsGuard}; dd if=${quotedKnownHostsPath} iflag=nofollow status=none of=${quotedTemporaryPath} || exit $?; else : > ${quotedTemporaryPath}; fi`

  if (mode === "replace") {
    return `{ ${copyExistingKnownHosts}; ssh-keygen -R ${quotedLookupTarget} -f ${quotedTemporaryPath} >/dev/null || exit $?; rm -f -- ${quotedTemporaryBackupPath} || exit $?; ${lines.length === 0 ? ":" : ensureSeparator}; ${writeLines} >> ${quotedTemporaryPath}; }`
  }

  const appendMissingLines = lines
    .map(
      (line) =>
        `grep -qxF ${shellQuote(line)} ${quotedTemporaryPath}; grep_status=$?; if [ "$grep_status" -eq 0 ]; then :; elif [ "$grep_status" -eq 1 ]; then ${ensureSeparator}; printf '%s\\n' ${shellQuote(line)} >> ${quotedTemporaryPath}; else exit "$grep_status"; fi`
    )
    .join("; ")
  // R-0000626: read the existing known_hosts through `dd ... iflag=nofollow`
  // so the open(2) at the staging step uses `O_NOFOLLOW`. The previous
  // `awk '1' $knownHostsPath > $temporaryPath` opened the path without
  // `O_NOFOLLOW`, leaving a TOCTOU window between the `[ ! -L ]` probe in
  // `existingKnownHostsGuard` and the awk read where an attacker with
  // write access to `~/.ssh` could swap the file for a symlink and
  // redirect the read into an arbitrary file (e.g. a private key) which
  // would then be staged into the appended known_hosts. `dd iflag=nofollow`
  // fails with ELOOP at open(2) time when the path is a symlink, collapsing
  // the race window (analog R-0000617 for authorized_keys).
  return `{ ${copyExistingKnownHosts}; ${appendMissingLines}; }`
}

async function stageKnownHostsContent(
  conn: SshConnection,
  parameters: {
    host: string
    knownHostsPath: string
    lines: string[]
    lookupTarget: string
    mode: "append" | "replace"
    temporaryPath: string
  }
): Promise<ModuleResult | null> {
  const { host } = parameters
  const stageResult = await conn.exec(knownHostsStageCommand(parameters), MUTATION_EXEC_OPTS)
  if (stageResult.code !== 0) {
    return failedCommand(
      `[ssh.knownHosts: ${host} (present)] failed to stage known_hosts rewrite`,
      stageResult
    )
  }
  return null
}

async function replaceKnownHostsAtomically(
  conn: SshConnection,
  parameters: {
    host: string
    knownHostsPath: string
    sshDirectoryPath: string
    temporaryPath: string
  }
): Promise<ModuleResult | null> {
  const { host, knownHostsPath, sshDirectoryPath, temporaryPath } = parameters
  const quotedKnownHostsPath = shellQuote(knownHostsPath)
  const quotedSshDirectoryPath = shellQuote(sshDirectoryPath)
  const quotedTemporaryPath = shellQuote(temporaryPath)
  const expectedKnownHostsState = shellQuote("600 regular file")
  const backupPath = `${quotedKnownHostsPath}.paratix-backup.$$`
  const replaceResult = await conn.exec(
    `chmod 600 ${quotedTemporaryPath} && { expected_known_hosts_hash=$(sha256sum ${quotedTemporaryPath} | cut -d' ' -f1) || exit $?; [ ! -L ${quotedSshDirectoryPath} ] || { echo '.ssh must not be a symlink' >&2; exit 1; }; [ -d ${quotedSshDirectoryPath} ] || { echo '.ssh must be a directory' >&2; exit 1; }; [ ! -L ${quotedKnownHostsPath} ] || { echo 'known_hosts must not be a symlink' >&2; exit 1; }; known_hosts_backup=; rollback_known_hosts() { if [ -n "$known_hosts_backup" ] && [ -e "$known_hosts_backup" ]; then if [ ! -L ${quotedKnownHostsPath} ] && [ ${quotedKnownHostsPath} -ef "$known_hosts_backup" ]; then rm -f -- "$known_hosts_backup" || return $?; else mv -T -- "$known_hosts_backup" ${quotedKnownHostsPath} || { echo 'known_hosts rollback failed after replace error' >&2; return 1; }; fi; fi; }; if [ -e ${quotedKnownHostsPath} ]; then [ -f ${quotedKnownHostsPath} ] || { echo 'known_hosts must be a regular file' >&2; exit 1; }; known_hosts_backup=${backupPath}; [ ! -e "$known_hosts_backup" ] && [ ! -L "$known_hosts_backup" ] || { echo 'known_hosts backup path already exists' >&2; exit 1; }; ln -P -- ${quotedKnownHostsPath} "$known_hosts_backup" || exit $?; [ ! -L ${quotedKnownHostsPath} ] && [ ${quotedKnownHostsPath} -ef "$known_hosts_backup" ] || { echo 'known_hosts changed during replace; refusing to clobber' >&2; rm -f -- "$known_hosts_backup"; exit 1; }; else [ ! -e ${quotedKnownHostsPath} ] && [ ! -L ${quotedKnownHostsPath} ] || { echo 'known_hosts was recreated during replace; refusing to clobber' >&2; exit 1; }; fi; mv -T -- ${quotedTemporaryPath} ${quotedKnownHostsPath} || { replace_status=$?; rollback_known_hosts || exit $?; exit "$replace_status"; }; if [ -n "$known_hosts_backup" ]; then rm -f -- "$known_hosts_backup" || exit $?; fi; [ ! -e ${quotedTemporaryPath} ] || { echo 'known_hosts replace did not consume temporary file' >&2; exit 1; }; [ ! -L ${quotedKnownHostsPath} ] || { echo 'known_hosts must not be a symlink' >&2; exit 1; }; [ -f ${quotedKnownHostsPath} ] || { echo 'known_hosts must be a regular file' >&2; exit 1; }; known_hosts_state=$(stat -c '%a %F' ${quotedKnownHostsPath}) || exit $?; [ "$known_hosts_state" = ${expectedKnownHostsState} ] || { echo 'known_hosts metadata changed during replace' >&2; exit 1; }; known_hosts_hash=$(sha256sum ${quotedKnownHostsPath} | cut -d' ' -f1) || exit $?; [ "$known_hosts_hash" = "$expected_known_hosts_hash" ] || { echo 'known_hosts content changed during replace' >&2; exit 1; }; }`,
    MUTATION_EXEC_OPTS
  )
  if (replaceResult.code !== 0) {
    return failedCommand(
      `[ssh.knownHosts: ${host} (present)] failed to replace known_hosts`,
      replaceResult
    )
  }
  return null
}

async function rewriteKnownHostsFile(
  conn: SshConnection,
  parameters: {
    host: string
    knownHostsPath: string
    lines: string[]
    mode: "append" | "replace"
    options?: KnownHostsOptions
    sshDirectoryPath: string
  }
): Promise<ModuleResult> {
  const { host, options, sshDirectoryPath } = parameters
  let temporaryPath: string
  try {
    temporaryPath = await createKnownHostsTemporaryPath(conn, sshDirectoryPath)
  } catch (error) {
    if (isKnownHostsPathValidationError(error)) {
      return failed(`[ssh.knownHosts: ${host} (present)] ${error.message}`)
    }
    throw error
  }

  try {
    const stageFailure = await stageKnownHostsContent(conn, {
      ...parameters,
      lookupTarget: knownHostsLookupTarget(host, options),
      temporaryPath,
    })
    if (stageFailure) return stageFailure

    const replaceFailure = await replaceKnownHostsAtomically(conn, {
      ...parameters,
      temporaryPath,
    })
    if (replaceFailure) return replaceFailure

    return { status: "changed" }
  } finally {
    await conn.exec(`rm -f ${shellQuote(temporaryPath)}`, MUTATION_EXEC_OPTS)
  }
}

async function checkKnownHostsAbsentPath(
  conn: SshConnection,
  parameters: { host: string; paths: KnownHostsPaths }
): Promise<{ exists: boolean; failure: ModuleResult | null }> {
  const { host, paths } = parameters
  const directorySymlink = await conn.test(`[ -L ${shellQuote(paths.sshDirectoryPath)} ]`)
  if (directorySymlink) {
    return {
      exists: false,
      failure: failed(`[ssh.knownHosts: ${host} (absent)] .ssh must not be a symlink`),
    }
  }
  const knownHostsSymlink = await conn.test(`[ -L ${shellQuote(paths.knownHostsPath)} ]`)
  if (knownHostsSymlink) {
    return {
      exists: false,
      failure: failed(`[ssh.knownHosts: ${host} (absent)] known_hosts must not be a symlink`),
    }
  }
  return { exists: await conn.exists(paths.knownHostsPath), failure: null }
}

async function applyKnownHostsAbsent(
  conn: SshConnection,
  parameters: { host: string; options?: KnownHostsOptions; paths: KnownHostsPaths }
): Promise<ModuleResult> {
  const { host, options, paths } = parameters
  const pathCheck = await checkKnownHostsAbsentPath(conn, { host, paths })
  if (pathCheck.failure) return pathCheck.failure
  if (!pathCheck.exists) return { status: "ok" }

  const lookup = await resolveKnownHostsAbsentLookup(conn, {
    host,
    knownHostsPath: paths.knownHostsPath,
    options,
  })
  if (lookup.failure != null) return lookup.failure
  if (!lookup.known) return { status: "ok" }

  return rewriteKnownHostsFile(conn, {
    host,
    knownHostsPath: paths.knownHostsPath,
    lines: [],
    mode: "replace",
    options,
    sshDirectoryPath: paths.sshDirectoryPath,
  })
}

async function applyKnownHosts(
  conn: SshConnection,
  parameters: { host: string; options?: KnownHostsOptions; state: KnownHostsState }
): Promise<ModuleResult> {
  const { host, options, state } = parameters
  const resolution = await resolveKnownHostsPathsForState(conn, { host, state })
  if (resolution.failure) return resolution.failure
  const paths = resolution.paths
  const target = knownHostsTarget(paths.sshDirectoryPath.slice(0, -SSH_DIRECTORY_SUFFIX.length))
  return withKnownHostsLock(conn, target, {
    name: `ssh.knownHosts: ${host} (${state})`,
    async section() {
      return state === "present"
        ? applyKnownHostsPresent(conn, { host, options, paths })
        : applyKnownHostsAbsent(conn, { host, options, paths })
    },
  })
}

// R-0000835: extract the check body so the surrounding `check` lambda
// only carries the try/catch shell. Keeping the lambda flat keeps the
// `complexity` lint budget headroom for future trust-anchor variants.
async function evaluateKnownHostsCheck(
  conn: SshConnection,
  parameters: { host: string; options?: KnownHostsOptions; state: KnownHostsState }
): Promise<"needs-apply" | "ok"> {
  const { host, options, state } = parameters
  // R-0000550: route the check through the same known_hosts path that
  // apply uses. Without forwarding `knownHostsPath`, `ssh-keygen -F`
  // would default to `$HOME/.ssh/known_hosts`, which can diverge from
  // the path resolved in the apply path (e.g. when running with a
  // different effective HOME). The lookup must operate on the file
  // that apply would actually mutate.
  const knownHostsPaths = await resolveKnownHostsPaths(conn)
  const knownHostsPath = knownHostsPaths.knownHostsPath

  if (state === "present" && hasKnownHostsTrustAnchor(options)) {
    return (await hasMatchingKnownHostTrustAnchor(conn, {
      host,
      knownHostsPath,
      options: options ?? {},
    }))
      ? "ok"
      : NEEDS_APPLY
  }

  // R-0000713: defense-in-depth — `state === "present"` is rejected at
  // module construction when no trust anchor is configured (see
  // `hasKnownHostsTrustAnchor` guard above the returned module). If a
  // future refactor or option mutation lets execution reach here with
  // state="present" and no anchor, the bare `ssh-keygen -F` fallback
  // below would happily report "ok" for any pre-existing entry —
  // including a stale TOFU acceptance — without verifying the captured
  // host key against the configured anchor. Fail closed by returning
  // NEEDS_APPLY so apply re-runs the verification path.
  if (state === "present") {
    return NEEDS_APPLY
  }

  const hostKnown = await hasKnownHostEntry(conn, { host, knownHostsPath, options })
  return hostKnown ? NEEDS_APPLY : "ok"
}

/**
 * Modules for managing SSH client-side resources such as known hosts
 * and authorized keys.
 */
export const ssh = {
  /**
   * Ensure a public key is present in (or absent from) a user's `authorized_keys` file.
   *
   * Entries are identified by the key blob (algorithm plus base64 key data),
   * not by the exact line. When `state` is `"present"` (the default), the
   * target line is `<options> <key>` (or just `<key>` without options), with
   * `key` written exactly as passed. Exactly one line per key blob is kept:
   * the first existing line of the blob is replaced in place when its options
   * or trailing comment differ, later lines of the same blob are removed, and
   * the line is appended when the blob is missing. The `.ssh` directory
   * (0700) and the `authorized_keys` file (0600) are created with the user's
   * primary group. When `state` is `"absent"`, every line of the blob is
   * removed regardless of options and comment. Comment, blank and unrelated
   * lines stay byte-identical.
   *
   * Options are structured and serialized deterministically (`restrict`
   * first, then alphabetical by OpenSSH option name); invalid options throw
   * at construction. If `options` is omitted and an existing line of the same
   * key carries options, `present` fails (naming only the option names) instead
   * of silently dropping restrictions; pass `options: {}` to remove them.
   * A line that cannot be parsed but contains the key blob as a token makes
   * both states fail, because sshd may still honor it; so does the same blob
   * under another key type. `cert-authority` lines are left unchanged, even
   * for the same blob. Unknown settings throw.
   * Several lines per key with different `from`/`command` options are not
   * supported, and two calls for the same user and key with different options
   * overwrite each other on every run. `environment` takes effect only when sshd's
   * `PermitUserEnvironment` allows it.
   *
   * `sameOptionsAs` protects a key rotation: before this key is written, the
   * declared `options` must equal the options of the existing line of that
   * other key on the host (names case-insensitive, values byte-exact, repeats
   * counted; order only matters with `restrict`). A difference, an unreadable option block or several option
   * variants of that key make check `needs-apply` and dry-run and apply
   * `failed` without writing; `allowOptionChange: true` accepts a deliberate
   * change. Without a line of that key the guard is inactive, which the result
   * detail notes.
   *
   * @param user - The target user whose `authorized_keys` file is managed.
   * @param key - The full public key string (e.g. `"ssh-ed25519 AAAA... comment"`); an options prefix is rejected.
   * @param options - Optional settings.
   * @param options.allowOptionChange - Accept options that differ from `sameOptionsAs`; only with `sameOptionsAs`.
   * @param options.options - Structured key options such as `restrict`, `command` or `from`.
   * @param options.sameOptionsAs - Public key whose existing line must carry the same options; only with `"present"`.
   * @param options.state - Whether the key should be `"present"` or `"absent"`. Defaults to `"present"`.
   * @returns A Module that manages the authorized key entry.
   * @example
   * ssh.authorizedKeys("ops-ro", publicKey, {
   *   options: { command: "/usr/local/bin/ops-ro-shell", from: ["10.0.0.0/8"], restrict: true },
   * })
   */
  authorizedKeys(user: string, key: string, options?: AuthorizedKeysOptions): Module {
    assertValidUserName(user)
    assertAuthorizedKeyValue(key)
    const target = resolveAuthorizedKeysTarget(key, options)

    return {
      async _applyDryRun(conn: null | SshConnection): Promise<ModuleResult> {
        return dryRunAuthorizedKeys(conn, { target, user })
      },
      async apply(conn: null | SshConnection): Promise<ModuleResult> {
        return applyAuthorizedKeys(conn, { target, user })
      },
      async check(conn: null | SshConnection): Promise<"needs-apply" | "ok"> {
        return checkAuthorizedKeys(conn, { target, user })
      },
      name: authorizedKeysModuleName(user, target),
    }
  },
  /**
   * Manage the principals file used for SSH user-certificate authorization.
   *
   * The fixed global CA path and the `AuthorizedPrincipalsFile` template are
   * shared with {@link trustedUserCa}; use the same `principalsFile` value in
   * both calls when overriding the default. Apply principal files before
   * enabling CA trust, and remove CA trust before removing their files.
   *
   * @param user - The existing Unix login user whose expanded principals file is managed.
   * @param principals - Principal names; duplicates are normalized, and an empty array creates an empty file.
   * @param options - Optional template and state settings. State defaults to `"present"`.
   * @returns A module that manages only this user's expanded principals file.
   */
  authorizedPrincipals,
  /**
   * Issue or renew an OpenSSH host certificate for an existing host key.
   *
   * The signer runs on the controller only. Construction validates the public policy without
   * starting processes or resolving secrets; check and dry-run inspect public target state only.
   * Apply signs only when the key, CA, principals, or validity policy requires it, publishes via
   * reload-only transaction, and leaves a secret-free Pending marker for safe next-run recovery.
   */
  hostCertificate,
  /**
   * Ensure a host is present in (or absent from) the connecting user's `~/.ssh/known_hosts`.
   *
   * When `state` is `"present"` (the default), the host's public keys are fetched
   * via `ssh-keyscan` and written to `~/.ssh/known_hosts`. Only marker-free raw
   * host-key lines participate in lookup, trust-anchor, and reconciliation decisions;
   * existing `@cert-authority` and `@revoked` lines are preserved byte-for-byte.
   * When `state` is `"absent"`, the raw host-key entry is removed from a staged file
   * with `ssh-keygen -R`; marker lines are not treated as removable raw entries.
   * Both states use the same canonical known_hosts path and cooperative mutex as
   * {@link knownHostsCertAuthority}, so Paratix writers to one file serialize together.
   * The mutex does not coordinate unrelated external writers.
   *
   * @param host - The hostname or IP address to manage.
   * @param options - Optional settings.
   * @param options.state - Whether the host should be `"present"` or `"absent"`. Defaults to `"present"`.
   * @returns A Module that manages the known hosts entry.
   */
  knownHosts(host: string, options?: KnownHostsOptions): Module {
    assertKnownHostsHost(host)
    assertKnownHostsPort(host, options)
    const state = resolveKnownHostsState(options)

    if (state === "present" && !hasKnownHostsTrustAnchor(options)) {
      // Mirror the failure message from getVerifiedScannedHostKeyLines so the
      // construction-time rejection matches the apply-time rejection. Without
      // a trust anchor `check` could otherwise return "ok" for any pre-existing
      // entry, including ones from a prior TOFU acceptance — see R-0000029.
      throw new Error(
        `ssh.knownHosts(${host}) requires expectedFingerprint or publicKey before accepting ssh-keyscan output`
      )
    }

    return {
      async apply(conn: null | SshConnection): Promise<ModuleResult> {
        if (!conn) return failed(`[ssh.knownHosts: ${host} (${state})] SSH connection is required`)

        try {
          return await applyKnownHosts(conn, { host, options, state })
        } catch (error) {
          return failed(
            `[ssh.knownHosts: ${host} (${state})] ${error instanceof Error ? error.message : String(error)}`
          )
        }
      },
      async check(conn: null | SshConnection): Promise<"needs-apply" | "ok"> {
        if (!conn) return NEEDS_APPLY
        // R-0000835: wrap the entire check body in try/catch. The helpers
        // below can throw `SshKeygenLookupError` (unexpected `ssh-keygen -F`
        // exit code) or path-validation errors raised by
        // `resolveKnownHostsPaths` (e.g. unsafe `$HOME`). Letting those
        // exceptions escape from `check` would crash the runner; the apply
        // path already converts them into failed `ModuleResult`s. Fail
        // closed by returning NEEDS_APPLY so the apply path is responsible
        // for surfacing the failure with full context.
        try {
          return await evaluateKnownHostsCheck(conn, { host, options, state })
        } catch (error) {
          if (isSshKeygenLookupError(error) || isKnownHostsPathValidationError(error)) {
            return NEEDS_APPLY
          }
          throw error
        }
      },
      name: `ssh.knownHosts: ${host} (${state})`,
    }
  },
  knownHostsCertAuthority,

  /** Controller-only host-certificate signer factories; construction has no process or secret side effects. */
  signer: hostCertificateSigner,

  /**
   * Manage the host-wide SSH user-certificate CA trust configuration.
   *
   * `publicKey` accepts one or more complete OpenSSH public-key lines and is
   * required for `state: "present"`; `state: "absent"` may omit it. The CA is
   * always stored at `/etc/ssh/trusted_user_ca_keys`, while the principals
   * template defaults to `/etc/ssh/auth_principals/%u` and must match the value
   * used by {@link authorizedPrincipals}. `revokedKeys` is unmanaged when
   * omitted; when supplied, a missing target is initialized as an empty text
   * file and existing text/KRL content is preserved.
   *
   * @param options - The discriminated CA, principals-template, revocation, and state settings.
   * @returns A module that manages the CA file and its global sshd directives.
   */
  trustedUserCa,

  /**
   * Prove that a key logs in on its own, before the key it replaces is removed.
   *
   * Reads the user's `authorized_keys` read-only. When the blob of `publicKey`
   * is missing, check reports `needs-apply` without logging in, apply fails
   * with "new key is not installed" and dry-run reports `skipped`. Otherwise it
   * opens a fresh connection to the same host, port and host key as the main
   * session, offering only `privateKey` (never the agent, a password or a
   * certificate), with exactly one attempt. The accepted key must have the
   * fingerprint of `publicKey`, and `id -un` must print `user`; `loginOnly`
   * skips the command for accounts with a forced command. `sudo: true` runs a
   * non-interactive sudo test, only for the server definition's account. A
   * passed check is `ok`, never `changed`, and is remembered per connection
   * and `authorized_keys` content, so a recipe's second check logs in again
   * only after the file changed.
   *
   * With `replaces`, a masked `Warning:` line on stderr says when the main
   * connection itself authenticates as `user` with that raw key.
   *
   * @param user - The account to log in as.
   * @param options - The new key, its private key file and the check options.
   * @returns A module that never changes the target.
   * @example
   * ssh.verifyLogin("deploy", {
   *   privateKey: "~/.ssh/deploy_new",
   *   publicKey: newPublicKey,
   *   replaces: oldPublicKey,
   * })
   */
  verifyLogin,
}
