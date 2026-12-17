/**
 * Settings of `ssh.verifyLogin` (issue #315) and their validation at
 * construction. Nothing is resolved or read here.
 */
import { assertSecretHandle, type SecretHandle } from "./deferredSecret.js"
import { assertValidUserName } from "./posixNames.js"
import {
  assertAuthorizedKeyValue,
  authorizedKeyFingerprint,
  type AuthorizedKeyIdentity,
  authorizedKeyIdentity,
} from "./sshPublicKeyValidation.js"

/** Settings for `ssh.verifyLogin`. */
export type VerifyLoginOptions = {
  /**
   * Only log in, compare the accepted key and close again, without running a
   * command. Needed for accounts with `command=`, `ForceCommand` or a
   * restricted shell, which would run the forced command instead of `id -un`.
   * Cannot be combined with `sudo`.
   */
  loginOnly?: boolean
  /**
   * Passphrase of an encrypted `privateKey`; ignored when the key file is not
   * encrypted. Prefer a handle from `secret.provider(…).deferred(reference)`
   * or a value read from `process.env` over a string literal in the playbook.
   * A handle is resolved only when the new key is installed and a login is
   * due. The value never appears in messages or output. This is independent
   * of `SshConfig.passphrase`, which protects the main session's key.
   */
  passphrase?: SecretHandle | string
  /** Private key file of the new key on the controller; a leading `~` is expanded. */
  privateKey: string
  /** The new public key; the login must be accepted with exactly this key. */
  publicKey: string
  /**
   * The public key being replaced. Adds its fingerprint to the module name and
   * enables a masked `Warning:` line on stderr when the main connection itself
   * authenticates as `user` with that raw key (not a certificate), because
   * removing it would then lock out the running session. Must differ from
   * `publicKey`.
   */
  replaces?: string
  /**
   * Also run a non-interactive sudo test on the check connection. Only for the
   * account of the server definition (`SshConfig.user`); uses the sudo password
   * known in this run (configured or already entered), otherwise `sudo -n`.
   */
  sudo?: boolean
}

/** The validated settings of one `ssh.verifyLogin` instance. */
export type VerifyLoginSpec = {
  identity: AuthorizedKeyIdentity
  label: string
  loginOnly: boolean
  newFingerprint: string
  passphrase?: SecretHandle | string
  privateKey: string
  replacesFingerprint?: string
  sudo: boolean
  user: string
}

const VERIFY_LOGIN_SETTINGS = new Set([
  "loginOnly",
  "passphrase",
  "privateKey",
  "publicKey",
  "replaces",
  "sudo",
])

function settingError(message: string): Error {
  return new Error(`ssh.verifyLogin: ${message}`)
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false
  const prototype: unknown = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function readOptionalBoolean(options: Record<string, unknown>, name: string): boolean {
  const value = options[name]
  if (value === undefined) return false
  if (typeof value !== "boolean") throw settingError(`${name} must be a boolean`)
  return value
}

function readPublicKey(options: Record<string, unknown>, name: string): AuthorizedKeyIdentity {
  const value = options[name]
  if (typeof value !== "string") throw settingError(`${name} must be a public key string`)
  try {
    assertAuthorizedKeyValue(value)
  } catch (error) {
    throw new Error(`ssh.verifyLogin: ${name} must be a valid public key`, { cause: error })
  }
  return authorizedKeyIdentity(value)
}

function readPassphrase(options: Record<string, unknown>): SecretHandle | string | undefined {
  const value = options.passphrase
  if (value === undefined || typeof value === "string") {
    if (value === "") throw settingError("passphrase must not be empty")
    return value
  }
  // Rejects copies, JSON reconstructions and handles of foreign registries.
  assertSecretHandle(value)
  return value
}

function readPrivateKeyPath(options: Record<string, unknown>): string {
  const value = options.privateKey
  if (typeof value !== "string" || value.length === 0) {
    throw settingError("privateKey must be a non-empty path")
  }
  if (value.includes("\0")) throw settingError("privateKey must not contain NUL characters")
  return value
}

function assertKnownSettings(options: unknown): asserts options is Record<string, unknown> {
  if (!isPlainObject(options)) throw settingError("settings must be a plain object")
  for (const setting of Object.keys(options)) {
    if (!VERIFY_LOGIN_SETTINGS.has(setting)) {
      throw settingError(`unsupported setting ${JSON.stringify(setting)}`)
    }
  }
}

/**
 * Read the new key and the optional replaced key.
 *
 * @param options - The settings bag.
 * @returns The new key's identity and the replaced key's fingerprint, if any.
 */
function readKeys(options: Record<string, unknown>): {
  identity: AuthorizedKeyIdentity
  replacesFingerprint?: string
} {
  const identity = readPublicKey(options, "publicKey")
  if (options.replaces === undefined) return { identity }
  const replaces = readPublicKey(options, "replaces")
  if (replaces.blob === identity.blob) {
    throw settingError("replaces must name a different key than publicKey")
  }
  return { identity, replacesFingerprint: authorizedKeyFingerprint(replaces) }
}

function readModes(options: Record<string, unknown>): { loginOnly: boolean; sudo: boolean } {
  const loginOnly = readOptionalBoolean(options, "loginOnly")
  const sudo = readOptionalBoolean(options, "sudo")
  if (loginOnly && sudo) throw settingError("loginOnly and sudo cannot be combined")
  return { loginOnly, sudo }
}

/**
 * Validate the settings at construction; unknown settings throw.
 *
 * @param user - The account to log in as.
 * @param options - The untrusted settings.
 * @returns The validated specification.
 */
export function resolveVerifyLoginSpec(user: string, options: unknown): VerifyLoginSpec {
  assertValidUserName(user)
  assertKnownSettings(options)
  const { identity, replacesFingerprint } = readKeys(options)
  const modes = readModes(options)
  const newFingerprint = authorizedKeyFingerprint(identity)
  const passphrase = readPassphrase(options)
  const replacesSuffix =
    replacesFingerprint === undefined ? "" : ` (replaces ${replacesFingerprint})`
  return {
    identity,
    label: `ssh.verifyLogin: ${user} ${newFingerprint}${replacesSuffix}`,
    ...modes,
    newFingerprint,
    ...(passphrase === undefined ? {} : { passphrase }),
    privateKey: readPrivateKeyPath(options),
    ...(replacesFingerprint === undefined ? {} : { replacesFingerprint }),
    user,
  }
}
