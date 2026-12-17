/**
 * Internal access path from modules to the runner's SSH connection.
 *
 * The public `SshConnection` type stays unchanged. Modules that need
 * connection internals (such as whether `SshConfig.passphrase` is configured)
 * look them up here by the connection object they received. The real
 * `SshConnectionImpl` registers its internals at construction; fakes and
 * wrappers do not, so a lookup for them returns `undefined` and the module
 * keeps its ordinary behavior.
 *
 * paratix ships the runner and `SshConnectionImpl` in `dist/cli.js`, while the
 * modules that read the internals live in `dist/index.js`. A module-local
 * `WeakMap` would not be visible across that bundle boundary, so the map
 * lives in a `Symbol.for`-keyed slot on `globalThis`, following
 * `secretSink.ts` and `secretPrewarm.ts`.
 *
 * Version-1 contract: `connections` is a `WeakMap` keyed by the connection
 * object; each value is an object whose `passphraseConfigured` is a boolean.
 * Optional members so far: `connectionInfo` and `verifyIsolatedLogin`, both
 * functions. Further members may be added as optional members without raising
 * `version`; readers must feature-test every optional member and treat a
 * missing one like a missing access path. Changing or removing an existing
 * member must raise `version`, so that mismatched copies fail closed.
 *
 * Any in-process code can read the slot; this is accepted under the
 * same-process trust that already lets playbooks read every secret they use.
 * Values registered here must never expose secrets as plain data.
 */

/**
 * Internal facts about the main session. The public `getConnectionInfo()`
 * type stays unchanged; these values exist only on this internal path.
 */
export type SshInternalConnectionInfo = {
  /** The account of the server definition (`SshConfig.user`). */
  readonly account: string
  /** `SHA256:` fingerprint of the client key the server accepted, when known. */
  readonly clientFingerprint?: string
  /** Whether a raw key or a certificate authenticated the main session, when known. */
  readonly identityKind?: "certificate" | "key"
}

/**
 * Request for an isolated login check. Deliberately minimal: there is no way
 * to pass an agent, a password, a certificate, ports or a sudo password.
 */
export type IsolatedLoginRequest = {
  /**
   * `SHA256:` fingerprint of the key the server must accept. When it accepts
   * another key or a certificate, no command runs and no sudo password is sent.
   */
  readonly expectedFingerprint: string
  /** Only log in and close again; run no command. Excludes `sudo`. */
  readonly loginOnly: boolean
  /** The resolved passphrase of an encrypted key file, if any. */
  readonly passphrase?: string
  /** Path of the private key file; a leading `~` is expanded. */
  readonly privateKey: string
  /** Run a non-interactive sudo test; only for the server definition's account. */
  readonly sudo: boolean
  /** The account to log in as. */
  readonly user: string
}

/** Why an isolated login check could not verify the login. */
export type IsolatedLoginFailureReason =
  "command-failed" | "connect-failed" | "host-key" | "key-file" | "login-rejected"

/**
 * Outcome of an isolated login check. A plain object, so it crosses the
 * bundle boundary without `instanceof` checks. Messages are already masked.
 */
export type IsolatedLoginOutcome =
  | {
      /** Trimmed stdout of `id -un`; absent with `loginOnly` or a foreign identity. */
      readonly account?: string
      /** `SHA256:` fingerprint of the accepted client key, when reported. */
      readonly clientFingerprint?: string
      readonly host: string
      /** Raw key or certificate, when reported. */
      readonly identityKind?: "certificate" | "key"
      readonly port: number
      readonly status: "verified"
      /** Exit code of the sudo test; absent without `sudo` or for a foreign identity or account. */
      readonly sudoExitCode?: number
      /** Which sudo test ran: with the run-known password on stdin, or `sudo -n`. */
      readonly sudoMode?: "noninteractive" | "password"
    }
  | {
      readonly detail: string
      readonly host: string
      readonly port: number
      readonly reason: IsolatedLoginFailureReason
      readonly status: "failed"
    }

/** Internals the real SSH connection exposes to modules. */
export type SshConnectionInternals = {
  /** Internal facts about the main session (optional member of version 1). */
  readonly connectionInfo?: () => SshInternalConnectionInfo
  /** Whether the server definition configures `SshConfig.passphrase`. */
  readonly passphraseConfigured: boolean
  /**
   * Open a fresh, isolated connection with exactly one identity and check the
   * login (optional member of version 1). Enforces its own limits: no agent,
   * password or certificate, one port, one attempt, the main session's host
   * key binding, and sudo only for the server definition's account.
   */
  readonly verifyIsolatedLogin?: (request: IsolatedLoginRequest) => Promise<IsolatedLoginOutcome>
}

type SshInternalAccessState = {
  readonly connections: WeakMap<object, SshConnectionInternals>
  readonly version: 1
}

const SSH_INTERNAL_ACCESS_KEY_NAME = "paratix.ssh.internalAccess"
const SSH_INTERNAL_ACCESS_KEY = Symbol.for(SSH_INTERNAL_ACCESS_KEY_NAME)

function isSshInternalAccessState(value: unknown): value is SshInternalAccessState {
  if (typeof value !== "object" || value === null) return false
  return Reflect.get(value, "version") === 1 && Reflect.get(value, "connections") instanceof WeakMap
}

function getSharedSshInternalAccessState(): SshInternalAccessState {
  const registry = globalThis as Record<symbol, unknown>
  const existing = registry[SSH_INTERNAL_ACCESS_KEY]
  if (existing === undefined) {
    const created: SshInternalAccessState = { connections: new WeakMap(), version: 1 }
    registry[SSH_INTERNAL_ACCESS_KEY] = created
    return created
  }
  if (isSshInternalAccessState(existing)) return existing
  throw new Error(
    `globalThis[Symbol.for("${SSH_INTERNAL_ACCESS_KEY_NAME}")] holds a value that is not a ` +
      "version-1 paratix SSH internal access state; another, incompatible paratix copy or " +
      "version is loaded in this process. Make sure the CLI and the playbook resolve the same " +
      "paratix installation."
  )
}

const connections = getSharedSshInternalAccessState().connections

/**
 * Register the internals of a real SSH connection.
 * @internal
 * @param connection - The connection object modules receive.
 * @param internals - The internals exposed for that connection.
 */
export function registerSshConnectionInternals(
  connection: object,
  internals: SshConnectionInternals
): void {
  connections.set(connection, Object.freeze({ ...internals }))
}

/**
 * Look up the internals of a connection.
 * @internal
 * @param connection - The connection a module received.
 * @returns The registered internals, or `undefined` for fakes, wrappers and
 *   values with a foreign shape.
 */
export function getSshConnectionInternals(connection: unknown): SshConnectionInternals | undefined {
  if (typeof connection !== "object" || connection === null) return undefined
  const internals = connections.get(connection)
  if (internals === undefined || typeof internals.passphraseConfigured !== "boolean") {
    return undefined
  }
  return internals
}
