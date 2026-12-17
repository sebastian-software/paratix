import type { HostKeyInfo } from "@paratix/ssh-native"
import type { Readable, Writable } from "node:stream"

export type TransportErrorCode =
  | "ABORTED"
  | "AUTH_FAILED"
  | "CHANNEL_OPEN_FAILED"
  | "CONNECT_FAILED"
  | "DISCONNECTED"
  | "ENCRYPTED_KEY"
  | "HOST_KEY_REJECTED"
  | "INTERNAL"
  | "KEY_DECRYPT_FAILED"
  | "PROTOCOL"
  | "SFTP_STATUS"
  | "TIMEOUT"
  | "UNSUPPORTED_KEY"

/** Internal failure classification; the original transport value remains the cause. */
export class TransportError extends Error {
  public constructor(
    public readonly transportCode: TransportErrorCode,
    cause: unknown
  ) {
    super(cause instanceof Error ? cause.message : String(cause), { cause })
    this.name = "TransportError"
  }
}

/**
 * Restore the existing public error contract at the policy boundary.
 * @param error - An internal rejection value.
 * @returns The original lower-level value, or the unchanged policy error.
 */
export function unwrapTransportError(error: unknown): unknown {
  return error instanceof TransportError ? error.cause : error
}

export type TransportConnectOptions = {
  agent?: string
  agentForward?: boolean
  certificate?: Buffer
  host: string
  hostCertificates?: boolean
  /**
   * Passphrase of an encrypted `privateKey`. Owned by the caller, which
   * zero-fills it after the attempt; the adapter passes a per-attempt copy.
   */
  passphrase?: Buffer
  password?: string
  port: number
  privateKey?: Buffer | string
  readyTimeout: number
  signal?: AbortSignal
  username: string
  verifyHostKey: (key: Buffer, info?: HostKeyInfo) => boolean | Promise<boolean>
}

export type TransportExit = { code: null | number; signal: null | string }
export type TransportExecChannel = {
  close: () => void
  onExit: (listener: (exit: TransportExit) => void) => () => void
  stderr: Readable
  stdin: Writable
  stdout: Readable
}
export type TransportSftpSession = {
  createReadStream: (path: string) => Readable
  createWriteStream: (path: string, options: { mode: number }) => Writable
  end: () => void
}
/**
 * The client identity the server accepted, as the transport reports it after login.
 * Internal only: it never reaches the public `getConnectionInfo()` type.
 */
export type TransportClientIdentity = {
  /** `SHA256:` fingerprint of the accepted public key; the certified key for certificates. */
  fingerprint?: string
  /** Whether a raw key or a certificate authenticated the session. */
  identityKind?: "certificate" | "key"
  /** The authentication method, e.g. `agent`, `publickey` or `password`. */
  method: string
}

/**
 * Optional handoff callbacks preserve same-tick stream collection when available.
 * Implementations may ignore them: consumers must also accept the Promise result,
 * deduplicate delivery, and observe buffered data and exit for late subscribers.
 */
export type TransportConnection = {
  /**
   * The accepted client identity after a successful connect. Optional, so
   * transports and fakes that cannot report it stay valid; callers treat a
   * missing value as unknown.
   */
  clientIdentity?: () => TransportClientIdentity | undefined
  close: () => Promise<void>
  destroy: () => void
  exec: (
    command: string,
    onChannel?: (channel: TransportExecChannel) => void
  ) => Promise<TransportExecChannel>
  onDisconnect: (listener: (error: TransportError) => void) => () => void
  sftp: (onSession?: (session: TransportSftpSession) => void) => Promise<TransportSftpSession>
}
export type Transport = {
  connect: (options: TransportConnectOptions) => Promise<TransportConnection>
}
