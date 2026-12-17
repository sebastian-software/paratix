/* eslint-disable @typescript-eslint/require-await -- async interface methods of the fake host */
/**
 * Read-side fake host for `ssh.authorizedKeys` and `ssh.verifyLogin` tests:
 * account probe, no-follow read, ownership probes and the user's primary
 * group of one `authorized_keys` file. Every other command is recorded and
 * fails, so a write that should not happen shows up as a recorded command
 * and a failed step.
 */
import type { SshConnection } from "../../../src/types.js"

import {
  type AuthorizedKeysAccount,
  authorizedKeysAccountCommand,
} from "../../../src/modules/sshAuthorizedKeysAccount.js"
import { authorizedKeysReadCommand } from "../../../src/modules/sshAuthorizedKeysFile.js"
import { createMockSsh } from "../../helpers/mockSsh.js"

export const READ_HOST_USER = "alice"
const HOME = "/home/alice"
const SSH_DIRECTORY = `${HOME}/.ssh`
const KEYS = `${SSH_DIRECTORY}/authorized_keys`
const DEFAULT_HOST = "198.51.100.7"
const DEFAULT_PORT = 2222
const SSH_STRING_LENGTH_BYTES = 4
const ED25519_KEY_BYTES = 32

const ACCOUNT: AuthorizedKeysAccount = {
  dropPrefix: "",
  expectedSshDirectory: SSH_DIRECTORY,
  gid: "1000",
  uid: "1000",
  user: READ_HOST_USER,
}

export type ReadHost = {
  /** Commands the modules ran through `exec`, in order. */
  commands: () => string[]
  connection: SshConnection
  /** Current file content as UTF-8, `null` when missing. */
  content: () => null | string
  /** Commands that neither read nor probe; a write attempt shows up here. */
  foreignCommands: () => string[]
  /** Replace the file content, e.g. to simulate an earlier step. */
  setContent: (content: null | string) => void
}

type ReadHostOptions = {
  /** Host and port `getConnectionInfo()` reports. */
  host?: string
  port?: number
  /** Whether the read reports a symlinked `~/.ssh`. */
  symlinked?: boolean
  /** Whether the account does not exist (`getent` prints nothing). */
  userMissing?: boolean
}

function latin1(text: string): string {
  return Buffer.from(text, "utf8").toString("latin1")
}

/**
 * Create a fake host around one `authorized_keys` file of `alice`.
 *
 * @param initial - Initial UTF-8 content, or `null` for a missing file.
 * @param options - Connection info and failure modes.
 * @returns The fake host.
 */
export function createReadHost(initial: null | string, options: ReadHostOptions = {}): ReadHost {
  let content = initial === null ? null : latin1(initial)
  const commands: string[] = []
  const foreign: string[] = []
  const accountCommand = authorizedKeysAccountCommand({ home: HOME, user: READ_HOST_USER })
  const readCommand = authorizedKeysReadCommand({ ...ACCOUNT, expectedSshDirectory: SSH_DIRECTORY })
  const base = createMockSsh({}, { strict: false })
  const connection: SshConnection = {
    ...base,
    async exec(command) {
      commands.push(command)
      if (command === accountCommand) {
        return { code: 0, stderr: "", stdout: `none 1000 1000\n${HOME}\n\n` }
      }
      if (command === readCommand) {
        if (options.symlinked === true) {
          return { code: 1, stderr: ".ssh must not be a symlink", stdout: "" }
        }
        if (content === null) return { code: 0, stderr: "", stdout: "missing\n" }
        const encoded = Buffer.from(`${content}\n0`, "latin1").toString("base64")
        return { code: 0, stderr: "", stdout: `present\n${encoded}` }
      }
      if (command === `id -gn '${READ_HOST_USER}'`) {
        return { code: 0, stderr: "", stdout: `${READ_HOST_USER}\n` }
      }
      foreign.push(command)
      return { code: 1, stderr: "unexpected command on the read-only fake host", stdout: "" }
    },
    async exists(path) {
      return path === SSH_DIRECTORY || (path === KEYS && content !== null)
    },
    getConnectionInfo() {
      return {
        ...base.getConnectionInfo(),
        host: options.host ?? DEFAULT_HOST,
        port: options.port ?? DEFAULT_PORT,
      }
    },
    async output(command) {
      if (command === `getent passwd '${READ_HOST_USER}' | cut -d: -f6`) {
        return options.userMissing === true ? "" : HOME
      }
      if (command === `stat -c '%a %U %G %F' '${SSH_DIRECTORY}'`) {
        return `700 ${READ_HOST_USER} ${READ_HOST_USER} directory`
      }
      if (command === `stat -c '%a %U %G %F' '${KEYS}'`) {
        return `600 ${READ_HOST_USER} ${READ_HOST_USER} regular file`
      }
      throw new Error(`unexpected output: ${command}`)
    },
    async test() {
      return false
    },
  }
  return {
    commands: () => commands,
    connection,
    content: () => (content === null ? null : Buffer.from(content, "latin1").toString("utf8")),
    foreignCommands: () => foreign,
    setContent(next) {
      content = next === null ? null : latin1(next)
    },
  }
}

function sshString(value: Buffer | string): Buffer {
  const bytes = typeof value === "string" ? Buffer.from(value) : value
  const length = Buffer.alloc(SSH_STRING_LENGTH_BYTES)
  length.writeUInt32BE(bytes.length)
  return Buffer.concat([length, bytes])
}

/**
 * A syntactically valid Ed25519 public key blob.
 *
 * @param fill - Byte that fills the 32-byte key payload.
 * @returns The base64 blob.
 */
export function ed25519Blob(fill: number): string {
  return Buffer.concat([
    sshString("ssh-ed25519"),
    sshString(Buffer.alloc(ED25519_KEY_BYTES, fill)),
  ]).toString("base64")
}
