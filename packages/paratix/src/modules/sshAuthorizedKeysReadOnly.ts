/**
 * Read-only access to a user's `authorized_keys` for modules that never write
 * it, such as `ssh.verifyLogin`.
 */
import type { ExecResult, SshConnection } from "../types.js"

import { resolveAuthorizedKeysAccount } from "./sshAuthorizedKeysAccount.js"
import { readAuthorizedKeys } from "./sshAuthorizedKeysFile.js"
import { isUnsafeAuthorizedKeysHomeError, resolveHome } from "./sshAuthorizedKeysHelpers.js"

/**
 * Read-only view of a user's `authorized_keys`. `missing-user` covers both a
 * missing account and an account without a safe home directory.
 */
export type AuthorizedKeysReadOnly =
  | { content: null | string; kind: "read" }
  | { kind: "failed"; message: string }
  | { kind: "missing-user" }

function describeReadOnlyFailure(failure: { message: string; result?: ExecResult }): string {
  const stderr = failure.result?.stderr.trim() ?? ""
  return stderr.length === 0 ? failure.message : `${failure.message}: ${stderr}`
}

/**
 * Read a user's `authorized_keys` with the same account resolution, no-follow
 * read and symlink/ownership checks as `ssh.authorizedKeys`, without touching
 * anything.
 *
 * @param conn - The active SSH connection.
 * @param user - The target user.
 * @returns The Latin-1 content (`null` when missing), a missing user, or a failure description.
 */
export async function readAuthorizedKeysReadOnly(
  conn: SshConnection,
  user: string
): Promise<AuthorizedKeysReadOnly> {
  let home: string
  try {
    home = await resolveHome(conn, user)
  } catch (error) {
    if (isUnsafeAuthorizedKeysHomeError(error, user)) return { kind: "missing-user" }
    throw error
  }
  const resolved = await resolveAuthorizedKeysAccount(conn, { home, user })
  if (!("account" in resolved)) {
    return { kind: "failed", message: describeReadOnlyFailure(resolved) }
  }
  const read = await readAuthorizedKeys(conn, resolved.account)
  if (read.kind === "read") return { content: read.content, kind: "read" }
  return {
    kind: "failed",
    message: describeReadOnlyFailure({
      message: "failed to read authorized_keys",
      result: read.result,
    }),
  }
}
