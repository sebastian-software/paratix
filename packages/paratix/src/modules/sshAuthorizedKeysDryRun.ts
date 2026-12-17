/**
 * Read-only dry-run of `ssh.authorizedKeys`: reads and plans the content with
 * the same account resolution and checks as apply, without touching the target.
 */
import type { ModuleResult, SshConnection } from "../types.js"
import type { AuthorizedKeysTarget } from "./sshAuthorizedKeysContent.js"

import { failedCommand } from "../moduleFailure.js"
import { planAuthorizedKeysContent } from "./sshAuthorizedKeysContent.js"
import { readAuthorizedKeys } from "./sshAuthorizedKeysFile.js"
import {
  authorizedKeysPlanFailure,
  convergedAuthorizedKeysResult,
  resolveAccountOrFailure,
  resolveAuthorizedKeysCheckPaths,
  resolvePrimaryGroup,
  sameOptionsKeyMissingNote,
} from "./sshAuthorizedKeysHelpers.js"

/**
 * Resolve the account and read `authorized_keys` as the target user for the
 * dry-run. A missing privilege-drop tool fails apply, so dry-run reports it
 * too; a symlinked `.ssh` or `authorized_keys` fails the read, so dry-run
 * reports `failed` like apply would.
 *
 * @param conn - The active SSH connection.
 * @param parameters - Getent home, label and target user.
 * @param parameters.home - The validated getent home directory.
 * @param parameters.label - Module label prefix.
 * @param parameters.user - The target user.
 * @returns The read content, or a structured failure.
 */
async function readForDryRun(
  conn: SshConnection,
  parameters: { home: string; label: string; user: string }
): Promise<{ content: null | string } | { failure: ModuleResult }> {
  const resolved = await resolveAccountOrFailure(conn, parameters)
  if ("failure" in resolved) return resolved
  const read = await readAuthorizedKeys(conn, resolved.account)
  if (read.kind === "read") return { content: read.content }
  return {
    failure: failedCommand(`${parameters.label} failed to read authorized_keys`, read.result),
  }
}

/**
 * Plan the read content for the dry-run: a blocking plan fails, converged
 * content is `ok` only with a valid ownership state, anything else `changed`.
 *
 * @param conn - The active SSH connection.
 * @param parameters - Literal paths, read content, label, target and user.
 * @param parameters.authorizedKeysPath - Literal `authorized_keys` path.
 * @param parameters.content - The read content, `null` when missing.
 * @param parameters.label - Module label prefix.
 * @param parameters.sshDirectoryPath - Literal `~/.ssh` path.
 * @param parameters.target - The desired entry.
 * @param parameters.user - The target user.
 * @returns The dry-run result without a note.
 */
async function dryRunPlannedResult(
  conn: SshConnection,
  parameters: {
    authorizedKeysPath: string
    content: null | string
    label: string
    sshDirectoryPath: string
    target: AuthorizedKeysTarget
    user: string
  }
): Promise<ModuleResult> {
  const { authorizedKeysPath, content, label, sshDirectoryPath, target, user } = parameters
  const plan = planAuthorizedKeysContent(content, target)
  const planFailure = authorizedKeysPlanFailure(plan, label, target)
  if (planFailure) return planFailure
  // The primary group only matters for the ownership probe of converged content.
  if (plan.kind !== "converged") return { status: "changed" }
  return convergedAuthorizedKeysResult(conn, {
    authorizedKeysPath,
    content,
    plan,
    primaryGroup: await resolvePrimaryGroup(conn, user),
    sshDirectoryPath,
    user,
  })
}

/**
 * Read-only dry-run analysis: reports `failed` for the options guard and for
 * an unparseable line that references the key, `ok` when converged, and
 * `changed` otherwise. Never mutates the target.
 *
 * @param conn - The active SSH connection, or `null`.
 * @param parameters - Target entry and user.
 * @param parameters.target - The desired entry.
 * @param parameters.user - The target user.
 * @returns The dry-run module result.
 */
export async function dryRunAuthorizedKeys(
  conn: null | SshConnection,
  parameters: {
    target: AuthorizedKeysTarget
    user: string
  }
): Promise<ModuleResult> {
  const {
    target,
    target: { state },
    user,
  } = parameters
  if (!conn) return { status: "changed" }

  // A user created earlier in the same run does not exist during a dry run.
  const pathResolution = await resolveAuthorizedKeysCheckPaths(conn, user, state)
  if (pathResolution === "needs-apply") return { status: "changed" }
  if (pathResolution === "ok") return { status: "ok" }

  const { authorizedKeysPath, home, sshDirectoryPath } = pathResolution
  const label = `[ssh.authorizedKeys: ${user} (${state})]`
  const read = await readForDryRun(conn, { home, label, user })
  if ("failure" in read) return read.failure

  const result = await dryRunPlannedResult(conn, {
    authorizedKeysPath,
    content: read.content,
    label,
    sshDirectoryPath,
    target,
    user,
  })
  const note = sameOptionsKeyMissingNote(read.content, target)
  return note === undefined || result.status === "failed"
    ? result
    : { ...result, _dryRunDetail: `(dry-run; ${note})` }
}
