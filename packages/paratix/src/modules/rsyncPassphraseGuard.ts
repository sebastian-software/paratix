import type { SshConnection } from "../types.js"

import { getSshConnectionInternals } from "../sshInternalAccess.js"

/** Raised before any local process starts when `SshConfig.passphrase` is configured. */
export class RsyncPassphraseUnsupportedError extends Error {
  public constructor() {
    super(
      "[rsync.sync] rsync cannot use an encrypted private key: it runs the local OpenSSH client " +
        "with `-i <privateKey> -o IdentitiesOnly=yes`, which cannot receive ssh.passphrase. " +
        "Use an unencrypted deploy key for this server definition, or load the key into your " +
        "SSH agent and remove both privateKey and passphrase from the ssh config " +
        "(with privateKey set, Paratix does not use the agent)."
    )
    this.name = "RsyncPassphraseUnsupportedError"
  }
}

/**
 * Abort when the real connection reports a configured passphrase. Fakes and
 * wrappers without the internal access path keep the ordinary behavior.
 * @param ssh - The connection the module received.
 */
export function assertNoPassphraseConfigured(ssh: SshConnection): void {
  if (getSshConnectionInternals(ssh)?.passphraseConfigured === true) {
    throw new RsyncPassphraseUnsupportedError()
  }
}
