// OpenSSH key fingerprint, computed independently of the binding.
import { createHash } from "node:crypto"

/**
 * Same format as `computeFingerprint` in packages/paratix/src/knownHosts.ts.
 *
 * @param blob SSH wire-format public key blob
 * @returns the `SHA256:` fingerprint (base64 without padding)
 */
export function sshFingerprint(blob) {
  return `SHA256:${createHash("sha256").update(blob).digest("base64").replaceAll("=", "")}`
}
