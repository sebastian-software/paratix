/* oxlint-disable vitest/no-conditional-in-test -- Table-driven cases select fixture inputs; every case runs its assertions. */
/**
 * `ssh.authorizedKeys` with `sameOptionsAs` / `allowOptionChange` (issue #315):
 * during a key rotation the new key line must carry exactly the options of the
 * old key line, and every refusal happens before any write.
 */
import { describe, expect, it } from "vitest"

import { computeFingerprint } from "../../../src/knownHosts.js"
import { ssh } from "../../../src/modules/ssh.js"
import {
  type AuthorizedKeyOptions,
  serializeAuthorizedKeyOptions,
} from "../../../src/modules/sshAuthorizedKeyOptions.js"
import {
  type AuthorizedKeysTarget,
  authorizedKeysTargetLine,
  planAuthorizedKeysContent,
} from "../../../src/modules/sshAuthorizedKeysContent.js"
import { authorizedKeyIdentity } from "../../../src/modules/sshPublicKeyValidation.js"
import { createReadHost, ed25519Blob } from "./authorizedKeysReadHost.js"

const OLD_BLOB = ed25519Blob(0x11)
const NEW_BLOB = ed25519Blob(0x22)
const FOREIGN_BLOB = ed25519Blob(0x33)
const OLD_KEY = `ssh-ed25519 ${OLD_BLOB} old@laptop`
const NEW_KEY = `ssh-ed25519 ${NEW_BLOB} new@laptop`
const FOREIGN_LINE = `ssh-ed25519 ${FOREIGN_BLOB} colleague`
const OLD_FINGERPRINT = computeFingerprint(Buffer.from(OLD_BLOB, "base64"))
const NEW_FINGERPRINT = computeFingerprint(Buffer.from(NEW_BLOB, "base64"))
const SECRET_COMMAND = "/usr/local/bin/backup --token=do-not-print-me"
const DECLARED = { from: ["10.0.0.0/8"], restrict: true }

function target(
  options: AuthorizedKeyOptions | undefined,
  guard: { allowOptionChange?: boolean } = {}
): AuthorizedKeysTarget {
  const optionBlock = options === undefined ? "" : serializeAuthorizedKeyOptions(options)
  return {
    identity: authorizedKeyIdentity(NEW_KEY),
    line: authorizedKeysTargetLine(NEW_KEY, optionBlock),
    optionsProvided: options !== undefined,
    sameOptions: {
      allowOptionChange: guard.allowOptionChange === true,
      declaredOptionBlock: optionBlock,
      identity: authorizedKeyIdentity(OLD_KEY),
    },
    state: "present",
  }
}

function file(...lines: string[]): string {
  return `${lines.join("\n")}\n`
}

function rewrittenContent(plan: ReturnType<typeof planAuthorizedKeysContent>): string {
  if (plan.kind !== "rewrite") throw new Error(`expected a rewrite plan, got ${plan.kind}`)
  return plan.content
}

describe("sameOptionsAs planner (#315)", () => {
  it.each([
    ["identical order", `restrict,from="10.0.0.0/8" ${OLD_KEY}`],
    ["option names in other case", `Restrict,FROM="10.0.0.0/8" ${OLD_KEY}`],
  ])("accepts the same option set (%s)", (_name, oldLine) => {
    const content = rewrittenContent(
      planAuthorizedKeysContent(file(oldLine, FOREIGN_LINE), target(DECLARED))
    )
    expect(content).toContain(`restrict,from="10.0.0.0/8" ${NEW_KEY}`)
    expect(content).toContain(oldLine)
    expect(content).toContain(FOREIGN_LINE)
  })

  it("ignores the order of options without restrict", () => {
    const plan = planAuthorizedKeysContent(
      file(`from="10.0.0.0/8",no-pty ${OLD_KEY}`),
      target({ from: ["10.0.0.0/8"], noPty: true })
    )
    expect(plan.kind).toBe("rewrite")
  })

  it.each([
    ["a different order with restrict", `from="10.0.0.0/8",restrict ${OLD_KEY}`],
    ["a re-enabling flag before restrict", `port-forwarding,restrict ${OLD_KEY}`],
    ["a repeated restrict", `restrict,port-forwarding,restrict ${OLD_KEY}`],
  ])("refuses %s", (_name, oldLine) => {
    const declared = { portForwarding: true, restrict: true }
    const plan = planAuthorizedKeysContent(file(oldLine), target(declared))
    expect(plan.kind).toBe("same-options-guard")
  })

  it.each([
    ["a missing option", `restrict ${OLD_KEY}`, ["from"]],
    ["an additional option", `restrict,no-pty,from="10.0.0.0/8" ${OLD_KEY}`, ["no-pty"]],
    [
      "an additional forced command",
      `restrict,from="10.0.0.0/8",command="X" ${OLD_KEY}`,
      ["command"],
    ],
    ["a value differing by one byte", `restrict,from="10.0.0.1/8" ${OLD_KEY}`, ["from"]],
    ["no options at all", OLD_KEY, ["from", "restrict"]],
  ])("refuses %s and names only option names", (_name, oldLine, optionNames) => {
    const plan = planAuthorizedKeysContent(file(oldLine), target(DECLARED))
    expect(plan).toStrictEqual({
      kind: "same-options-guard",
      violation: { optionNames, reason: "mismatch" },
    })
  })

  it("compares values byte-exactly, including case", () => {
    const plan = planAuthorizedKeysContent(
      file(`restrict,from="HOST.example" ${OLD_KEY}`),
      target({ from: ["host.example"], restrict: true })
    )
    expect(plan).toStrictEqual({
      kind: "same-options-guard",
      violation: { optionNames: ["from"], reason: "mismatch" },
    })
  })

  it("refuses several option variants of the comparison key", () => {
    const plan = planAuthorizedKeysContent(
      file(`restrict ${OLD_KEY}`, `restrict,from="10.0.0.0/8" ${OLD_KEY}`),
      target(DECLARED)
    )
    expect(plan).toStrictEqual({
      kind: "same-options-guard",
      violation: { reason: "variants", variantCount: 2 },
    })
  })

  it("treats duplicate lines with the same options as one variant", () => {
    const plan = planAuthorizedKeysContent(
      file(`restrict,from="10.0.0.0/8" ${OLD_KEY}`, `RESTRICT,from="10.0.0.0/8" ${OLD_KEY}`),
      target(DECLARED)
    )
    expect(plan.kind).toBe("rewrite")
  })

  it("refuses an unreadable option block of the comparison key", () => {
    const plan = planAuthorizedKeysContent(
      file(FOREIGN_LINE, `restrict,from="10.0.0.0/8 ${OLD_KEY}`),
      target(DECLARED)
    )
    expect(plan).toStrictEqual({
      kind: "same-options-guard",
      violation: { lineNumber: 2, reason: "unreadable" },
    })
  })

  it("allowOptionChange skips the comparison, including unreadable and variant cases", () => {
    for (const content of [
      file(`restrict ${OLD_KEY}`),
      file(`restrict ${OLD_KEY}`, `no-pty ${OLD_KEY}`),
    ]) {
      const plan = planAuthorizedKeysContent(content, target(DECLARED, { allowOptionChange: true }))
      expect(plan.kind).toBe("rewrite")
    }
  })

  it("is inactive when the comparison key is not in the file", () => {
    expect(planAuthorizedKeysContent(file(FOREIGN_LINE), target(DECLARED)).kind).toBe("rewrite")
    expect(planAuthorizedKeysContent(null, target(DECLARED)).kind).toBe("rewrite")
  })

  it("leaves converged content converged when the options match", () => {
    const plan = planAuthorizedKeysContent(
      file(`restrict,from="10.0.0.0/8" ${OLD_KEY}`, `restrict,from="10.0.0.0/8" ${NEW_KEY}`),
      target(DECLARED)
    )
    expect(plan.kind).toBe("converged")
  })

  it("keeps the behavior without sameOptionsAs unchanged", () => {
    const { sameOptions: _unused, ...plain } = target(DECLARED)
    const plan = planAuthorizedKeysContent(file(`restrict ${OLD_KEY}`), plain)
    expect(plan.kind).toBe("rewrite")
  })
})

describe("sameOptionsAs construction (#315)", () => {
  it.each([
    [{ allowOptionChange: true }, "ssh.authorizedKeys: allowOptionChange requires sameOptionsAs"],
    [{ allowOptionChange: false }, "ssh.authorizedKeys: allowOptionChange requires sameOptionsAs"],
    [
      { allowOptionChange: "yes", sameOptionsAs: OLD_KEY },
      "ssh.authorizedKeys: allowOptionChange must be a boolean",
    ],
    [{ sameOptionsAs: 42 }, "ssh.authorizedKeys: sameOptionsAs must be a public key string"],
    [
      { sameOptionsAs: OLD_KEY, state: "absent" },
      'ssh.authorizedKeys: sameOptionsAs requires state "present"',
    ],
    [
      { sameOptionsAs: "not a key" },
      "ssh.authorizedKeys: sameOptionsAs must be a valid public key",
    ],
    [
      { sameOptionsAs: `restrict ${OLD_KEY}` },
      "ssh.authorizedKeys: sameOptionsAs must be a valid public key",
    ],
    [
      { sameOptionsAs: `ssh-ed25519 ${NEW_BLOB} same blob, other comment` },
      "ssh.authorizedKeys: sameOptionsAs must name a different key than key",
    ],
  ])("rejects %j", (settings, message) => {
    expect(() =>
      // @ts-expect-error Runtime validation must reject values outside the public type.
      ssh.authorizedKeys("alice", NEW_KEY, { options: DECLARED, ...settings })
    ).toThrow(message)
  })

  it("names the comparison key fingerprint in the module name", () => {
    expect(
      ssh.authorizedKeys("alice", NEW_KEY, { options: DECLARED, sameOptionsAs: OLD_KEY }).name
    ).toBe(`ssh.authorizedKeys: alice (present, same options as ${OLD_FINGERPRINT})`)
    expect(
      ssh.authorizedKeys("alice", NEW_KEY, {
        allowOptionChange: true,
        options: DECLARED,
        sameOptionsAs: OLD_KEY,
      }).name
    ).toBe(`ssh.authorizedKeys: alice (present, option change allowed against ${OLD_FINGERPRINT})`)
    expect(ssh.authorizedKeys("alice", NEW_KEY).name).toBe("ssh.authorizedKeys: alice (present)")
  })
})

describe("sameOptionsAs module behavior (#315)", () => {
  const mismatching = file(`restrict,command="${SECRET_COMMAND}" ${OLD_KEY}`, FOREIGN_LINE)

  function guarded(): ReturnType<typeof ssh.authorizedKeys> {
    return ssh.authorizedKeys("alice", NEW_KEY, { options: DECLARED, sameOptionsAs: OLD_KEY })
  }

  it("check reports needs-apply on a mismatch without writing", async () => {
    const host = createReadHost(mismatching)
    expect(await guarded().check(host.connection, {})).toBe("needs-apply")
    expect(host.foreignCommands()).toStrictEqual([])
    expect(host.content()).toBe(mismatching)
  })

  it("dry-run fails with the option names and both fingerprints, never option values", async () => {
    const host = createReadHost(mismatching)
    const result = await guarded()._applyDryRun?.(host.connection, {})
    expect(result?.status).toBe("failed")
    const message = result?.error?.message ?? ""
    expect(message).toBe(
      `[ssh.authorizedKeys: alice (present)] declared options of key ${NEW_FINGERPRINT} differ from the options of the sameOptionsAs key ${OLD_FINGERPRINT} on the host (command, from); declare the same options, or set allowOptionChange: true to change them deliberately`
    )
    expect(message).not.toContain("do-not-print-me")
    expect(host.foreignCommands()).toStrictEqual([])
  })

  it("apply refuses before any write command", async () => {
    const host = createReadHost(mismatching)
    const result = await guarded().apply(host.connection, {})
    expect(result.status).toBe("failed")
    expect(result.error?.message ?? "").toContain("on the host (command, from)")
    expect(host.foreignCommands()).toStrictEqual([])
    expect(host.content()).toBe(mismatching)
  })

  it.each([
    [
      "variants",
      file(`restrict ${OLD_KEY}`, `no-pty ${OLD_KEY}`),
      `the sameOptionsAs key ${OLD_FINGERPRINT} appears in authorized_keys with 2 different option sets; refusing to write key ${NEW_FINGERPRINT}; leave one line, or set allowOptionChange: true to change them deliberately`,
    ],
    [
      "unreadable",
      file(`restrict,from="10.0.0.0/8 ${OLD_KEY}`),
      `options of the sameOptionsAs key ${OLD_FINGERPRINT} in authorized_keys line 1 are not readable; refusing to write key ${NEW_FINGERPRINT}; fix that line, or set allowOptionChange: true to change them deliberately`,
    ],
  ])("apply refuses %s before any write command", async (_name, content, message) => {
    const host = createReadHost(content)
    const result = await guarded().apply(host.connection, {})
    expect(result.error?.message ?? result.status).toBe(
      `[ssh.authorizedKeys: alice (present)] ${message}`
    )
    expect(host.foreignCommands()).toStrictEqual([])
  })

  it("notes an inactive guard in the dry-run detail when the comparison key is missing", async () => {
    const host = createReadHost(file(FOREIGN_LINE))
    const result = await guarded()._applyDryRun?.(host.connection, {})
    expect(result).toStrictEqual({
      _dryRunDetail: "(dry-run; sameOptionsAs key not present; options guard inactive)",
      status: "changed",
    })
  })

  it("notes an inactive guard on a converged apply result", async () => {
    const host = createReadHost(file(`restrict,from="10.0.0.0/8" ${NEW_KEY}`, FOREIGN_LINE))
    const result = await guarded().apply(host.connection, {})
    expect(result).toStrictEqual({
      detail: "sameOptionsAs key not present; options guard inactive",
      status: "ok",
    })
    expect(host.foreignCommands()).toStrictEqual([])
  })

  it("adds no note when the comparison key is present and the options match", async () => {
    const host = createReadHost(
      file(`restrict,from="10.0.0.0/8" ${OLD_KEY}`, `restrict,from="10.0.0.0/8" ${NEW_KEY}`)
    )
    expect(await guarded().check(host.connection, {})).toBe("ok")
    expect(await guarded()._applyDryRun?.(host.connection, {})).toStrictEqual({ status: "ok" })
  })

  it("allowOptionChange lets dry-run plan the deliberate change", async () => {
    const host = createReadHost(mismatching)
    const module = ssh.authorizedKeys("alice", NEW_KEY, {
      allowOptionChange: true,
      options: DECLARED,
      sameOptionsAs: OLD_KEY,
    })
    expect(await module._applyDryRun?.(host.connection, {})).toStrictEqual({ status: "changed" })
  })
})
