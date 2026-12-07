// Unit tests of the KEX integration harness that need neither Docker nor
// sshd: the OpenSSH version parsing and comparison of lib/kex-target.mjs and
// the `kex` requirement of lib/context.mjs (strict only in Docker mode with
// CI=true). The requirement runs in a child `node --test` process because the
// descriptor and CI are read from the environment at import time.
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, it } from "node:test"
import { fileURLToPath } from "node:url"

import {
  KEX_PROFILES,
  parseKexAlgorithms,
  parseOpenSshVersion,
} from "./integration/lib/kex-target.mjs"

const UBUNTU_BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"
const DEBIAN_BANNER = "SSH-2.0-OpenSSH_10.0p2 Debian-7"
const PORTABLE_P1 = "p1"
const CHILD = fileURLToPath(new URL("children/kex-requirement-child.mjs", import.meta.url))

/** @type {Record<string, (version: { major: number, minor: number, portable: string }) => boolean>} */
const supports = Object.fromEntries(KEX_PROFILES.map((profile) => [profile.name, profile.supports]))

describe("parseOpenSshVersion", () => {
  it("parses an Ubuntu banner and ignores the package revision", () => {
    assert.deepEqual(parseOpenSshVersion(UBUNTU_BANNER), {
      major: 9,
      minor: 6,
      portable: PORTABLE_P1,
    })
    assert.deepEqual(parseOpenSshVersion("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"), {
      major: 9,
      minor: 6,
      portable: PORTABLE_P1,
    })
  })

  it("parses a Debian banner with a two-digit major version", () => {
    assert.deepEqual(parseOpenSshVersion(DEBIAN_BANNER), {
      major: 10,
      minor: 0,
      portable: "p2",
    })
  })

  it("parses a banner without a portable suffix or comment", () => {
    assert.deepEqual(parseOpenSshVersion("SSH-2.0-OpenSSH_9.9"), {
      major: 9,
      minor: 9,
      portable: "",
    })
  })

  it("returns null for malformed or foreign banners", () => {
    for (const banner of [
      "",
      "SSH-2.0-probe",
      "SSH-2.0-other_1.0",
      "SSH-2.0-OpenSSH_",
      "SSH-2.0-OpenSSH_9",
      "SSH-2.0-OpenSSH_9.x",
      "SSH-2.0-OpenSSH_9.6p",
      "SSH-2.0-OpenSSH_9.6px",
      "SSH-2.0-OpenSSH_9.6p1p2",
      "SSH-2.0-OpenSSH_9.6.1",
      "SSH-1.99-OpenSSH_9.6p1",
      "HTTP/1.1 400 Bad Request",
    ]) {
      assert.equal(parseOpenSshVersion(banner), null, banner)
    }
  })
})

describe("parseKexAlgorithms", () => {
  it("extracts the algorithm from a mixed sshd log", () => {
    const log = [
      "debug1: sshd version OpenSSH_9.9, OpenSSL 3.5.1",
      "debug1: kex: algorithm: sntrup761x25519-sha512 [preauth]",
      "debug1: kex: host key algorithm: ssh-ed25519 [preauth]",
      "debug1: kex: client->server cipher: chacha20-poly1305@openssh.com",
    ].join("\n")
    assert.deepEqual(parseKexAlgorithms(log), ["sntrup761x25519-sha512"])
  })

  it("returns an empty list without a kex line", () => {
    assert.deepEqual(parseKexAlgorithms(""), [])
    assert.deepEqual(parseKexAlgorithms("debug1: kex: host key algorithm: ssh-ed25519\n"), [])
  })

  it("keeps every line in order, so a mismatch stays visible", () => {
    const log = [
      "debug1: kex: algorithm: curve25519-sha256",
      "debug1: kex: algorithm: curve25519-sha256",
      "debug1: kex: algorithm: mlkem768x25519-sha256",
    ].join("\r\n")
    assert.deepEqual(parseKexAlgorithms(log), [
      "curve25519-sha256",
      "curve25519-sha256",
      "mlkem768x25519-sha256",
    ])
  })
})

/**
 * @param banner an OpenSSH banner that must parse
 * @returns its version
 */
function parse(banner) {
  const version = parseOpenSshVersion(banner)
  assert.ok(version, banner)
  return version
}

describe("KEX profile version requirements", () => {
  it("compares 9.9 numerically, so 10.0 is newer and 9.6 is not enough", () => {
    for (const name of ["sntrup-rfc", "hybrid-all", "classical"]) {
      assert.equal(supports[name](parse(DEBIAN_BANNER)), true, name)
      assert.equal(supports[name](parse("SSH-2.0-OpenSSH_9.9p1 Debian-3")), true, name)
      assert.equal(supports[name](parse("SSH-2.0-OpenSSH_9.10p1")), true, name)
      assert.equal(supports[name](parse("SSH-2.0-OpenSSH_9.8p1")), false, name)
      assert.equal(supports[name](parse(UBUNTU_BANNER)), false, name)
    }
  })

  it("requires exactly 9.6p1 for the OpenSSH sntrup profile, ignoring package revisions", () => {
    const supported = supports["sntrup-openssh"]
    assert.equal(supported(parse(UBUNTU_BANNER)), true)
    assert.equal(supported(parse("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")), true)
    assert.equal(supported(parse("SSH-2.0-OpenSSH_9.6p2")), false)
    assert.equal(supported(parse("SSH-2.0-OpenSSH_9.6")), false)
    assert.equal(supported(parse("SSH-2.0-OpenSSH_9.9p1 Debian-3")), false)
    assert.equal(supported(parse(DEBIAN_BANNER)), false)
  })
})

/**
 * @param profiles which KEX profiles the descriptor describes
 * @returns a complete Docker target's `kex` field
 */
function kexTarget(profiles = KEX_PROFILES.map((profile) => profile.name)) {
  return {
    profiles: Object.fromEntries(
      profiles.map((name, index) => [
        name,
        {
          banner: "SSH-2.0-OpenSSH_9.6p1",
          container: `c-${name}`,
          expected: "x",
          port: 2000 + index,
          version: "v",
        },
      ])
    ),
    unavailable: null,
  }
}

/**
 * @param kind the selected target
 * @param kex the Docker target's `kex` field, if any
 * @param unavailable why the target is not running
 * @returns a synthetic run descriptor
 */
function descriptorOf(kind, kex, unavailable = /** @type {string | null} */ (null)) {
  return {
    kind,
    marker: "000000",
    runDir: "",
    target: {
      container: "c",
      features: { pam: true, tmpfs: true },
      host: "127.0.0.1",
      kex,
      kind,
      password: null,
      ports: { keyboardInteractive: null, main: 1, password: null, rsaCa: 3, userCa: 2 },
      user: "paratix",
    },
    unavailable,
  }
}

/**
 * Runs the child test with a synthetic descriptor.
 *
 * @param descriptor the run descriptor, or `null` for none
 * @param ci whether CI=true
 * @returns the outcome counts of the child's TAP summary, exit code and output
 */
function runChild(descriptor, ci) {
  const dir = mkdtempSync(join(tmpdir(), "kex-harness-"))
  try {
    /** @type {Record<string, string | undefined>} */
    const env = { ...process.env }
    // The parent test runner's context would make the child report to it.
    delete env.NODE_TEST_CONTEXT
    delete env.SSH_NATIVE_IT_DESCRIPTOR
    delete env.SSH_NATIVE_IT_RESULTS
    delete env.CI
    if (ci) env.CI = "true"
    if (descriptor) {
      const path = join(dir, "descriptor.json")
      writeFileSync(path, JSON.stringify(descriptor))
      env.SSH_NATIVE_IT_DESCRIPTOR = path
    }
    const child = spawnSync(process.execPath, ["--test", "--test-reporter=tap", CHILD], {
      encoding: "utf8",
      env,
      timeout: 30_000,
    })
    const summary = new Map(
      [...child.stdout.matchAll(/^# (?<label>[a-z]+) (?<value>\d+)$/gmv)].map((match) => [
        match.groups?.label,
        Number(match.groups?.value),
      ])
    )
    const count = (/** @type {string} */ label) => summary.get(label)
    return {
      code: child.status,
      fail: count("fail"),
      output: `${child.stdout}${child.stderr}`,
      pass: count("pass"),
      skipped: count("skipped"),
    }
  } finally {
    rmSync(dir, { force: true, recursive: true })
  }
}

describe("the kex requirement of check()", () => {
  it("fails with CI=true in Docker mode when the target has no KEX profiles", () => {
    const result = runChild(descriptorOf("docker", undefined), true)
    assert.deepEqual([result.code, result.fail, result.skipped], [1, 1, 0], result.output)
    assert.match(result.output, /requirement kex cannot be skipped with CI=true/v)
  })

  it("fails with CI=true in Docker mode when the KEX target is unavailable", () => {
    const kex = { ...kexTarget(), unavailable: "docker build failed" }
    const result = runChild(descriptorOf("docker", kex), true)
    assert.deepEqual([result.code, result.fail, result.skipped], [1, 1, 0], result.output)
    assert.match(result.output, /docker build failed/v)
  })

  it("fails with CI=true in Docker mode when a profile is missing", () => {
    const kex = kexTarget(["sntrup-openssh"])
    const result = runChild(descriptorOf("docker", kex), true)
    assert.deepEqual([result.code, result.fail, result.skipped], [1, 1, 0], result.output)
    assert.match(result.output, /lacks or incompletely describes: sntrup-rfc/v)
  })

  it("fails with CI=true in Docker mode when the Docker target did not start", () => {
    const result = runChild(descriptorOf("docker", kexTarget(), "docker is unreachable"), true)
    assert.deepEqual([result.code, result.fail, result.skipped], [1, 1, 0], result.output)
    assert.match(result.output, /docker is unreachable/v)
  })

  it("runs the test with CI=true in Docker mode when every profile is described", () => {
    const result = runChild(descriptorOf("docker", kexTarget()), true)
    assert.deepEqual([result.code, result.pass, result.skipped], [0, 1, 0], result.output)
  })

  it("skips in Docker mode without CI when the KEX target is unavailable", () => {
    const result = runChild(descriptorOf("docker", undefined), false)
    assert.deepEqual([result.code, result.fail, result.skipped], [0, 0, 1], result.output)
  })

  it("skips in local mode, also with CI=true", () => {
    for (const ci of [true, false]) {
      const result = runChild(descriptorOf("local", undefined), ci)
      assert.deepEqual([result.code, result.fail, result.skipped], [0, 0, 1], result.output)
    }
  })

  it("skips without a descriptor, also with CI=true", () => {
    for (const ci of [true, false]) {
      const result = runChild(null, ci)
      assert.deepEqual([result.code, result.fail, result.skipped], [0, 0, 1], result.output)
    }
  })
})
