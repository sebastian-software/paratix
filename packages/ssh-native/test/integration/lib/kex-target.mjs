// KEX target: one sshd container per key exchange profile. KexAlgorithms is
// a global sshd option (no `Match LocalPort`), so the profiles cannot share
// the main container. Builds both stages of test/integration/kex-fixture
// one after the other (no per-run key material in them), creates one
// container per profile on a random 127.0.0.1 port, copies the per-run host
// key and authorized_keys into it before it starts, reads every banner, and
// removes containers and images again. Labels, readiness check and the
// serialized teardown match docker-target.mjs.
import { execFile } from "node:child_process"
import { randomUUID } from "node:crypto"
import { join } from "node:path"

import {
  AUTHORIZED_KEYS,
  BUILD_TIMEOUT_MS,
  containerDiagnostics,
  copyFiles,
  ignore,
  KEY_DIR,
  publishedPort,
  READY_TIMEOUT_MS,
  runLabels,
  stepGuard,
} from "./docker-target.mjs"
import { waitForBanner } from "./net.mjs"
import { runTool } from "./tools.mjs"

const FIXTURE_DIR = join(import.meta.dirname, "..", "kex-fixture")
const SSH_PORT = 22
const LOG_TIMEOUT_MS = 10_000
const OPENSSH_PREFIX = "SSH-2.0-OpenSSH_"
const AT_LEAST_99 = "at least 9.9"

/**
 * @typedef {object} OpenSshVersion
 * @property {number} major major version
 * @property {number} minor minor version
 * @property {string} portable portable release suffix (`p1`), or `""`
 */

/**
 * @typedef {object} KexProfile
 * @property {string} name profile name; also the container argument
 * @property {"ubuntu" | "trixie"} stage Dockerfile stage (`--target`)
 * @property {string} expected key exchange algorithm the client must negotiate
 * @property {(version: OpenSshVersion) => boolean} supports whether the
 *   banner's OpenSSH version is the one the profile was written for
 * @property {string} version human-readable version requirement
 */

/**
 * The KEX profiles. In each one the server lists the algorithm the client
 * prefers less first (see kex-fixture/profiles/*.conf).
 *
 * @type {readonly KexProfile[]}
 */
export const KEX_PROFILES = Object.freeze([
  {
    expected: "sntrup761x25519-sha512@openssh.com",
    name: "sntrup-openssh",
    stage: "ubuntu",
    supports: ({ major, minor, portable }) => major === 9 && minor === 6 && portable === "p1",
    version: "exactly 9.6p1 (Ubuntu 24.04)",
  },
  {
    expected: "sntrup761x25519-sha512",
    name: "sntrup-rfc",
    stage: "trixie",
    supports: atLeast99,
    version: AT_LEAST_99,
  },
  {
    expected: "mlkem768x25519-sha256",
    name: "hybrid-all",
    stage: "trixie",
    supports: atLeast99,
    version: AT_LEAST_99,
  },
  {
    expected: "curve25519-sha256",
    name: "classical",
    stage: "trixie",
    supports: atLeast99,
    version: AT_LEAST_99,
  },
])

/** Stages in build order; built one after the other. */
const STAGES = /** @type {const} */ (["ubuntu", "trixie"])

/**
 * @param version a parsed OpenSSH version
 * @returns whether it is 9.9 or newer, compared numerically (10.0 > 9.9)
 */
function atLeast99(version) {
  return version.major > 9 || (version.major === 9 && version.minor >= 9)
}

/**
 * @param banner an SSH identification line, e.g.
 *   `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`
 * @returns the OpenSSH version, or `null` if the banner is not OpenSSH's
 */
export function parseOpenSshVersion(banner) {
  if (!banner.startsWith(OPENSSH_PREFIX)) return null
  // The version ends at the first space or dash (distribution suffix).
  const [version = ""] = banner.slice(OPENSSH_PREFIX.length).split(/[ \-]/v, 1)
  // Portable releases carry `p<n>` after `<major>.<minor>`.
  const [release = "", portableNumber, ...extra] = version.split("p")
  const match = /^(?<major>\d+)\.(?<minor>\d+)$/v.exec(release)
  if (!match?.groups || extra.length > 0) return null
  if (portableNumber !== undefined && !/^\d+$/v.test(portableNumber)) return null
  return {
    major: Number(match.groups.major),
    minor: Number(match.groups.minor),
    portable: portableNumber === undefined ? "" : `p${portableNumber}`,
  }
}

/**
 * @typedef {object} KexInstance
 * @property {string} container container name
 * @property {number} port published 127.0.0.1 port
 * @property {string} banner the server's identification line
 * @property {string} expected key exchange algorithm the client must negotiate
 * @property {string} version human-readable version requirement
 */

/**
 * @typedef {object} KexTarget
 * @property {string | null} unavailable why the KEX target is not running
 * @property {Record<string, KexInstance>} profiles running profiles by name
 */

/**
 * @typedef {object} StartOptions
 * @property {(cleanup: () => Promise<void>) => void} defer registers a
 *   cleanup with the runner before the resource it removes is created
 */

/**
 * Reads the published port and waits for the banner; a failed start carries
 * the container state and log.
 *
 * @param name container name
 * @param signal ends the wait on teardown
 * @returns published port and banner
 */
async function readyProfile(name, signal) {
  try {
    const port = await publishedPort(name, SSH_PORT)
    const banner = await waitForBanner(port, READY_TIMEOUT_MS, { signal })
    return { banner, port }
  } catch (error) {
    if (signal.aborted) throw error
    const diagnostics = await containerDiagnostics(name)
    const reason = error instanceof Error ? error.message : String(error)
    throw new Error(`the KEX container ${name} did not become ready: ${reason}\n${diagnostics}`, {
      cause: error,
    })
  }
}

/**
 * @typedef {object} Start
 * @property {string} id run id, part of every name and tag
 * @property {string[]} labels `--label` arguments
 * @property {ReturnType<typeof stepGuard>} steps serialized start steps
 * @property {(() => Promise<void>)[]} removals registered before each
 *   resource is created, run in reverse order by the teardown
 * @property {import("./keys.mjs").Fixtures} fixtures the generated fixtures
 */

/**
 * Builds the Dockerfile stages one after the other.
 *
 * @param start run id, labels, start steps and removals
 * @returns the image tag per stage
 */
async function buildStages(start) {
  /** @type {Record<string, string>} */
  const tags = {}
  for (const stage of STAGES) {
    const tag = `paratix-ssh-native-it-kex-${stage}:${start.id}`
    tags[stage] = tag
    start.removals.push(() => runTool("docker", ["image", "rm", "-f", tag]).then(ignore, ignore))
    const build = ["build", ...start.labels, "--target", stage, "-t", tag, FIXTURE_DIR]
    // eslint-disable-next-line no-await-in-loop -- stages are built one after the other
    await start.steps.run((signal) =>
      runTool("docker", build, { signal, timeoutMs: BUILD_TIMEOUT_MS })
    )
  }
  return tags
}

/**
 * Creates, provisions and starts the container of one profile and waits for
 * its banner.
 *
 * @param start run id, labels, start steps, removals and fixtures
 * @param profile the KEX profile
 * @param tag image tag of the profile's stage
 * @returns the running profile
 */
async function startProfile(start, profile, tag) {
  const { steps } = start
  const name = `paratix-ssh-native-it-kex-${profile.name}-${start.id}`
  start.removals.push(() => runTool("docker", ["rm", "-f", name]).then(ignore, ignore))
  const create = ["create", "--name", name, ...start.labels]
  create.push("--publish", `127.0.0.1::${SSH_PORT}`, tag, profile.name)
  await steps.run(() => runTool("docker", create))
  await steps.run(() => copyKeys(name, start.fixtures))
  await steps.run(() => runTool("docker", ["start", name]))
  const { banner, port } = await steps.run((signal) => readyProfile(name, signal))
  return { banner, container: name, expected: profile.expected, port, version: profile.version }
}

/**
 * Builds both stages and starts one container per profile. Every cleanup is
 * registered before its resource exists: one runner cleanup first halts the
 * running step, so nothing is created afterwards, then runs the removals; a
 * failed start leaves them to the runner's teardown.
 *
 * @param fixtures fixtures generated for the user `paratix`
 * @param options the runner's cleanup registration (StartOptions)
 * @returns the running profiles
 */
export async function startKexTarget(fixtures, options) {
  const { defer } = /** @type {StartOptions} */ (options)
  const id = randomUUID()
  /** @type {Start} */
  const start = { fixtures, id, labels: runLabels(id), removals: [], steps: stepGuard() }
  defer(async () => {
    await start.steps.halt()
    for (const remove of [...start.removals].reverse()) {
      // eslint-disable-next-line no-await-in-loop -- containers before their images
      await remove()
    }
  })
  const tags = await buildStages(start)
  /** @type {Record<string, KexInstance>} */
  const profiles = {}
  for (const profile of KEX_PROFILES) {
    // eslint-disable-next-line no-await-in-loop -- one container at a time, in order
    profiles[profile.name] = await startProfile(start, profile, tags[profile.stage])
  }
  return { profiles, unavailable: null }
}

/**
 * Copies the per-run host key and authorized_keys into a created container;
 * kex-fixture/start.sh sets ownership and modes and runs `sshd -t`.
 *
 * @param name container name
 * @param fixtures the generated fixtures
 */
async function copyKeys(name, fixtures) {
  const copies = [
    [fixtures.hostKey, `${KEY_DIR}/host_ed25519`],
    [fixtures.authorizedKeys, AUTHORIZED_KEYS],
  ]
  await copyFiles(name, copies)
}

const KEX_LINE = /kex: algorithm: (?<name>\S+)/gv

/**
 * Extracts the negotiated algorithms from an sshd log at LogLevel DEBUG1.
 *
 * @param log the container log
 * @returns the algorithm of every `kex: algorithm:` line, in log order
 */
export function parseKexAlgorithms(log) {
  return [...log.matchAll(KEX_LINE)].map((match) => match.groups?.name ?? "")
}

/**
 * Reads a container's whole log; sshd (`-e`) writes it to stderr, which
 * `docker logs` replays on its own stderr.
 *
 * @param name the profile's container
 * @returns stdout and stderr of `docker logs`
 */
export function containerLog(name) {
  return new Promise((resolve, reject) => {
    execFile(
      "docker",
      ["logs", name],
      { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, timeout: LOG_TIMEOUT_MS },
      (error, stdout, stderr) => {
        if (error) reject(new Error(`docker logs ${name} failed: ${stderr}`, { cause: error }))
        else resolve(`${stdout}${stderr}`)
      }
    )
  })
}
