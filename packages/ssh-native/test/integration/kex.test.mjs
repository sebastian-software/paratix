// Key exchange against real OpenSSH servers (lib/kex-target.mjs): one
// container per KEX profile, each listing the algorithm the client prefers
// less first, so a pass shows that the client's order decides. Per profile:
// the OpenSSH version from the banner (an image change that silently voids
// a profile fails here), a connection with the pinned host key, public-key
// login, exec with exit code, an SFTP round trip, and the negotiated
// algorithm from the sshd log (`kex: algorithm: <name>` at LogLevel DEBUG1).
// The binding has no API for the negotiated algorithm, so the server side
// is the evidence. The readiness check reads only the banner and never
// reaches the key exchange, so it writes no such line.
//
// Docker mode only. With CI=true a missing or incomplete KEX target fails
// these tests; the local mode skips them.
import assert from "node:assert/strict"
import { randomBytes } from "node:crypto"
import { readFileSync } from "node:fs"
import { Readable } from "node:stream"
import { pipeline } from "node:stream/promises"
import { describe } from "node:test"
import { setTimeout as sleep } from "node:timers/promises"

import { binding, collect } from "../helpers/binding.mjs"
import { check, fixtures, target } from "./lib/context.mjs"
import {
  containerLog,
  KEX_PROFILES,
  parseKexAlgorithms,
  parseOpenSshVersion,
} from "./lib/kex-target.mjs"
import { pinnedVerifier, run } from "./lib/remote.mjs"

const LOG_WAIT_MS = 5000
const LOG_POLL_MS = 100
const EXIT_CODE = 7

/**
 * Reads the negotiated algorithms from the sshd log. sshd logs the line
 * during the key exchange; `docker logs` may lag behind, so it polls until
 * at least one line is there.
 *
 * @param container the profile's container
 * @returns every algorithm of a `kex: algorithm:` line
 */
async function negotiated(container) {
  const deadline = Date.now() + LOG_WAIT_MS
  for (;;) {
    // eslint-disable-next-line no-await-in-loop -- polling the log in order
    const log = await containerLog(container)
    const names = parseKexAlgorithms(log)
    if (names.length > 0 || Date.now() >= deadline) return names
    // eslint-disable-next-line no-await-in-loop -- polling interval
    await sleep(LOG_POLL_MS)
  }
}

describe("key exchange profiles", () => {
  for (const profile of KEX_PROFILES) {
    check(
      `${profile.name}: negotiates ${profile.expected}`,
      async () => {
        const instance = target().kex?.profiles[profile.name]
        assert.ok(instance, `KEX profile ${profile.name} is running`)

        const version = parseOpenSshVersion(instance.banner)
        assert.ok(version, `an OpenSSH banner: ${instance.banner}`)
        assert.ok(
          profile.supports(version),
          `OpenSSH ${profile.version} expected, the banner is ${instance.banner}`
        )

        const session = await binding.connect(
          {
            host: target().host,
            port: instance.port,
            privateKey: readFileSync(fixtures().keys.ed25519),
            user: target().user,
          },
          pinnedVerifier()
        )
        try {
          assert.equal(session.authInfo.method, "publickey")
          const result = await run(session, `echo kex-ok; exit ${EXIT_CODE}`)
          assert.equal(result.code, EXIT_CODE, result.stderr)
          assert.equal(result.stdout, "kex-ok\n")

          const sftp = await session.sftp()
          try {
            const path = `/home/${target().user}/kex-roundtrip.bin`
            const data = randomBytes(64 * 1024)
            const expected = Buffer.from(data)
            await pipeline(Readable.from([data]), sftp.createWriteStream(path, { mode: 0o600 }))
            assert.deepEqual(await collect(sftp.createReadStream(path)), expected)
          } finally {
            await sftp.end()
          }
        } finally {
          await session.close()
        }

        const names = await negotiated(instance.container)
        assert.ok(names.length > 0, "sshd logged at least one `kex: algorithm:` line")
        assert.deepEqual(
          names,
          names.map(() => profile.expected),
          `every negotiated algorithm is ${profile.expected}`
        )
      },
      { needs: ["kex"] }
    )
  }
})
