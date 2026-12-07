import assert from "node:assert/strict"
import { once } from "node:events"
import { createServer } from "node:net"
import { describe, it } from "node:test"

import { binding } from "./helpers/binding.mjs"

/** Name-list fields of SSH_MSG_KEXINIT in wire order (RFC 4253, section 7.1). */
const KEXINIT_FIELDS = [
  "kex",
  "hostKey",
  "cipherClientToServer",
  "cipherServerToClient",
  "macClientToServer",
  "macServerToClient",
  "compressionClientToServer",
  "compressionServerToClient",
  "languageClientToServer",
  "languageServerToClient",
]

/**
 * Parses the name-lists of a raw KEXINIT packet.
 *
 * @param packet binary packet: length (4), padding length (1), payload, padding
 * @returns every name-list keyed by its KEXINIT_FIELDS name
 */
function parseKexInit(packet) {
  assert.equal(packet[5], 20, "first SSH packet is KEXINIT")
  // Packet header (5), message type (1), cookie (16), then name-lists.
  let offset = 22
  /** @type {Record<string, string[]>} */
  const lists = {}
  for (const field of KEXINIT_FIELDS) {
    const length = packet.readUInt32BE(offset)
    const value = packet.subarray(offset + 4, offset + 4 + length).toString()
    lists[field] = value === "" ? [] : value.split(",")
    offset += 4 + length
  }
  assert.equal(packet[offset], 0, "first_kex_packet_follows is false")
  assert.equal(packet.readUInt32BE(offset + 1), 0, "reserved field is 0")
  return lists
}

/**
 * Captures the real initial KEXINIT before sending any server host key.
 * This proves the offer for scan and each independent connect attempt.
 *
 * @param operation starts a native handshake against the capture socket
 * @returns every name-list the client sent
 */
async function captureKexInit(operation) {
  let capture
  const captured = new Promise((resolve) => {
    capture = resolve
  })
  const sockets = new Set()
  const server = createServer((socket) => {
    sockets.add(socket)
    socket.on("close", () => sockets.delete(socket))
    socket.on("error", () => {})
    socket.write("SSH-2.0-HostCertificateOfferTest\r\n")
    let received = Buffer.alloc(0)
    let banner = false
    socket.on("data", (chunk) => {
      received = Buffer.concat([received, chunk])
      if (!banner) {
        const end = received.indexOf("\n")
        if (end === -1) return
        received = received.subarray(end + 1)
        banner = true
      }
      if (received.length < 5 || received.length < 4 + received.readUInt32BE(0)) return
      capture(parseKexInit(received))
      socket.destroy()
    })
  })
  server.listen(0, "127.0.0.1")
  await once(server, "listening")
  const address = server.address()
  assert.ok(address && typeof address === "object")
  try {
    const attempt = operation({ host: "127.0.0.1", port: address.port })
    await assert.rejects(attempt)
    return await captured
  } finally {
    for (const socket of sockets) socket.destroy()
    server.close()
    await once(server, "close")
  }
}

const RAW = [
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "rsa-sha2-512",
  "rsa-sha2-256",
  "ssh-rsa",
]
const CERTIFICATES = [
  "ssh-ed25519-cert-v01@openssh.com",
  "ecdsa-sha2-nistp256-cert-v01@openssh.com",
  "ecdsa-sha2-nistp384-cert-v01@openssh.com",
  "ecdsa-sha2-nistp521-cert-v01@openssh.com",
  "rsa-sha2-512-cert-v01@openssh.com",
  "rsa-sha2-256-cert-v01@openssh.com",
]

const connectOffer = (hostCertificates) =>
  captureKexInit((target) =>
    binding.connect(
      {
        ...target,
        hostCertificates,
        password: Buffer.from("unused"),
        readyTimeoutMs: 3000,
        user: "unused",
      },
      () => true
    )
  )

const scanOffer = () =>
  captureKexInit((target) =>
    binding.scan({
      ...target,
      timeoutMs: 3000,
    })
  )

/**
 * @param hostCertificates the per-connection opt-in
 * @returns the host-key list a connect attempt offers
 */
const offer = async (hostCertificates) => {
  const { hostKey } = await connectOffer(hostCertificates)
  return hostKey
}

describe("host certificate offer", { timeout: 20_000 }, () => {
  it("opts in per connection, ahead of the unchanged raw algorithms", async () => {
    assert.deepEqual(await offer(undefined), RAW)
    assert.deepEqual(await offer(true), [...CERTIFICATES, ...RAW])
    assert.deepEqual(await offer(false), RAW)
    assert.deepEqual(await offer(undefined), RAW)
  })

  it("scan never offers host certificates", async () => {
    const { hostKey } = await scanOffer()
    assert.deepEqual(hostKey, RAW)
  })

  it("rejects an invalid opt-in before connecting and clears credentials", async () => {
    const password = Buffer.from("unused")
    await assert.rejects(
      binding.connect(
        {
          host: "127.0.0.1",
          hostCertificates: /** @type {boolean} */ (/** @type {unknown} */ ("true")),
          password,
          port: 1,
          user: "unused",
        },
        () => true
      ),
      TypeError
    )
    assert.ok(password.every((byte) => byte === 0))
  })
})

/**
 * Every non-host-key name-list of the first KEXINIT, recorded on the wire
 * under russh 0.65.1. The host-key list is pinned by the tests above. Any
 * change here alters what the binding negotiates: a missing or an added
 * algorithm (for example CBC, SHA-1 key exchange or compression) must be a
 * deliberate decision, not a side effect of a russh update or feature set.
 * The pseudo-algorithms `ext-info-c` and `kex-strict-c-v00@openssh.com`
 * (strict key exchange against Terrapin) are part of the offer.
 *
 * russh 0.66.1 with the feature list in Cargo.toml adds exactly the hybrid
 * SNTRUP key exchange (both names) after ML-KEM; nothing else changed.
 */
const KEX = [
  "mlkem768x25519-sha256",
  "sntrup761x25519-sha512",
  "sntrup761x25519-sha512@openssh.com",
  "curve25519-sha256",
  "curve25519-sha256@libssh.org",
  "diffie-hellman-group-exchange-sha256",
  "diffie-hellman-group18-sha512",
  "diffie-hellman-group17-sha512",
  "diffie-hellman-group16-sha512",
  "diffie-hellman-group15-sha512",
  "diffie-hellman-group14-sha256",
  "ext-info-c",
  "kex-strict-c-v00@openssh.com",
]
const CIPHERS = [
  "chacha20-poly1305@openssh.com",
  "aes256-gcm@openssh.com",
  "aes256-ctr",
  "aes192-ctr",
  "aes128-ctr",
]
const MACS = [
  "hmac-sha2-512-etm@openssh.com",
  "hmac-sha2-256-etm@openssh.com",
  "hmac-sha2-512",
  "hmac-sha2-256",
]

/**
 * @param hostKey the expected host-key list
 * @returns the complete expected KEXINIT name-lists
 */
const expectedOffer = (hostKey) => ({
  cipherClientToServer: CIPHERS,
  cipherServerToClient: CIPHERS,
  compressionClientToServer: ["none"],
  compressionServerToClient: ["none"],
  hostKey,
  kex: KEX,
  languageClientToServer: [],
  languageServerToClient: [],
  macClientToServer: MACS,
  macServerToClient: MACS,
})

describe("client algorithm offer", { timeout: 20_000 }, () => {
  it("connect sends exactly the pinned name-lists in both directions", async () => {
    assert.deepEqual(await connectOffer(undefined), expectedOffer(RAW))
    assert.deepEqual(await connectOffer(true), expectedOffer([...CERTIFICATES, ...RAW]))
  })

  it("scan sends exactly the pinned name-lists", async () => {
    assert.deepEqual(await scanOffer(), expectedOffer(RAW))
  })
})
