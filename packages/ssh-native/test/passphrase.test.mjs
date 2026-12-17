// Encrypted private keys with `passphrase` against the in-process ssh2
// server: login, ENCRYPTED_KEY and KEY_DECRYPT_FAILED without secrets,
// zero-filling, validation and the fingerprint of the accepted key. Key
// decoding errors and legacy PEM support are checked before TCP, against a
// port that refuses connections.
import assert from "node:assert/strict"
import { generateKeyPairSync } from "node:crypto"
import { after, before, describe, it } from "node:test"

import { binding, connectWithKey, trustServer } from "./helpers/binding.mjs"
import { sshFingerprint } from "./helpers/fingerprint.mjs"
import { clientKey, startServer, TEST_PASSWORD, TEST_USER } from "./helpers/server.mjs"

const PASSPHRASE = "ssh-native passphrase 4711"
const WRONG_PASSPHRASE = "wrong ssh-native passphrase"
const ENCRYPTION = { cipher: "aes-256-cbc", passphrase: PASSPHRASE }

/**
 * @param buffer the caller's buffer
 * @returns whether every byte is zero
 */
const isZeroed = (buffer) => buffer.every((byte) => byte === 0)

/**
 * Asserts that no string property of the error contains a secret.
 *
 * @param error what connect() rejected with
 * @param secrets strings that must not appear
 */
function assertNoSecrets(error, secrets) {
  for (const name of Object.getOwnPropertyNames(error)) {
    const text = error[name]
    if (typeof text !== "string") continue
    for (const secret of secrets) assert.ok(!text.includes(secret), `error leaks: ${text}`)
  }
}

/** Public key encoding the string-returning `generateKeyPairSync` overloads require. */
const SPKI_PEM = /** @type {const} */ ({ format: "pem", type: "spki" })

/**
 * @param cipher OpenSSL cipher name
 * @returns a traditional encrypted PKCS#1 RSA PEM (`Proc-Type: 4,ENCRYPTED`)
 */
function legacyRsaPem(cipher) {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { cipher, format: "pem", passphrase: PASSPHRASE, type: "pkcs1" },
    publicKeyEncoding: SPKI_PEM,
  }).privateKey
}

/**
 * @param cipher OpenSSL cipher name
 * @returns a traditional encrypted SEC1 EC PEM (`Proc-Type: 4,ENCRYPTED`)
 */
function legacyEcPem(cipher) {
  return generateKeyPairSync("ec", {
    namedCurve: "P-256",
    privateKeyEncoding: { cipher, format: "pem", passphrase: PASSPHRASE, type: "sec1" },
    publicKeyEncoding: SPKI_PEM,
  }).privateKey
}

describe("passphrase", () => {
  const plain = clientKey()
  const encrypted = clientKey("ed25519", { encryption: ENCRYPTION })
  const encryptedP384 = clientKey("ec", { encryption: ENCRYPTION, namedCurve: "P-384" })
  let server

  before(async () => {
    server = await startServer({
      keys: [plain.publicKey, encrypted.publicKey, encryptedP384.publicKey],
    })
  })
  after(() => server.close())

  const target = () => ({ host: server.host, port: server.port, user: TEST_USER })

  for (const { algorithm, name, pair } of [
    { algorithm: "ssh-ed25519", name: "ed25519", pair: encrypted },
    { algorithm: "ecdsa-sha2-nistp384", name: "ECDSA P-384", pair: encryptedP384 },
  ]) {
    it(`logs in with an encrypted ${name} key and its passphrase`, async () => {
      assert.ok(pair.privateKey.startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
      const passphrase = Buffer.from(PASSPHRASE)
      const privateKey = Buffer.from(pair.privateKey)
      const session = await binding.connect(
        { ...target(), passphrase, privateKey },
        trustServer(server)
      )
      try {
        assert.ok(isZeroed(passphrase) && isZeroed(privateKey))
        assert.deepEqual(session.authInfo, {
          algorithm,
          attempts: 1,
          identityKind: "key",
          method: "publickey",
          publicKeyFingerprint: sshFingerprint(pair.publicKey.blob),
        })
      } finally {
        await session.close()
      }
    })
  }

  it("rejects an encrypted key without a passphrase with ENCRYPTED_KEY", async () => {
    await assert.rejects(connectWithKey(server, encrypted), (error) => {
      const nativeError = /** @type {import("../index.js").NativeSshError} */ (error)
      assert.equal(nativeError.code, "ENCRYPTED_KEY")
      assert.match(nativeError.message, /set the passphrase option/v)
      return true
    })
  })

  it("rejects a wrong passphrase with KEY_DECRYPT_FAILED, without secrets", async () => {
    const passphrase = Buffer.from(WRONG_PASSPHRASE)
    const privateKey = Buffer.from(encrypted.privateKey)
    await assert.rejects(
      binding.connect({ ...target(), passphrase, privateKey }, trustServer(server)),
      (error) => {
        const nativeError = /** @type {import("../index.js").NativeSshError} */ (error)
        assert.equal(nativeError.code, "KEY_DECRYPT_FAILED")
        assert.match(nativeError.message, /wrong passphrase or corrupted key file/v)
        assertNoSecrets(nativeError, [WRONG_PASSPHRASE, PASSPHRASE])
        return true
      }
    )
    assert.ok(isZeroed(passphrase) && isZeroed(privateKey))
  })

  it("ignores a passphrase for an unencrypted key", async () => {
    const session = await connectWithKey(server, plain, { passphrase: Buffer.from(PASSPHRASE) })
    try {
      assert.equal(session.authInfo.publicKeyFingerprint, sshFingerprint(plain.publicKey.blob))
    } finally {
      await session.close()
    }
  })

  it("rejects a passphrase without privateKey with a TypeError and zero-fills it", async () => {
    const passphrase = Buffer.from(PASSPHRASE)
    await assert.rejects(
      binding.connect(
        { ...target(), passphrase, password: Buffer.from(TEST_PASSWORD) },
        trustServer(server)
      ),
      { message: "passphrase requires privateKey", name: "TypeError" }
    )
    assert.ok(isZeroed(passphrase))
  })

  describe("before TCP", () => {
    // Port 1 on loopback refuses connections: any code other than
    // CONNECT_FAILED proves the key file was decoded before TCP.
    const unreachable = { host: "127.0.0.1", port: 1, user: TEST_USER }

    /**
     * @param privateKey PEM text
     * @param [passphrase] passphrase text
     * @returns the pending connect()
     */
    const connectUnreachable = (privateKey, passphrase) =>
      binding.connect(
        {
          ...unreachable,
          privateKey: Buffer.from(privateKey),
          ...(passphrase === undefined ? {} : { passphrase: Buffer.from(passphrase) }),
        },
        () => true
      )

    it("rejects an encrypted key without a passphrase with ENCRYPTED_KEY", async () => {
      await assert.rejects(connectUnreachable(encrypted.privateKey), { code: "ENCRYPTED_KEY" })
    })

    it("rejects a wrong passphrase with KEY_DECRYPT_FAILED", async () => {
      await assert.rejects(connectUnreachable(encrypted.privateKey, WRONG_PASSPHRASE), {
        code: "KEY_DECRYPT_FAILED",
      })
    })

    it("decrypts with the right passphrase and only then opens TCP", async () => {
      await assert.rejects(connectUnreachable(encrypted.privateKey, PASSPHRASE), {
        code: "CONNECT_FAILED",
      })
    })

    it("decrypts a traditional RSA PEM encrypted with AES-128-CBC", async () => {
      const privateKey = legacyRsaPem("aes-128-cbc")
      assert.match(privateKey, /^DEK-Info: AES-128-CBC,/mv)
      await assert.rejects(connectUnreachable(privateKey), { code: "ENCRYPTED_KEY" })
      await assert.rejects(connectUnreachable(privateKey, WRONG_PASSPHRASE), {
        code: "KEY_DECRYPT_FAILED",
      })
      await assert.rejects(connectUnreachable(privateKey, PASSPHRASE), { code: "CONNECT_FAILED" })
    })

    for (const { generate, name } of [
      { generate: () => legacyEcPem("aes-128-cbc"), name: "an EC PEM" },
      { generate: () => legacyRsaPem("aes-256-cbc"), name: "an AES-256-CBC RSA PEM" },
      { generate: () => legacyRsaPem("des-ede3-cbc"), name: "a DES-EDE3-CBC RSA PEM" },
    ]) {
      it(`rejects ${name} as UNSUPPORTED_KEY encrypted-pem, even with the passphrase`, async () => {
        const privateKey = generate()
        assert.match(privateKey, /^Proc-Type: 4,ENCRYPTED$/mv)
        for (const passphrase of [undefined, PASSPHRASE]) {
          // eslint-disable-next-line no-await-in-loop -- both passphrase cases independently
          await assert.rejects(connectUnreachable(privateKey, passphrase), {
            code: "UNSUPPORTED_KEY",
            detail: "encrypted-pem",
          })
        }
      })
    }
  })

  it("rejects a passphrase that is not a Buffer", async () => {
    const options = /** @type {import("../index.js").ConnectOptions} */ (
      /** @type {unknown} */ ({
        ...target(),
        passphrase: PASSPHRASE,
        privateKey: Buffer.from(plain.privateKey),
      })
    )
    await assert.rejects(binding.connect(options, trustServer(server)), {
      message: "passphrase must be a Buffer",
      name: "TypeError",
    })
  })
})
