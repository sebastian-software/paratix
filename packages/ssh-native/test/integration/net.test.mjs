// The TCP helpers of the harness itself (lib/net.mjs), without a target: a
// readiness probe must settle when a peer accepts and closes (a Docker port
// proxy before sshd listens) or accepts and stays silent, and freePorts()
// must hand out distinct ports.
import assert from "node:assert/strict"
import { createServer } from "node:net"
import { describe, it } from "node:test"

import { within } from "../helpers/binding.mjs"
import { freePorts, probeBanner, readBanner, waitForBanner, waitForBanners } from "./lib/net.mjs"

const READ_BANNER = "readBanner"
const OPENSSH_BANNER = "SSH-2.0-OpenSSH_9.6p1"

/**
 * @param onConnection what the server does with each accepted socket
 * @returns the listening server and its port
 */
async function listen(onConnection) {
  /** @type {Set<import("node:net").Socket>} */
  const sockets = new Set()
  const server = createServer((socket) => {
    sockets.add(socket)
    socket.on("error", () => {})
    socket.once("close", () => sockets.delete(socket))
    onConnection(socket)
  })
  await new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(undefined))
  })
  const { port } = /** @type {import("node:net").AddressInfo} */ (server.address())
  const close = () =>
    new Promise((resolve) => {
      for (const socket of sockets) socket.destroy()
      server.close(() => resolve(undefined))
    })
  return { close, port }
}

describe("harness TCP helpers", () => {
  it("a probe settles with false when the peer accepts and closes", async () => {
    const server = await listen((socket) => socket.end())
    try {
      assert.equal(await within(probeBanner(server.port, 60_000), 2000, "probe"), false)
      await assert.rejects(within(waitForBanner(server.port, 500), 3000, "waitForBanner"), {
        message: /no SSH banner/v,
      })
    } finally {
      await server.close()
    }
  })

  it("a probe settles with false when the peer accepts and stays silent", async () => {
    const server = await listen(() => {})
    try {
      assert.equal(await within(probeBanner(server.port, 200), 2000, "probe"), false)
      await assert.rejects(within(waitForBanner(server.port, 500), 3000, "waitForBanner"), {
        message: /no SSH banner/v,
      })
    } finally {
      await server.close()
    }
  })

  it("a probe sees an SSH banner", async () => {
    const server = await listen((socket) => socket.write("SSH-2.0-probe\r\n"))
    try {
      assert.equal(await probeBanner(server.port), true)
      await waitForBanner(server.port, 2000)
    } finally {
      await server.close()
    }
  })

  it("readBanner() returns the banner without its line ending", async () => {
    const crlf = await listen((socket) => socket.write("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\nrest"))
    const lf = await listen((socket) => socket.write("SSH-2.0-OpenSSH_10.0p2 Debian-7\n"))
    try {
      assert.equal(await readBanner(crlf.port), "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")
      assert.equal(await readBanner(lf.port), "SSH-2.0-OpenSSH_10.0p2 Debian-7")
    } finally {
      await Promise.all([crlf.close(), lf.close()])
    }
  })

  it("readBanner() joins a banner split over several chunks", async () => {
    const server = await listen((socket) => {
      socket.write("SSH-2.0-Open")
      setTimeout(() => socket.write("SSH_9.6p1\r\n"), 50)
    })
    try {
      assert.equal(await readBanner(server.port), OPENSSH_BANNER)
    } finally {
      await server.close()
    }
  })

  it("readBanner() returns null for a peer that does not speak SSH", async () => {
    const server = await listen((socket) => socket.write("HTTP/1.1 400 Bad Request\r\n"))
    try {
      assert.equal(await within(readBanner(server.port, 60_000), 2000, READ_BANNER), null)
    } finally {
      await server.close()
    }
  })

  it("readBanner() returns null for an endless line without a line ending", async () => {
    const server = await listen((socket) => socket.write(`SSH-2.0-${"x".repeat(400)}`))
    try {
      assert.equal(await within(readBanner(server.port, 60_000), 2000, READ_BANNER), null)
    } finally {
      await server.close()
    }
  })

  it("readBanner() enforces the 255-byte limit including CR LF", async () => {
    const longest = `SSH-2.0-${"x".repeat(245)}`
    const fits = await listen((socket) => socket.write(`${longest}\r\n`))
    const tooLong = await listen((socket) => socket.write(`${longest}x\r\n`))
    try {
      assert.equal(await readBanner(fits.port), longest)
      assert.equal(await readBanner(tooLong.port), null)
    } finally {
      await Promise.all([fits.close(), tooLong.close()])
    }
  })

  it("readBanner() returns null for a closing and a silent peer", async () => {
    const closing = await listen((socket) => socket.end())
    const silent = await listen(() => {})
    try {
      assert.equal(await within(readBanner(closing.port, 60_000), 2000, READ_BANNER), null)
      assert.equal(await within(readBanner(silent.port, 200), 2000, READ_BANNER), null)
    } finally {
      await Promise.all([closing.close(), silent.close()])
    }
  })

  it("waitForBanner() resolves to the banner", async () => {
    const server = await listen((socket) => socket.write(`${OPENSSH_BANNER}\r\n`))
    try {
      assert.equal(await waitForBanner(server.port, 2000), OPENSSH_BANNER)
    } finally {
      await server.close()
    }
  })

  it("waitForBanners() returns the banners in the order of the ports", async () => {
    const first = await listen((socket) => socket.write("SSH-2.0-first\r\n"))
    const second = await listen((socket) => socket.write("SSH-2.0-second\r\n"))
    try {
      assert.deepEqual(await waitForBanners([second.port, first.port], 2000), [
        "SSH-2.0-second",
        "SSH-2.0-first",
      ])
    } finally {
      await Promise.all([first.close(), second.close()])
    }
  })

  it("freePorts() returns distinct ports", async () => {
    const ports = await freePorts(4)
    assert.equal(new Set(ports).size, 4)
  })
})
