import {
  execFile,
  type ExecFileOptionsWithStringEncoding,
  execFileSync,
  spawnSync,
} from "node:child_process"
import { generateKeyPairSync } from "node:crypto"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join, resolve, sep } from "node:path"
import { pathToFileURL } from "node:url"
import { Server, type ServerChannel } from "ssh2"
import { afterAll, beforeAll, describe, expect, it } from "vitest"

const packageRootDirectory = resolve(import.meta.dirname, "../..")
const repositoryRootDirectory = resolve(packageRootDirectory, "../..")
const GITHUB_DOCUMENTATION_PREFIX = "https://github.com/sebastian-software/paratix/blob/main/"
const CLI_COMMAND_TIMEOUT_MS = 30_000
const CLI_COMMAND_MAX_BUFFER = 10 * 1024 * 1024
const PACKAGE_COMMAND_TIMEOUT_MS = 60_000
// The `beforeAll` hook runs `pnpm pack`, `tar`, and follow-up commands synchronously,
// which regularly exceeds vitest's default 10 s hook timeout on loaded machines.
const PACKED_PACKAGE_TIMEOUT_MS = 120_000

const EXPECTED_PACKAGE_EXPORTS = [
  "NEEDS_APPLY",
  "apt",
  "archive",
  "assert",
  "assertValidModuleMetaEntries",
  "assertValidModuleMetaEntry",
  "buildKeyValueDiff",
  "buildUnifiedDiff",
  "command",
  "compose",
  "cron",
  "debug",
  "diffEnvironmentToMetaEntries",
  "download",
  "environmentMeta",
  "environmentToMetaEntries",
  "fail",
  "failed",
  "failedCommand",
  "failedCommandWithDiagnostic",
  "file",
  "firstRun",
  "git",
  "group",
  "hostname",
  "isBooleanEnvironmentMetaEntry",
  "isEnvironmentMetaEntry",
  "isFirstRun",
  "isLazyEnvironmentMetaEntry",
  "isNumberEnvironmentMetaEntry",
  "isSshdPortMetaEntry",
  "isStringEnvironmentMetaEntry",
  "isSystemHostMetaEntry",
  "isSystemRebootMetaEntry",
  "mergeEnvironmentFromMeta",
  "meta",
  "mount",
  "net",
  "op",
  "package",
  "pause",
  "podman",
  "quadlet",
  "recipe",
  "releaseUpgrade",
  "resolveEnvironment",
  "restartSystemdUnit",
  "rsync",
  "script",
  "secret",
  "server",
  "service",
  "shellQuote",
  "signals",
  "ssh",
  "sshd",
  "sshdPortMeta",
  "swap",
  "sysctl",
  "system",
  "systemHostMeta",
  "systemRebootMeta",
  "systemd",
  "timer",
  "ufw",
  "user",
  "when",
] as const

const EXPECTED_MODULE_EXPORTS = [
  "apt",
  "archive",
  "buildKeyValueDiff",
  "buildUnifiedDiff",
  "command",
  "compose",
  "cron",
  "download",
  "file",
  "git",
  "group",
  "hostname",
  "mount",
  "net",
  "op",
  "package",
  "podman",
  "quadlet",
  "releaseUpgrade",
  "restartSystemdUnit",
  "rsync",
  "script",
  "secret",
  "service",
  "ssh",
  "sshd",
  "swap",
  "sysctl",
  "system",
  "systemd",
  "timer",
  "ufw",
  "user",
] as const

const PUBLIC_API_IMPORTS_START = "<!-- public-api-imports:start -->"
const PUBLIC_API_IMPORTS_END = "<!-- public-api-imports:end -->"

type CommandResponse = {
  code: number
  stderr?: string
  stdout?: string
}

type CommandHandler = () => CommandResponse

type TestSshServer = {
  close: () => Promise<void>
  port: number
  privateKey: string
}

function extractPublicApiImports(markdown: string): string {
  const startMarkerOffsets = [...markdown.matchAll(/<!-- public-api-imports:start -->/gv)].map(
    (match) => match.index
  )
  const endMarkerCount = markdown.split(PUBLIC_API_IMPORTS_END).length - 1
  if (startMarkerOffsets.length !== 1 || endMarkerCount !== 1) {
    throw new Error(
      `Expected exactly one public API import marker pair, got ${startMarkerOffsets.length} start and ${endMarkerCount} end markers`
    )
  }

  const startOffset = startMarkerOffsets[0]
  const endOffset = markdown.indexOf(PUBLIC_API_IMPORTS_END)
  if (endOffset <= startOffset) {
    throw new Error("Public API import markers are out of order")
  }

  const markedContent = markdown
    .slice(startOffset + PUBLIC_API_IMPORTS_START.length, endOffset)
    .trim()
  const openingFence = "```typescript\n"
  const closingFence = "\n```"
  if (!markedContent.startsWith(openingFence) || !markedContent.endsWith(closingFence)) {
    throw new Error("Public API import markers must contain exactly one TypeScript block")
  }
  const source = markedContent.slice(openingFence.length, -closingFence.length)
  if (source.includes("```")) {
    throw new Error("Public API import markers contain more than one fenced block")
  }
  return source
}

function markdownLinkTargets(markdown: string): string[] {
  const inlineLinkPattern = /!?\[[^\x5B\x5D]*\]\((?<destination>[^\)]*)\)/gv
  const referenceDefinitionPattern =
    /^ {0,3}\[[^\x5B\x5D]+\]:[ \t]*(?<destination><[^>\n]+>|\S+)/gmv
  return [
    ...markdown.matchAll(inlineLinkPattern),
    ...markdown.matchAll(referenceDefinitionPattern),
  ].map((match) => {
    const destination = (match.groups?.destination ?? "").trim()
    if (destination.startsWith("<")) return destination.slice(1, destination.indexOf(">"))
    return destination.split(/\s/v, 1)[0]
  })
}

function isWithinDirectory(directory: string, candidate: string): boolean {
  return candidate === directory || candidate.startsWith(`${directory}${sep}`)
}

function isPackedFile(
  markdownPath: string,
  decodedPath: string,
  packageRoots: { lexical: string; real: string }
): boolean {
  const resolvedPath = resolve(dirname(markdownPath), decodedPath)
  if (!isWithinDirectory(packageRoots.lexical, resolvedPath)) return false
  if (!existsSync(resolvedPath) || !statSync(resolvedPath).isFile()) return false
  return isWithinDirectory(packageRoots.real, realpathSync(resolvedPath))
}

function invalidPackageFileLinks(
  markdown: string,
  markdownPath: string,
  packageRoot: string
): string[] {
  const packageRoots = { lexical: resolve(packageRoot), real: realpathSync(packageRoot) }
  const invalidLinks: string[] = []

  for (const target of markdownLinkTargets(markdown)) {
    if (target.startsWith("#") || target.startsWith("//") || /^[a-z][\da-z+.\-]*:/iv.test(target)) {
      continue
    }

    const filePath = target.split(/[?#]/v, 1)[0]
    if (filePath === "") continue

    let decodedPath: string
    try {
      decodedPath = decodeURIComponent(filePath)
    } catch {
      invalidLinks.push(target)
      continue
    }

    if (!isPackedFile(markdownPath, decodedPath, packageRoots)) {
      invalidLinks.push(target)
    }
  }

  return invalidLinks
}

function endExecStream(stream: ServerChannel, response: CommandResponse): void {
  if (response.stdout != null) stream.write(response.stdout)
  if (response.stderr != null) stream.stderr.write(response.stderr)
  stream.exit(response.code)
  stream.end()
}

function handlePostbuildCommand(input: {
  command: string
  commandHandlers: Map<string, CommandHandler>
  unexpectedCommands: string[]
}): CommandResponse {
  const handler = input.commandHandlers.get(input.command)
  if (handler != null) return handler()
  input.unexpectedCommands.push(input.command)
  return {
    code: 127,
    stderr: `unexpected postbuild SSH command: ${input.command}\n`,
  }
}

async function execFileBuffered(
  file: string,
  args: string[],
  options: ExecFileOptionsWithStringEncoding
): Promise<string> {
  return new Promise<string>((resolveExec, rejectExec) => {
    execFile(file, args, options, (error, stdout) => {
      if (error == null) resolveExec(stdout)
      else rejectExec(new Error(error.message, { cause: error }))
    })
  })
}

type CapturedCliRun = {
  exitCode: null | number | string
  stderr: string
  stdout: string
}

/**
 * Run a CLI command that is expected to fail and capture both streams.
 * Asynchronous on purpose: the in-process SSH server answers on this event
 * loop, so a synchronous spawn would deadlock.
 *
 * @param file - The executable.
 * @param args - Its arguments.
 * @param options - Spawn settings such as cwd, env and timeout.
 * @returns The exit code (or `null`/signal name) plus stdout and stderr.
 */
async function execFileCapturingFailure(
  file: string,
  args: string[],
  options: ExecFileOptionsWithStringEncoding
): Promise<CapturedCliRun> {
  return new Promise<CapturedCliRun>((resolveExec) => {
    execFile(file, args, options, (error, stdout, stderr) => {
      resolveExec({ exitCode: error == null ? 0 : (error.code ?? null), stderr, stdout })
    })
  })
}

const SSH_STRING_LENGTH_BYTES = 4
const ED25519_RAW_KEY_BYTES = 32

function sshWireString(value: Buffer): Buffer {
  const length = Buffer.alloc(SSH_STRING_LENGTH_BYTES)
  length.writeUInt32BE(value.length)
  return Buffer.concat([length, value])
}

/**
 * OpenSSH public key line of an Ed25519 key; the raw key is the last 32
 * bytes of its SPKI DER encoding.
 *
 * @param spkiDer - The SPKI DER public key.
 * @param comment - Free text after the base64 blob.
 * @returns The `ssh-ed25519 <blob> <comment>` line.
 */
function opensshEd25519PublicKey(spkiDer: Buffer, comment: string): string {
  const blob = Buffer.concat([
    sshWireString(Buffer.from("ssh-ed25519")),
    sshWireString(spkiDer.subarray(-ED25519_RAW_KEY_BYTES)),
  ])
  return `ssh-ed25519 ${blob.toString("base64")} ${comment}`
}

/**
 * Answer the read-only `authorized_keys` access of `ssh.verifyLogin` for root
 * and its `id -un` check; every other command fails and is recorded.
 *
 * @param parameters - File content and the command logs.
 * @param parameters.authorizedKeys - Content of `/root/.ssh/authorized_keys`.
 * @param parameters.commands - Receives every command.
 * @param parameters.unexpectedCommands - Receives commands without an answer.
 * @returns The command handler.
 */
function rootAuthorizedKeysResponder(parameters: {
  authorizedKeys: string
  commands: string[]
  unexpectedCommands: string[]
}): (command: string) => CommandResponse {
  const encoded = Buffer.from(`${parameters.authorizedKeys}\n0`, "latin1").toString("base64")
  const answers: Array<[(command: string) => boolean, CommandResponse]> = [
    [(command) => command.includes("getent passwd 'root'"), { code: 0, stdout: "/root\n" }],
    [(command) => command.includes("realpath -e"), { code: 0, stdout: "none 0 0\n/root\n\n" }],
    [(command) => command.includes("iflag=nofollow"), { code: 0, stdout: `present\n${encoded}` }],
    [(command) => command === "id -un", { code: 0, stdout: "root\n" }],
  ]
  return (command) => {
    parameters.commands.push(command)
    const answer = answers.find(([matches]) => matches(command))
    if (answer !== undefined) return answer[1]
    parameters.unexpectedCommands.push(command)
    return { code: 127 }
  }
}

async function startTestSshServer(
  handleCommand: (command: string) => CommandResponse
): Promise<TestSshServer> {
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { format: "pem", type: "pkcs1" },
    publicKeyEncoding: { format: "pem", type: "spki" },
  })
  const server = new Server({ hostKeys: [privateKey] }, (client) => {
    client.on("authentication", (context) => {
      if (context.method === "publickey") context.accept()
      else context.reject()
    })
    client.on("ready", () => {
      client.on("session", (accept) => {
        const session = accept()
        session.on("exec", (acceptExec, _rejectExec, info) => {
          endExecStream(acceptExec(), handleCommand(info.command))
        })
      })
    })
  })

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen)
    server.listen(0, "127.0.0.1", () => {
      server.off("error", rejectListen)
      resolveListen()
    })
  })

  const address = server.address()
  if (address == null || typeof address === "string") {
    throw new Error("test SSH server did not expose a TCP address")
  }

  return {
    async close() {
      await new Promise<void>((resolveClose, rejectClose) => {
        server.close((error) => {
          if (error == null) resolveClose()
          else rejectClose(error)
        })
      })
    },
    port: address.port,
    privateKey,
  }
}

describe("dist CLI", () => {
  let packedPackageRootDirectory: string
  let packedTempDirectory: string
  let packedTarballEntries: string[]

  beforeAll(() => {
    packedTempDirectory = mkdtempSync(join(tmpdir(), "paratix-packed-package-"))
    packedPackageRootDirectory = join(packedTempDirectory, "node_modules", "paratix")
    mkdirSync(packedPackageRootDirectory, { recursive: true })
    linkRuntimeDependencies(packedTempDirectory)

    const packResult = spawnSync(
      "pnpm",
      ["pack", "--pack-destination", packedTempDirectory, "--json"],
      {
        cwd: packageRootDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: PACKAGE_COMMAND_TIMEOUT_MS,
      }
    )
    if (packResult.status !== 0) {
      throw new Error(`pnpm pack failed:\n${packResult.stderr}`)
    }

    const packOutput = JSON.parse(packResult.stdout) as
      { filename: string } | Array<{ filename: string }>
    const packEntries = Array.isArray(packOutput) ? packOutput : [packOutput]
    if (packEntries.length !== 1) {
      throw new Error(`Expected pnpm pack to produce one tarball, got ${packEntries.length}`)
    }
    const packedTarballPath = resolve(packedTempDirectory, packEntries[0].filename)

    const listResult = spawnSync("tar", ["-tzf", packedTarballPath], {
      cwd: packedTempDirectory,
      encoding: "utf8",
      killSignal: "SIGTERM",
      maxBuffer: CLI_COMMAND_MAX_BUFFER,
      timeout: PACKAGE_COMMAND_TIMEOUT_MS,
    })
    if (listResult.status !== 0) {
      throw new Error(`tar listing failed:\n${listResult.stderr}`)
    }
    packedTarballEntries = listResult.stdout.trim().split("\n").sort()

    const extractResult = spawnSync(
      "tar",
      ["-xzf", packedTarballPath, "--strip-components", "1", "-C", packedPackageRootDirectory],
      {
        cwd: packedTempDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: PACKAGE_COMMAND_TIMEOUT_MS,
      }
    )
    if (extractResult.status !== 0) {
      throw new Error(`tar extraction failed:\n${extractResult.stderr}`)
    }
  }, PACKED_PACKAGE_TIMEOUT_MS)

  afterAll(() => {
    rmSync(packedTempDirectory, { force: true, recursive: true })
  })

  it("packs the required published CLI files and excludes source-only files", () => {
    expect(packedTarballEntries).toStrictEqual(
      expect.arrayContaining([
        "package/dist/cli.js",
        "package/dist/index.js",
        "package/package.json",
      ])
    )
    expect(packedTarballEntries.some((entry) => entry.startsWith("package/src/"))).toBe(false)
    expect(packedTarballEntries.some((entry) => entry.startsWith("package/test/"))).toBe(false)
  })

  it("keeps every packed Markdown file link within the published package", () => {
    const markdownEntries = packedTarballEntries.filter((entry) =>
      /^package\/.*\.md$/iv.test(entry)
    )
    expect(markdownEntries).toStrictEqual(
      expect.arrayContaining(["package/README.md", "package/llm-guide.md"])
    )

    const packedMarkdown = markdownEntries.map((entry) => ({
      entry,
      markdown: readFileSync(
        join(packedPackageRootDirectory, entry.slice("package/".length)),
        "utf8"
      ),
    }))
    const invalidLinks = packedMarkdown.flatMap(({ entry, markdown }) =>
      invalidPackageFileLinks(
        markdown,
        join(packedPackageRootDirectory, entry.slice("package/".length)),
        packedPackageRootDirectory
      ).map((target) => `${entry}: ${target}`)
    )
    expect(invalidLinks).toStrictEqual([])

    const packedReadme = packedMarkdown.find(({ entry }) => entry === "package/README.md")?.markdown
    expect(packedReadme).toContain("[TypeScript API and Module Reference](./llm-guide.md)")

    const githubDocumentationTargets = packedMarkdown.flatMap(({ markdown }) =>
      markdownLinkTargets(markdown).filter((target) =>
        target.startsWith(GITHUB_DOCUMENTATION_PREFIX)
      )
    )
    expect(githubDocumentationTargets).toStrictEqual(
      expect.arrayContaining([
        `${GITHUB_DOCUMENTATION_PREFIX}docs/user-guide/troubleshooting.md`,
        `${GITHUB_DOCUMENTATION_PREFIX}docs/user-guide/migration.md`,
        `${GITHUB_DOCUMENTATION_PREFIX}docs/adr/0006-signal-lists-stop-at-the-first-failed-signal.md`,
      ])
    )
    for (const target of githubDocumentationTargets) {
      expect(
        existsSync(join(repositoryRootDirectory, target.slice(GITHUB_DOCUMENTATION_PREFIX.length)))
      ).toBe(true)
    }
  })

  it("rejects missing and escaping Markdown file links while allowing local and anchor links", () => {
    const outsidePath = join(dirname(packedPackageRootDirectory), "outside.md")
    const fixture = [
      "[local](./llm-guide.md)",
      "[anchor](#dos-and-donts)",
      "[missing](./missing.md)",
      "[escape](../outside.md)",
      "[reference][outside]",
      "[outside]: ../outside.md",
    ].join("\n")

    writeFileSync(outsidePath, "outside the package\n")
    try {
      expect(
        invalidPackageFileLinks(
          fixture,
          join(packedPackageRootDirectory, "README.md"),
          packedPackageRootDirectory
        )
      ).toStrictEqual(["./missing.md", "../outside.md", "../outside.md"])
    } finally {
      rmSync(outsidePath)
    }
  })

  it("publishes exactly the two supported package entry points", () => {
    const packageJson = JSON.parse(
      readFileSync(join(packedPackageRootDirectory, "package.json"), "utf8")
    ) as {
      exports: Record<string, string>
    }

    expect(packageJson.exports).toStrictEqual({
      ".": "./dist/index.js",
      "./modules": "./dist/modules/index.js",
    })
  })

  it("runs the published CLI for version and apply validation errors", () => {
    const packageJson = JSON.parse(
      readFileSync(join(packageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
      version: string
    }
    const distCliPath = resolve(packageRootDirectory, packageJson.bin.paratix)
    const firstLine = readFileSync(distCliPath, "utf8").split("\n")[0]
    expect(firstLine).toBe("#!/usr/bin/env node")

    const versionOutput = execFileSync(process.execPath, [distCliPath, "--version"], {
      cwd: packageRootDirectory,
      encoding: "utf8",
      killSignal: "SIGTERM",
      maxBuffer: CLI_COMMAND_MAX_BUFFER,
      timeout: CLI_COMMAND_TIMEOUT_MS,
    }).trim()
    // eslint-disable-next-line security/detect-non-literal-regexp -- package version comes from local package.json
    expect(versionOutput).toMatch(new RegExp(`^${packageJson.version}(?:-[0-9a-f]{7,})?$`, "v"))

    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-dist-"))
    const invalidPlaybookPath = join(tempDirectory, "invalid.mjs")
    try {
      writeFileSync(invalidPlaybookPath, "export default {}\n")
      expect(() =>
        execFileSync(process.execPath, [distCliPath, "apply", invalidPlaybookPath, "--dry-run"], {
          cwd: packageRootDirectory,
          encoding: "utf8",
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          stdio: "pipe",
          timeout: CLI_COMMAND_TIMEOUT_MS,
        })
      ).toThrow(/does not export a valid ServerDefinition[\s\S]*Missing property 'name'/v)
    } finally {
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("surfaces every apply option in the top-level --help output", () => {
    const packageJson = JSON.parse(
      readFileSync(join(packageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
    }
    const distCliPath = resolve(packageRootDirectory, packageJson.bin.paratix)

    const helpOutput = execFileSync(process.execPath, [distCliPath, "--help"], {
      cwd: packageRootDirectory,
      encoding: "utf8",
      killSignal: "SIGTERM",
      maxBuffer: CLI_COMMAND_MAX_BUFFER,
      timeout: CLI_COMMAND_TIMEOUT_MS,
    })

    expect(helpOutput).toContain('Options for "paratix apply <file>":')
    for (const flag of [
      "--diff",
      "--dry-run",
      "--env <key=value...>",
      "--env-file <path>",
      "--filter <names>",
      "--first-run",
      "--reconnect-timeout <seconds>",
      "--verbose",
    ]) {
      expect(helpOutput).toContain(flag)
    }
  })

  it("reports authentication errors for a valid playbook before apply can run", () => {
    const packageJson = JSON.parse(
      readFileSync(join(packageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
    }
    const distCliPath = resolve(packageRootDirectory, packageJson.bin.paratix)
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-apply-dist-"))
    const playbookPath = join(tempDirectory, "valid-playbook.mjs")

    try {
      writeFileSync(
        playbookPath,
        `
export default {
  name: "dist-apply-smoke",
  host: "127.0.0.1",
  ssh: {
    ports: [65535],
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    {
      name: "dist local apply module",
      local: true,
      async check(ssh) {
        if (ssh !== null) throw new Error("local check received an SSH connection")
        return "needs-apply"
      },
      async apply(ssh) {
        if (ssh !== null) throw new Error("local apply received an SSH connection")
        return { status: "changed", detail: "local smoke" }
      },
    },
  ],
}
`
      )

      expect(() =>
        execFileSync(process.execPath, [distCliPath, "apply", playbookPath], {
          cwd: packageRootDirectory,
          encoding: "utf8",
          env: { ...process.env, SSH_AUTH_SOCK: "" },
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          stdio: "pipe",
          timeout: CLI_COMMAND_TIMEOUT_MS,
        })
      ).toThrow(/No privateKey configured and SSH_AUTH_SOCK is not set/v)
    } finally {
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("applies a valid playbook through the published apply CLI", async () => {
    const packageJson = JSON.parse(
      readFileSync(join(packageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
    }
    const distCliPath = resolve(packageRootDirectory, packageJson.bin.paratix)
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-apply-dist-"))
    const privateKeyPath = join(tempDirectory, "id_rsa")
    const playbookPath = join(tempDirectory, "valid-playbook.mjs")
    const markerPath = join(tempDirectory, "remote-marker.txt")
    const seenCommands: string[] = []
    const unexpectedCommands: string[] = []
    const checkCommand = `test -f ${JSON.stringify(markerPath)}`
    const applyCommand = `printf 'changed\\n' > ${JSON.stringify(markerPath)}`
    const commandHandlers = new Map<string, CommandHandler>([
      [
        applyCommand,
        () => {
          writeFileSync(markerPath, "changed\n")
          return { code: 0 }
        },
      ],
      [checkCommand, () => ({ code: 1 })],
    ])

    const testServer = await startTestSshServer((command) => {
      seenCommands.push(command)
      return handlePostbuildCommand({ command, commandHandlers, unexpectedCommands })
    })

    try {
      writeFileSync(privateKeyPath, testServer.privateKey, { mode: 0o600 })
      writeFileSync(
        playbookPath,
        `
export default {
  name: "dist-apply-success",
  host: "127.0.0.1",
  ssh: {
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(privateKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    {
      name: "dist remote apply module",
      async check(ssh) {
        const result = await ssh.exec(${JSON.stringify(checkCommand)}, { ignoreExitCode: true, silent: true })
        return result.code === 0 ? "ok" : "needs-apply"
      },
      async apply(ssh) {
        await ssh.exec(${JSON.stringify(applyCommand)}, { silent: true })
        return { status: "changed", detail: "remote smoke" }
      },
    },
  ],
}
`
      )

      const stdout = await execFileBuffered(
        process.execPath,
        [distCliPath, "apply", playbookPath],
        {
          cwd: packageRootDirectory,
          encoding: "utf8",
          env: { ...process.env, SSH_AUTH_SOCK: "" },
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          timeout: CLI_COMMAND_TIMEOUT_MS,
        }
      )

      expect(stdout).toContain("dist remote apply module")
      expect(stdout).toContain("changed")
      expect(readFileSync(markerPath, "utf8")).toBe("changed\n")
      expect(seenCommands).toStrictEqual([checkCommand, applyCommand])
      expect(unexpectedCommands).toStrictEqual([])
    } finally {
      await testServer.close()
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("loads a TypeScript playbook through the published apply CLI in dry-run mode", async () => {
    const packageJson = JSON.parse(
      readFileSync(join(packedPackageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
    }
    const packedCliPath = resolve(packedPackageRootDirectory, packageJson.bin.paratix)
    const firstLine = readFileSync(packedCliPath, "utf8").split("\n")[0]
    expect(firstLine).toBe("#!/usr/bin/env node")

    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-ts-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const privateKeyPath = join(tempDirectory, "id_rsa")
    const playbookPath = join(tempDirectory, "valid-playbook.ts")
    const markerPath = join(tempDirectory, "remote-marker.txt")
    const seenCommands: string[] = []
    const unexpectedCommands: string[] = []
    const checkCommand = `test -f ${JSON.stringify(markerPath)}`
    const applyCommand = `printf 'changed\\n' > ${JSON.stringify(markerPath)}`
    const commandHandlers = new Map<string, CommandHandler>([
      [
        applyCommand,
        () => {
          writeFileSync(markerPath, "changed\n")
          return { code: 0 }
        },
      ],
      [checkCommand, () => ({ code: 1 })],
    ])

    const testServer = await startTestSshServer((command) => {
      seenCommands.push(command)
      return handlePostbuildCommand({ command, commandHandlers, unexpectedCommands })
    })

    try {
      mkdirSync(nodeModulesDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      writeFileSync(privateKeyPath, testServer.privateKey, { mode: 0o600 })
      writeFileSync(join(tempDirectory, "package.json"), `${JSON.stringify({ type: "module" })}\n`)
      writeFileSync(
        playbookPath,
        `
import { server } from "paratix"
import { command } from "paratix/modules"

export default server({
  name: "dist-ts-dry-run",
  host: "127.0.0.1",
  ssh: {
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(privateKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    command.shell(${JSON.stringify(applyCommand)}, {
      check: ${JSON.stringify(checkCommand)},
      name: "dist TypeScript dry-run module",
    }),
  ],
})
`
      )

      const stdout = await execFileBuffered(packedCliPath, ["apply", playbookPath, "--dry-run"], {
        cwd: tempDirectory,
        encoding: "utf8",
        env: { ...process.env, SSH_AUTH_SOCK: "" },
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: CLI_COMMAND_TIMEOUT_MS,
      })

      expect(stdout).toContain("dist TypeScript dry-run module")
      expect(stdout).toContain("(dry-run)")
      expect(existsSync(markerPath)).toBe(false)
      expect(seenCommands).toStrictEqual([checkCommand])
      expect(unexpectedCommands).toStrictEqual([])
    } finally {
      await testServer.close()
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  // #201: the CLI and the library are separate bundles. A playbook imports
  // `isFirstRun` from `paratix` (dist/index.js) while the CLI opens the scope
  // in dist/cli.js, so the flag must travel through one process-wide store and
  // stay open for the whole runner lifecycle, not just the playbook import.
  it.each([
    { cliArguments: ["--first-run"], expected: true, label: "with --first-run" },
    { cliArguments: [], expected: false, label: "without --first-run" },
  ])(
    "exposes isFirstRun() at import time and in check/apply through the packed package $label",
    async ({ cliArguments, expected }) => {
      const packageJson = JSON.parse(
        readFileSync(join(packedPackageRootDirectory, "package.json"), "utf8")
      ) as {
        bin: { paratix: string }
      }
      const packedCliPath = resolve(packedPackageRootDirectory, packageJson.bin.paratix)

      const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-first-run-dist-"))
      const nodeModulesDirectory = join(tempDirectory, "node_modules")
      const privateKeyPath = join(tempDirectory, "id_rsa")
      const playbookPath = join(tempDirectory, "first-run-playbook.mjs")
      const observationsPath = join(tempDirectory, "first-run-observations.txt")
      const unexpectedCommands: string[] = []

      const testServer = await startTestSshServer((command) =>
        handlePostbuildCommand({ command, commandHandlers: new Map(), unexpectedCommands })
      )

      try {
        mkdirSync(nodeModulesDirectory)
        symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
        writeFileSync(privateKeyPath, testServer.privateKey, { mode: 0o600 })
        writeFileSync(
          join(tempDirectory, "package.json"),
          `${JSON.stringify({ type: "module" })}\n`
        )
        writeFileSync(
          playbookPath,
          `
import { appendFileSync } from "node:fs"
import { isFirstRun, server } from "paratix"

const observationsPath = ${JSON.stringify(observationsPath)}
function record(phase) {
  appendFileSync(observationsPath, \`\${phase}=\${String(isFirstRun())}\\n\`)
}

record("import")

export default server({
  name: "dist-first-run",
  host: "127.0.0.1",
  ssh: {
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(privateKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    {
      name: "dist first-run probe",
      async check() {
        record("check")
        return "needs-apply"
      },
      async apply() {
        record("apply")
        return { status: "changed", detail: "first-run probe" }
      },
    },
  ],
})
`
        )

        const stdout = await execFileBuffered(
          packedCliPath,
          ["apply", playbookPath, ...cliArguments],
          {
            cwd: tempDirectory,
            encoding: "utf8",
            env: { ...process.env, SSH_AUTH_SOCK: "" },
            killSignal: "SIGTERM",
            maxBuffer: CLI_COMMAND_MAX_BUFFER,
            timeout: CLI_COMMAND_TIMEOUT_MS,
          }
        )

        expect(stdout).toContain("dist first-run probe")
        const flag = String(expected)
        expect(readFileSync(observationsPath, "utf8").trim().split("\n")).toStrictEqual([
          `import=${flag}`,
          `check=${flag}`,
          `apply=${flag}`,
        ])
        expect(unexpectedCommands).toStrictEqual([])
      } finally {
        await testServer.close()
        rmSync(tempDirectory, { force: true, recursive: true })
      }
    }
  )

  // #193: a playbook's recipe child throws a CommandError created by the SSH
  // connection in dist/cli.js, while recipe() in dist/index.js reports or
  // annotates it (apply failures are printed by the recipe itself, check
  // failures are annotated and printed by the runner). The verbose printer
  // must still recognize the error from the other bundle and print the full
  // stderr instead of degrading it to a plain Error (or throwing a TypeError
  // on a masked clone without the full streams).
  it.each([{ failingPhase: "apply" as const }, { failingPhase: "check" as const }])(
    "prints the full stderr of a recipe child whose $failingPhase fails under --verbose through the packed package",
    async ({ failingPhase }) => {
      const packageJson = JSON.parse(
        readFileSync(join(packedPackageRootDirectory, "package.json"), "utf8")
      ) as {
        bin: { paratix: string }
      }
      const packedCliPath = resolve(packedPackageRootDirectory, packageJson.bin.paratix)

      const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-cli-verbose-recipe-dist-"))
      const nodeModulesDirectory = join(tempDirectory, "node_modules")
      const privateKeyPath = join(tempDirectory, "id_rsa")
      const playbookPath = join(tempDirectory, "verbose-recipe-playbook.mjs")
      const failingCommand = "paratix-dist-failing-command"
      const stderrMarker = "boom-stderr-marker"
      const seenCommands: string[] = []
      const unexpectedCommands: string[] = []
      const commandHandlers = new Map<string, CommandHandler>([
        [
          failingCommand,
          () => ({ code: 3, stderr: `${stderrMarker}\nsecond-stderr-line\n`, stdout: "" }),
        ],
      ])

      const testServer = await startTestSshServer((command) => {
        seenCommands.push(command)
        return handlePostbuildCommand({ command, commandHandlers, unexpectedCommands })
      })

      try {
        mkdirSync(nodeModulesDirectory)
        symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
        writeFileSync(privateKeyPath, testServer.privateKey, { mode: 0o600 })
        writeFileSync(
          join(tempDirectory, "package.json"),
          `${JSON.stringify({ type: "module" })}\n`
        )
        writeFileSync(
          playbookPath,
          `
import { NEEDS_APPLY, recipe, server } from "paratix"

export default server({
  name: "dist-verbose-recipe-failure",
  host: "127.0.0.1",
  ssh: {
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(privateKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    recipe("dist verbose recipe", [
      {
        name: "dist failing child module",
        async check(ssh) {
          if (${JSON.stringify(failingPhase)} === "check") {
            await ssh.exec(${JSON.stringify(failingCommand)}, { silent: true })
          }
          return NEEDS_APPLY
        },
        async apply(ssh) {
          await ssh.exec(${JSON.stringify(failingCommand)}, { silent: true })
          return { status: "changed" }
        },
      },
    ]),
  ],
})
`
        )

        const run = await execFileCapturingFailure(
          packedCliPath,
          ["apply", playbookPath, "--verbose"],
          {
            cwd: tempDirectory,
            encoding: "utf8",
            env: { ...process.env, NO_COLOR: "1", SSH_AUTH_SOCK: "" },
            killSignal: "SIGTERM",
            maxBuffer: CLI_COMMAND_MAX_BUFFER,
            timeout: CLI_COMMAND_TIMEOUT_MS,
          }
        )
        const output = `${run.stdout}\n${run.stderr}`

        expect(run.exitCode).not.toBe(0)
        expect(seenCommands).toStrictEqual([failingCommand])
        expect(unexpectedCommands).toStrictEqual([])
        expect(output).not.toContain("TypeError")
        // Each line of the error block carries the same indented `│ ` output
        // gutter (its indent depends on the nesting depth of the failing step);
        // the stderr lines must follow the heading consecutively.
        expect(run.stderr).toMatch(
          /^(?<gutter> *)│ Full stderr:\n\k<gutter>│ boom-stderr-marker\n\k<gutter>│ second-stderr-line$/mv
        )
      } finally {
        await testServer.close()
        rmSync(tempDirectory, { force: true, recursive: true })
      }
    }
  )

  // #193: dist/cli.js is a self-contained bundle and dist/index.js loads the
  // shared library chunk, so each carries its own copy of secretSink and
  // runnerAbortSignal. Both copies must find one process-wide slot: the CLI
  // import creates it eagerly and the library import reuses the same object.
  it("shares the secretSink and runnerAbortSignal slots between dist/cli.js and dist/index.js", () => {
    const packageJson = JSON.parse(
      readFileSync(join(packageRootDirectory, "package.json"), "utf8")
    ) as {
      bin: { paratix: string }
    }
    const distCliUrl = pathToFileURL(resolve(packageRootDirectory, packageJson.bin.paratix)).href
    const distIndexUrl = pathToFileURL(resolve(packageRootDirectory, "dist/index.js")).href
    const probeScript = `
import { AsyncLocalStorage } from "node:async_hooks"

const secretSinkKey = Symbol.for("paratix.secretSink.state")
const abortSignalKey = Symbol.for("paratix.runnerAbortSignal.storage")

await import(${JSON.stringify(distCliUrl)})
const secretSinkAfterCli = globalThis[secretSinkKey]
const abortSignalAfterCli = globalThis[abortSignalKey]

await import(${JSON.stringify(distIndexUrl)})

console.log(JSON.stringify({
  abortSignalIdentical: abortSignalAfterCli !== undefined && globalThis[abortSignalKey] === abortSignalAfterCli,
  abortSignalIsStorage: abortSignalAfterCli instanceof AsyncLocalStorage,
  secretSinkIdentical: secretSinkAfterCli !== undefined && globalThis[secretSinkKey] === secretSinkAfterCli,
  secretSinkVersion: secretSinkAfterCli?.version ?? null,
}))
`

    const stdout = execFileSync(process.execPath, ["--input-type=module", "--eval", probeScript], {
      cwd: packageRootDirectory,
      encoding: "utf8",
      killSignal: "SIGTERM",
      maxBuffer: CLI_COMMAND_MAX_BUFFER,
      timeout: CLI_COMMAND_TIMEOUT_MS,
    })
    expect(JSON.parse(stdout)).toStrictEqual({
      abortSignalIdentical: true,
      abortSignalIsStorage: true,
      secretSinkIdentical: true,
      secretSinkVersion: 1,
    })
  })

  it("exports resolveEnvironment from the published package entry point", async () => {
    const distIndexUrl = pathToFileURL(resolve(packageRootDirectory, "dist/index.js")).href
    const { resolveEnvironment } = (await import(distIndexUrl)) as {
      resolveEnvironment: (environment: Record<string, unknown>, key: string) => Promise<unknown>
    }

    await expect(
      resolveEnvironment(
        {
          async SECRET() {
            await Promise.resolve()
            return "resolved-secret"
          },
        },
        "SECRET"
      )
    ).resolves.toBe("resolved-secret")
  })

  it("publishes the complete runtime APIs with identical module re-exports", async () => {
    const distIndexUrl = pathToFileURL(resolve(packedPackageRootDirectory, "dist/index.js")).href
    const distModulesUrl = pathToFileURL(
      resolve(packedPackageRootDirectory, "dist/modules/index.js")
    ).href
    const packageApi = (await import(distIndexUrl)) as Record<string, unknown>
    const moduleApi = (await import(distModulesUrl)) as Record<string, unknown>

    expect(Object.keys(packageApi).sort()).toStrictEqual(EXPECTED_PACKAGE_EXPORTS)
    expect(Object.keys(moduleApi).sort()).toStrictEqual(EXPECTED_MODULE_EXPORTS)

    for (const exportName of EXPECTED_MODULE_EXPORTS) {
      expect(packageApi, `missing dist root built-in export: ${exportName}`).toHaveProperty(
        exportName
      )
      expect(packageApi[exportName]).toBe(moduleApi[exportName])
    }
  })

  it("shares early cache and scoped registrations between the actual CLI and library secret facades", async () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-secret-cache-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const binDirectory = join(tempDirectory, "bin")
    const privateKeyPath = join(tempDirectory, "id_rsa")
    const playbookPath = join(tempDirectory, "playbook.mjs")
    const readsPath = join(tempDirectory, "reads.jsonl")
    const observationsPath = join(tempDirectory, "observations.json")
    const cleanupPath = join(tempDirectory, "cleanup.json")
    const reference = "op://Synthetic Vault/Fixture/free field"
    const value = "synthetic-dist-secret"
    const unexpectedCommands: string[] = []
    const testServer = await startTestSshServer((command) => {
      unexpectedCommands.push(command)
      return { code: 127 }
    })
    try {
      mkdirSync(nodeModulesDirectory)
      mkdirSync(binDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      writeFileSync(privateKeyPath, testServer.privateKey, { mode: 0o600 })
      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        join(binDirectory, "op"),
        `#!${process.execPath}
import { appendFileSync } from "node:fs"
appendFileSync(${JSON.stringify(readsPath)}, JSON.stringify(process.argv.slice(2)) + "\\n")
process.stdout.write(${JSON.stringify(`${value}\n`)})
`,
        { mode: 0o700 }
      )
      writeFileSync(
        playbookPath,
        `
import { writeFileSync } from "node:fs"
import { op, resolveEnvironment, server } from "paratix"
import { secret } from "paratix/modules"
const state = () => globalThis[Symbol.for("paratix.secretSink.state")]
process.once("beforeExit", () => writeFileSync(${JSON.stringify(cleanupPath)}, JSON.stringify({ count: state().counts.size, version: state().version })))
export default server({
  name: "dist-secret-cache", host: "127.0.0.1",
  ssh: { ports: [${String(testServer.port)}], privateKey: ${JSON.stringify(privateKeyPath)}, strictHostKeyChecking: "no", user: "root" },
  run: [
    op.resolve({ OLD: ${JSON.stringify(reference)} }),
    secret.provider("1password").resolve({ NEW: ${JSON.stringify(reference)} }),
    {
      name: "observe shared secret cache", local: true,
      async check(_ssh, env) {
        const values = await Promise.all([resolveEnvironment(env, "OLD"), resolveEnvironment(env, "NEW")])
        writeFileSync(${JSON.stringify(observationsPath)}, JSON.stringify({ values, registered: state().counts.has(values[0]) }))
        return "ok"
      },
      async apply() { return { status: "ok" } },
    },
  ],
})
`
      )
      const run = await execFileCapturingFailure(
        process.execPath,
        [join(packedPackageRootDirectory, "dist/cli.js"), "apply", playbookPath],
        {
          cwd: tempDirectory,
          encoding: "utf8",
          env: {
            ...process.env,
            PATH: `${binDirectory}:${String(process.env.PATH)}`,
            SSH_AUTH_SOCK: "",
          },
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          timeout: CLI_COMMAND_TIMEOUT_MS,
        }
      )
      expect(run.exitCode).toBe(0)
      expect(
        readFileSync(readsPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as unknown)
      ).toStrictEqual([["read", "--", reference]])
      expect(JSON.parse(readFileSync(observationsPath, "utf8"))).toStrictEqual({
        registered: true,
        values: [value, value],
      })
      expect(JSON.parse(readFileSync(cleanupPath, "utf8"))).toStrictEqual({ count: 0, version: 1 })
      expect(unexpectedCommands).toStrictEqual([])
      expect(run.stdout + run.stderr).not.toContain(value)
    } finally {
      await testServer.close()
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("resolves a deferred() ssh.passphrase from the library in the CLI and aborts rsync across bundles", async () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-passphrase-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const binDirectory = join(tempDirectory, "bin")
    const privateKeyPath = join(tempDirectory, "id_ed25519_encrypted")
    const playbookPath = join(tempDirectory, "playbook.mjs")
    const readsPath = join(tempDirectory, "reads.jsonl")
    const observationsPath = join(tempDirectory, "observations.json")
    const rsyncMarkerPath = join(tempDirectory, "rsync-started")
    const reference = "op://Synthetic Vault/Deploy Key/passphrase"
    const passphrase = "synthetic dist passphrase 4711"
    const { privateKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { cipher: "aes-256-cbc", format: "pem", passphrase, type: "pkcs8" },
      publicKeyEncoding: { format: "pem", type: "spki" },
    })
    const unexpectedCommands: string[] = []
    const testServer = await startTestSshServer((command) => {
      unexpectedCommands.push(command)
      return { code: 127 }
    })
    try {
      mkdirSync(nodeModulesDirectory)
      mkdirSync(binDirectory)
      mkdirSync(join(tempDirectory, "src"))
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      writeFileSync(privateKeyPath, privateKey, { mode: 0o600 })
      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        join(binDirectory, "op"),
        `#!${process.execPath}
import { appendFileSync } from "node:fs"
appendFileSync(${JSON.stringify(readsPath)}, JSON.stringify(process.argv.slice(2)) + "\\n")
process.stdout.write(${JSON.stringify(`${passphrase}\n`)})
`,
        { mode: 0o700 }
      )
      writeFileSync(
        join(binDirectory, "rsync"),
        `#!${process.execPath}
import { writeFileSync } from "node:fs"
writeFileSync(${JSON.stringify(rsyncMarkerPath)}, "started\\n")
`,
        { mode: 0o700 }
      )
      writeFileSync(
        playbookPath,
        `
import { writeFileSync } from "node:fs"
import { rsync, server } from "paratix"
import { secret } from "paratix/modules"
export default server({
  name: "dist-passphrase", host: "127.0.0.1",
  ssh: {
    passphrase: secret.provider("1password").deferred(${JSON.stringify(reference)}),
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(privateKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    {
      name: "observe encrypted-key session",
      async check(ssh) {
        writeFileSync(${JSON.stringify(observationsPath)}, JSON.stringify({ authMethod: ssh.getConnectionInfo().authMethod }))
        return "ok"
      },
      async apply() { return { status: "ok" } },
    },
    rsync.sync({ src: "./src/", dest: "/srv/app" }),
  ],
})
`
      )
      const run = await execFileCapturingFailure(
        process.execPath,
        [join(packedPackageRootDirectory, "dist/cli.js"), "apply", playbookPath],
        {
          cwd: tempDirectory,
          encoding: "utf8",
          env: {
            ...process.env,
            PATH: `${binDirectory}:${String(process.env.PATH)}`,
            SSH_AUTH_SOCK: "",
          },
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          timeout: CLI_COMMAND_TIMEOUT_MS,
        }
      )
      const output = run.stdout + run.stderr
      // The handle created by dist/index.js passed validation in dist/cli.js, was
      // resolved once through `op read`, and decrypted the key for the session.
      expect(
        readFileSync(readsPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as unknown)
      ).toStrictEqual([["read", "--", reference]])
      expect(JSON.parse(readFileSync(observationsPath, "utf8"))).toStrictEqual({
        authMethod: "privateKey",
      })
      // rsync in dist/index.js saw the passphrase flag of the CLI's connection
      // and aborted before starting a local process.
      expect(run.exitCode).not.toBe(0)
      expect(output).toContain("unencrypted deploy key")
      expect(existsSync(rsyncMarkerPath)).toBe(false)
      expect(unexpectedCommands).toStrictEqual([])
      expect(output).not.toContain(passphrase)
    } finally {
      await testServer.close()
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("runs ssh.verifyLogin from the library over the CLI connection with a deferred() passphrase (#315)", async () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-verify-login-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const binDirectory = join(tempDirectory, "bin")
    const mainKeyPath = join(tempDirectory, "id_main")
    const newKeyPath = join(tempDirectory, "id_new_encrypted")
    const playbookPath = join(tempDirectory, "playbook.mjs")
    const readsPath = join(tempDirectory, "reads.jsonl")
    const reference = "op://Synthetic Vault/Rotation Key/passphrase"
    const passphrase = "synthetic rotation passphrase 0815"
    const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
      privateKeyEncoding: { cipher: "aes-256-cbc", format: "pem", passphrase, type: "pkcs8" },
      publicKeyEncoding: { format: "der", type: "spki" },
    })
    const newPublicKey = opensshEd25519PublicKey(publicKey, "rotation")
    const commands: string[] = []
    const unexpectedCommands: string[] = []
    const testServer = await startTestSshServer(
      rootAuthorizedKeysResponder({
        authorizedKeys: `${newPublicKey}\n`,
        commands,
        unexpectedCommands,
      })
    )
    try {
      mkdirSync(nodeModulesDirectory)
      mkdirSync(binDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      writeFileSync(mainKeyPath, testServer.privateKey, { mode: 0o600 })
      writeFileSync(newKeyPath, privateKey, { mode: 0o600 })
      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        join(binDirectory, "op"),
        `#!${process.execPath}
import { appendFileSync } from "node:fs"
appendFileSync(${JSON.stringify(readsPath)}, JSON.stringify(process.argv.slice(2)) + "\\n")
process.stdout.write(${JSON.stringify(`${passphrase}\n`)})
`,
        { mode: 0o700 }
      )
      writeFileSync(
        playbookPath,
        `
import { server } from "paratix"
import { secret, ssh } from "paratix/modules"
export default server({
  name: "dist-verify-login", host: "127.0.0.1",
  ssh: {
    ports: [${String(testServer.port)}],
    privateKey: ${JSON.stringify(mainKeyPath)},
    strictHostKeyChecking: "no",
    user: "root",
  },
  run: [
    ssh.verifyLogin("root", {
      passphrase: secret.provider("1password").deferred(${JSON.stringify(reference)}),
      privateKey: ${JSON.stringify(newKeyPath)},
      publicKey: ${JSON.stringify(newPublicKey)},
    }),
  ],
})
`
      )
      const run = await execFileCapturingFailure(
        process.execPath,
        [join(packedPackageRootDirectory, "dist/cli.js"), "apply", playbookPath],
        {
          cwd: tempDirectory,
          encoding: "utf8",
          env: {
            ...process.env,
            PATH: `${binDirectory}:${String(process.env.PATH)}`,
            SSH_AUTH_SOCK: "",
          },
          killSignal: "SIGTERM",
          maxBuffer: CLI_COMMAND_MAX_BUFFER,
          timeout: CLI_COMMAND_TIMEOUT_MS,
        }
      )
      const output = run.stdout + run.stderr
      // dist/index.js found the isolated check that dist/cli.js registered,
      // resolved the handle once and logged in with the encrypted new key.
      expect({ exitCode: run.exitCode, output }).toMatchObject({ exitCode: 0 })
      expect(output).toContain("ssh.verifyLogin: root SHA256:")
      expect(
        readFileSync(readsPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as unknown)
      ).toStrictEqual([["read", "--", reference]])
      expect(commands.filter((command) => command === "id -un")).toHaveLength(1)
      expect(unexpectedCommands).toStrictEqual([])
      expect(output).not.toContain(passphrase)
    } finally {
      await testServer.close()
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("type-checks the marked guide imports unchanged in an isolated NodeNext consumer", () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-guide-imports-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const emptyTypeRootsDirectory = join(tempDirectory, "empty-types")
    const consumerSourcePath = join(tempDirectory, "consumer.ts")

    try {
      mkdirSync(nodeModulesDirectory)
      mkdirSync(emptyTypeRootsDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        join(tempDirectory, "tsconfig.json"),
        `${JSON.stringify(
          {
            compilerOptions: {
              module: "NodeNext",
              moduleResolution: "NodeNext",
              noEmit: true,
              skipLibCheck: false,
              strict: true,
              target: "ES2022",
              typeRoots: ["./empty-types"],
              types: [],
            },
            include: ["consumer.ts"],
          },
          null,
          2
        )}\n`
      )

      const packedGuide = readFileSync(join(packedPackageRootDirectory, "llm-guide.md"), "utf8")
      const publicApiImports = extractPublicApiImports(packedGuide)
      writeFileSync(consumerSourcePath, publicApiImports)
      expect(readFileSync(consumerSourcePath, "utf8")).toBe(publicApiImports)

      execFileSync(resolve(packageRootDirectory, "../../node_modules/.bin/tsc"), ["-p", "."], {
        cwd: tempDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: PACKAGE_COMMAND_TIMEOUT_MS,
      })
    } finally {
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("supports package specifier imports from a consumer project", () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-consumer-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const consumerScriptPath = join(tempDirectory, "consumer.mjs")

    try {
      mkdirSync(nodeModulesDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))

      const packedPackageJson = JSON.parse(
        readFileSync(join(packedPackageRootDirectory, "package.json"), "utf8")
      ) as {
        bin: { paratix: string }
        version: string
      }

      const packedBinaryPath = join(packedPackageRootDirectory, packedPackageJson.bin.paratix)
      const packedBinaryVersion = execFileSync(packedBinaryPath, ["--version"], {
        cwd: tempDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: CLI_COMMAND_TIMEOUT_MS,
      }).trim()
      expect(packedBinaryVersion).toMatch(
        // eslint-disable-next-line security/detect-non-literal-regexp -- packed package version comes from local package.json
        new RegExp(`^${packedPackageJson.version}(?:-[0-9a-f]{7,})?$`, "v")
      )

      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        consumerScriptPath,
        `
import { resolveEnvironment } from "paratix"
import { file, package as pkg, podman, service, swap, timer } from "paratix/modules"
import { podman as rootPodman, swap as rootSwap, timer as rootTimer } from "paratix"

if (typeof resolveEnvironment !== "function") {
  throw new Error("paratix did not export resolveEnvironment")
}
if (typeof file?.directory !== "function") {
  throw new Error("paratix/modules did not export file.directory")
}
if (typeof pkg?.installed !== "function") {
  throw new Error("paratix/modules did not export package.installed")
}
if (typeof service?.enabled !== "function") {
  throw new Error("paratix/modules did not export service.enabled")
}
if (rootSwap !== swap || typeof rootSwap?.file !== "function") {
  throw new Error("paratix did not re-export swap from paratix/modules")
}
if (rootTimer !== timer || typeof rootTimer?.scheduled !== "function") {
  throw new Error("paratix did not re-export timer from paratix/modules")
}

if (rootPodman !== podman) throw new Error("Podman entrypoints differ")
let helperShipped = false
const fakeSsh = { async exec(command) {
  helperShipped = command.includes("os.replace") && command.includes("--pull=never") && command.includes("docker.io/library/python@sha256:")
  return { code: 81, stdout: "", stderr: "" }
} }
await podman.login({ registry: "localhost", username: "u", passwordEnv: "TOKEN" }).check(fakeSsh, { TOKEN: "synthetic-token" })
if (!helperShipped) throw new Error("Podman file helper was not shipped")

const resolved = await resolveEnvironment({ async SECRET() { return "resolved-secret" } }, "SECRET")
if (resolved !== "resolved-secret") {
  throw new Error("resolveEnvironment did not resolve lazy consumer values")
}

const modules = [
  file.directory("/tmp/paratix-consumer-test"),
  pkg.installed("curl"),
  service.enabled("ssh"),
]
for (const module of modules) {
  if (typeof module.name !== "string" || typeof module.check !== "function" || typeof module.apply !== "function") {
    throw new Error("module export did not create a valid runtime module")
  }
}

console.log("consumer imports ok")
`
      )

      const output = execFileSync(process.execPath, [consumerScriptPath], {
        cwd: tempDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: CLI_COMMAND_TIMEOUT_MS,
      }).trim()

      expect(output).toBe("consumer imports ok")
    } finally {
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })

  it("type-checks public declarations in an isolated NodeNext consumer without NodeJS globals", () => {
    const tempDirectory = mkdtempSync(join(tmpdir(), "paratix-consumer-types-dist-"))
    const nodeModulesDirectory = join(tempDirectory, "node_modules")
    const emptyTypeRootsDirectory = join(tempDirectory, "empty-types")
    const consumerSourcePath = join(tempDirectory, "consumer.ts")

    try {
      mkdirSync(nodeModulesDirectory)
      mkdirSync(emptyTypeRootsDirectory)
      symlinkSync(packedPackageRootDirectory, join(nodeModulesDirectory, "paratix"))
      expect(realpathSync(join(nodeModulesDirectory, "paratix"))).toBe(
        realpathSync(packedPackageRootDirectory)
      )

      writeFileSync(join(tempDirectory, "package.json"), '{ "type": "module" }\n')
      writeFileSync(
        join(tempDirectory, "tsconfig.json"),
        `${JSON.stringify(
          {
            compilerOptions: {
              module: "NodeNext",
              moduleResolution: "NodeNext",
              noEmit: true,
              skipLibCheck: false,
              strict: true,
              target: "ES2022",
              typeRoots: ["./empty-types"],
              types: [],
            },
            include: ["consumer.ts"],
          },
          null,
          2
        )}\n`
      )
      writeFileSync(
        consumerSourcePath,
        `
import {
  assertValidModuleMetaEntries,
  assertValidModuleMetaEntry,
  diffEnvironmentToMetaEntries,
  environmentMeta,
  environmentToMetaEntries,
  failedCommandWithDiagnostic,
  isBooleanEnvironmentMetaEntry,
  isEnvironmentMetaEntry,
  isFirstRun,
  isLazyEnvironmentMetaEntry,
  isNumberEnvironmentMetaEntry,
  isSshdPortMetaEntry,
  isStringEnvironmentMetaEntry,
  isSystemHostMetaEntry,
  isSystemRebootMetaEntry,
  mergeEnvironmentFromMeta,
  meta,
  recipe,
  podman as rootPodman,
  server,
  sshdPortMeta,
  systemHostMeta,
  systemRebootMeta,
  type Environment,
  type EnvironmentMetaEntry,
  type EnvironmentValue,
  type ExecOptions,
  type ExecResult,
  type MetaEnvironmentValue,
  type Module,
  type ModuleMetaEntry,
  type ModuleResult,
  type ServerDefinition,
  type ShutdownSignal,
  type SshConfig,
  type SshConnection,
  type SshdPortMetaEntry,
  type SystemHostMetaEntry,
  type SystemRebootMetaEntry,
  type UnifiedDiffOptions,
} from "paratix"
import {
  apt,
  archive,
  buildKeyValueDiff,
  buildUnifiedDiff,
  command,
  compose,
  cron,
  download,
  file,
  git,
  group,
  hostname,
  mount,
  net,
  op,
  package as pkg,
  podman,
  quadlet,
  releaseUpgrade,
  restartSystemdUnit,
  rsync,
  script,
  service,
  ssh,
  sshd,
  swap,
  sysctl,
  system,
  systemd,
  timer,
  ufw,
  user,
  type PackageSpec,
  type UnifiedDiffOptions as ModulesUnifiedDiffOptions,
  type UpgradeOptions,
} from "paratix/modules"

const failedCommandWithDiagnosticSignature: (parameters: {
  diagnostic: null | string
  message: string
  result: ExecResult
  secrets?: string[]
}) => ModuleResult = failedCommandWithDiagnostic
const buildUnifiedDiffSignature: (
  current: string,
  desired: string,
  options?: UnifiedDiffOptions
) => string = buildUnifiedDiff
const buildKeyValueDiffSignature: (
  key: string,
  currentValue: null | string,
  desiredValue: string
) => string = buildKeyValueDiff
const restartSystemdUnitSignature: (parameters: {
  failureMessage: string
  secrets?: string[]
  ssh: SshConnection
  unit: string
}) => Promise<ModuleResult | null> = restartSystemdUnit

const rootDiffOptions: UnifiedDiffOptions = {
  contextLines: 2,
  currentLabel: "current",
  desiredLabel: "desired",
}
const modulesDiffOptions: ModulesUnifiedDiffOptions = rootDiffOptions
const roundTrippedDiffOptions: UnifiedDiffOptions = modulesDiffOptions
void [
  failedCommandWithDiagnosticSignature,
  buildUnifiedDiffSignature,
  buildKeyValueDiffSignature,
  restartSystemdUnitSignature,
  roundTrippedDiffOptions,
]

type IsExact<Left, Right> =
  (<Value>() => Value extends Left ? 1 : 2) extends
  (<Value>() => Value extends Right ? 1 : 2)
    ? (<Value>() => Value extends Right ? 1 : 2) extends
        (<Value>() => Value extends Left ? 1 : 2)
      ? true
      : false
    : false
type Expect<Condition extends true> = Condition

type PublicTypeContract = {
  environment: Environment
  environmentMetaEntry: EnvironmentMetaEntry
  environmentValue: EnvironmentValue
  execOptions: ExecOptions
  execResult: ExecResult
  metaEnvironmentValue: MetaEnvironmentValue
  module: Module
  moduleMetaEntry: ModuleMetaEntry
  moduleResult: ModuleResult
  serverDefinition: ServerDefinition
  shutdownSignal: ShutdownSignal
  sshConfig: SshConfig
  sshConnection: SshConnection
  sshdPortMetaEntry: SshdPortMetaEntry
  systemHostMetaEntry: SystemHostMetaEntry
  systemRebootMetaEntry: SystemRebootMetaEntry
}

type ExpectedConnectionInfo = {
  agentSocket?: string
  authMethod?: "agent" | "password" | "privateKey"
  certificatePath?: string
  configuredPorts: number[]
  host: string
  hostVerificationEvidence?: (
    { authorityPublicKey: string; kind: "certificate" } | { kind: "key" }
  ) & {
    explicitPins: boolean
    host: string
    port: number
    publicKey: string
    revocations: string[]
  }
  port: number
  privateKeyPath?: string
  user: string
  verifiedHostPublicKey?: string
}

type AddPortContract = Expect<IsExact<SshConnection["addPort"], (port: number) => boolean>>
type ReconnectContract = Expect<
  IsExact<
    SshConnection["reconnect"],
    (options?: { defaultTimeout?: number }) => Promise<void>
  >
>
type RemovePortContract = Expect<IsExact<SshConnection["removePort"], (port: number) => void>>
type ConnectionInfoContract = Expect<
  IsExact<ReturnType<SshConnection["getConnectionInfo"]>, ExpectedConnectionInfo>
>

declare const publicTypes: PublicTypeContract
declare const sshContracts: [
  AddPortContract,
  ConnectionInfoContract,
  ReconnectContract,
  RemovePortContract,
]
void publicTypes
void sshContracts

const packageSpec: PackageSpec = { name: "curl", version: "8.0.0" }
const upgradeOptions: UpgradeOptions = { timeout: 30_000 }
void packageSpec
void upgradeOptions

const builtInModules = [
  apt,
  archive,
  command,
  compose,
  cron,
  download,
  file,
  git,
  group,
  hostname,
  mount,
  net,
  op,
  pkg,
  quadlet,
  releaseUpgrade,
  rsync,
  script,
  service,
  ssh,
  sshd,
  swap,
  sysctl,
  system,
  systemd,
  timer,
  ufw,
  user,
] as const
void builtInModules

const publicMetaApi = [
  assertValidModuleMetaEntries,
  assertValidModuleMetaEntry,
  diffEnvironmentToMetaEntries,
  environmentMeta,
  environmentToMetaEntries,
  isBooleanEnvironmentMetaEntry,
  isEnvironmentMetaEntry,
  isLazyEnvironmentMetaEntry,
  isNumberEnvironmentMetaEntry,
  isSshdPortMetaEntry,
  isStringEnvironmentMetaEntry,
  isSystemHostMetaEntry,
  isSystemRebootMetaEntry,
  mergeEnvironmentFromMeta,
  meta,
  sshdPortMeta,
  systemHostMeta,
  systemRebootMeta,
] as const
const firstRunFlag: boolean = isFirstRun()
void publicMetaApi
void firstRunFlag

const moduleWithOptions: Module = {
  name: "typed public module",
  async check() {
    return "ok"
  },
  async apply(_ssh, _environment, options) {
    const signal: ShutdownSignal | null = options?.shutdownSignal?.() ?? null
    return { status: signal === "SIGTERM" ? "skipped" : "ok" }
  },
}

const logins: Module[] = [
  rootPodman.login({ registry: "localhost", username: "u", passwordFile: "/private/pat" }),
  podman.login({ registry: "localhost", usernameEnv: "USER", passwordEnv: "TOKEN" }),
  podman.login({ registry: "localhost", username: "u", passwordEnv: "TOKEN", helperImage: "mirror.example/python@sha256:" + "a".repeat(64) }),
  podman.login({ registry: "localhost", usernameEnv: "USER", passwordFile: "/root/token/pat", passwordFileLocation: "target" }),
  rootPodman.logout("localhost"),
  podman.logout("localhost", { authFile: "/root/auth/auth.json" }),
]
// @ts-expect-error Both username sources are forbidden.
podman.login({ registry: "localhost", username: "u", usernameEnv: "USER", passwordEnv: "TOKEN" })
// @ts-expect-error Both token sources are forbidden.
podman.login({ registry: "localhost", username: "u", passwordEnv: "TOKEN", passwordFile: "/private/pat" })
// @ts-expect-error File location is forbidden for environment tokens.
podman.login({ registry: "localhost", username: "u", passwordEnv: "TOKEN", passwordFileLocation: "target" })
// @ts-expect-error A token source is required.
podman.login({ registry: "localhost", username: "u" })
server({ name: "typed podman", host: "localhost", ssh: { user: "root", ports: [22] }, run: logins })
const grouped = recipe("typed public recipe", [moduleWithOptions])
void grouped
`
      )

      execFileSync(resolve(packageRootDirectory, "../../node_modules/.bin/tsc"), ["-p", "."], {
        cwd: tempDirectory,
        encoding: "utf8",
        killSignal: "SIGTERM",
        maxBuffer: CLI_COMMAND_MAX_BUFFER,
        timeout: PACKAGE_COMMAND_TIMEOUT_MS,
      })
    } finally {
      rmSync(tempDirectory, { force: true, recursive: true })
    }
  })
})

function linkRuntimeDependencies(tempDirectory: string): void {
  const packageJson = JSON.parse(
    readFileSync(join(packageRootDirectory, "package.json"), "utf8")
  ) as {
    dependencies: Record<string, string>
  }

  for (const dependencyName of Object.keys(packageJson.dependencies)) {
    const dependencyRootDirectory = join(packageRootDirectory, "node_modules", dependencyName)
    const dependencyLink = join(tempDirectory, "node_modules", dependencyName)
    mkdirSync(dirname(dependencyLink), { recursive: true })
    symlinkSync(dependencyRootDirectory, dependencyLink)
  }
}
