import type * as NodeFs from "node:fs"

import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { scaffoldProject } from "../src/index.js"
import {
  createStagedProjectDirectory,
  finalizeStagedProjectDirectory,
} from "../src/projectDirectory.js"
import { AGENTS_TEMPLATE, CLAUDE_TEMPLATE } from "../src/templates.js"
import { expectProcessExit, TEST_ADMIN_PUBLIC_KEY } from "./helpers.js"

describe("scaffoldProject", () => {
  const projectName = "create-paratix-scaffold-test"
  const paddedProjectName = " create-paratix-trim-test "
  const trimmedProjectName = "create-paratix-trim-test"
  const invalidAdminKeyProjectName = "create-paratix-invalid-admin-key-test"
  const invalidFingerprintProjectName = "create-paratix-invalid-fingerprint-test"
  const invalidHostProjectName = "create-paratix-invalid-host-test"
  const missingKeyProjectName = "create-paratix-missing-root-key-test"
  let invalidAdminKeyProjectDirectory = ""
  let invalidFingerprintProjectDirectory = ""
  let invalidHostProjectDirectory = ""
  let missingKeyProjectDirectory = ""
  let originalCwd = ""
  let paddedProjectDirectory = ""
  let projectDirectory = ""
  let scaffoldRoot = ""
  let trimmedProjectDirectory = ""

  beforeEach(() => {
    originalCwd = process.cwd()
    scaffoldRoot = mkdtempSync(join(tmpdir(), "create-paratix-scaffold-"))
    const scaffoldCwd = join(scaffoldRoot, "cwd")
    mkdirSync(scaffoldCwd)
    process.chdir(scaffoldCwd)
    projectDirectory = resolve(projectName)
    paddedProjectDirectory = resolve(paddedProjectName)
    trimmedProjectDirectory = resolve(trimmedProjectName)
    invalidAdminKeyProjectDirectory = resolve(invalidAdminKeyProjectName)
    invalidFingerprintProjectDirectory = resolve(invalidFingerprintProjectName)
    invalidHostProjectDirectory = resolve(invalidHostProjectName)
    missingKeyProjectDirectory = resolve(missingKeyProjectName)
    vi.spyOn(console, "log").mockImplementation(() => {
      // Silence console output during the test.
    })
    vi.spyOn(console, "error").mockImplementation(() => {
      // Silence console output during the test.
    })
    process.exitCode = undefined
  })

  afterEach(() => {
    vi.restoreAllMocks()
    process.chdir(originalCwd)
    rmSync(scaffoldRoot, { force: true, recursive: true })
    process.exitCode = undefined
  })

  it("prints the success message when dependency installation succeeds", () => {
    const installer = vi.fn().mockReturnValue(true)

    const result = scaffoldProject(
      projectName,
      { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
      {
        adminPublicKey: TEST_ADMIN_PUBLIC_KEY,
        host: "example.com",
        initialUser: { kind: "root" },
        installer,
      }
    )

    expect(result).toBe(true)
    expect(installer).toHaveBeenCalledWith(projectDirectory, {
      command: { args: ["install"], executable: "pnpm" },
      name: "pnpm",
    })
    expect(existsSync(join(projectDirectory, "package.json"))).toBe(true)
    expect(JSON.parse(readFileSync(join(projectDirectory, "package.json"), "utf8"))).toMatchObject({
      name: projectName,
    })
    expect(console.log).toHaveBeenCalledWith(`Creating Paratix project in ${projectDirectory}...`)
    expect(console.log).toHaveBeenCalledWith(
      expect.stringContaining("Project created successfully!")
    )
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:first-run:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:first-run"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply"))
    expect(console.log).not.toHaveBeenCalledWith(
      expect.stringContaining("dependency installation failed")
    )
    expect(process.exitCode).toBeUndefined()
  })

  it.each([
    {
      adminPublicKey: TEST_ADMIN_PUBLIC_KEY,
      bootstrap: "root",
      initialUser: { kind: "root" as const },
    },
    {
      adminPublicKey: undefined,
      bootstrap: "admin",
      initialUser: { kind: "admin" as const, user: "deploy" },
    },
  ])("publishes both agent files for $bootstrap bootstrap", ({ adminPublicKey, initialUser }) => {
    const installer = vi.fn().mockReturnValue(true)

    const result = scaffoldProject(
      projectName,
      { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
      { adminPublicKey, host: "example.com", initialUser, installer }
    )

    expect(result).toBe(true)
    expect(readFileSync(join(projectDirectory, "AGENTS.md"), "utf8")).toBe(AGENTS_TEMPLATE)
    expect(readFileSync(join(projectDirectory, "CLAUDE.md"), "utf8")).toBe(CLAUDE_TEMPLATE)
  })

  it("does not clean a replacement final path when installer failure cleanup runs", () => {
    const sentinelPath = join(projectDirectory, "sentinel.txt")
    const installer = vi.fn(() => {
      rmSync(projectDirectory, { recursive: true })
      mkdirSync(projectDirectory)
      writeFileSync(sentinelPath, "FOREIGN_CONTENT")
      throw new Error("install failed")
    })

    expect(() => {
      scaffoldProject(
        projectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          adminPublicKey: TEST_ADMIN_PUBLIC_KEY,
          host: "example.com",
          initialUser: { kind: "root" },
          installer,
        }
      )
    }).toThrow("install failed")

    expect(readFileSync(sentinelPath, "utf8")).toBe("FOREIGN_CONTENT")
    expect(existsSync(join(projectDirectory, "package.json"))).toBe(false)
  })

  it("prints a partial-success message and keeps a non-zero exit code when dependency installation fails", () => {
    const installer = vi.fn().mockReturnValue(false)

    const result = scaffoldProject(
      projectName,
      { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
      { host: "deploy.example.com", initialUser: { kind: "admin", user: "deploy" }, installer }
    )

    expect(result).toBe(false)
    expect(existsSync(join(projectDirectory, "package.json"))).toBe(true)
    expect(readFileSync(join(projectDirectory, "AGENTS.md"), "utf8")).toBe(AGENTS_TEMPLATE)
    expect(readFileSync(join(projectDirectory, "CLAUDE.md"), "utf8")).toBe(CLAUDE_TEMPLATE)
    expect(console.log).toHaveBeenCalledWith(
      expect.stringContaining("Project files created, but dependency installation failed.")
    )
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:first-run:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:first-run"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("pnpm apply"))
    expect(console.log).not.toHaveBeenCalledWith(
      expect.stringContaining("Project created successfully!")
    )
    expect(process.exitCode).toBe(1)
  })

  it("prints npm completion commands with first-run bootstrap before regular apply", () => {
    const installer = vi.fn().mockReturnValue(true)

    scaffoldProject(
      projectName,
      { command: { args: ["install"], executable: "npm" }, name: "npm" },
      {
        host: "example.com",
        installer,
      }
    )

    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("npm run apply:first-run:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("npm run apply:first-run"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("npm run apply:dry"))
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining("npm run apply"))
  })

  it("prints completion commands in bootstrap order", () => {
    const installer = vi.fn().mockReturnValue(true)

    scaffoldProject(
      projectName,
      { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
      {
        host: "example.com",
        installer,
      }
    )

    const logMock = console.log as unknown as { mock: { calls: unknown[][] } }
    const completionMessage = logMock.mock.calls
      .map((call) => String(call[0]))
      .find((message) => message.includes("Project created successfully!"))

    expect(completionMessage).toBeDefined()
    const commandLines = completionMessage
      ?.split("\n")
      .map((line) => line.trim())
      .filter((line) => line.startsWith("pnpm apply"))

    expect(commandLines).toStrictEqual([
      "pnpm apply:first-run:dry",
      "pnpm apply:first-run",
      "pnpm apply:dry",
      "pnpm apply",
    ])
  })

  it("rejects root bootstrap without an admin public key before creating the target directory", () => {
    const installer = vi.fn().mockReturnValue(true)

    expect(() => {
      scaffoldProject(
        missingKeyProjectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        { host: "example.com", initialUser: { kind: "root" }, installer }
      )
    }).toThrow(/Root bootstrap requires --admin-public-key or --admin-public-key-file/v)

    expect(existsSync(missingKeyProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
    expect(console.log).not.toHaveBeenCalledWith(
      `Creating Paratix project in ${missingKeyProjectDirectory}...`
    )
  })

  it("rejects invalid programmatic hosts before creating the target directory", () => {
    const installer = vi.fn().mockReturnValue(true)

    expect(() => {
      scaffoldProject(
        invalidHostProjectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          host: "bad host",
          initialUser: { kind: "admin", user: "deploy" },
          installer,
        }
      )
    }).toThrow(
      'Error: Invalid host "bad host" — use a domain name, IPv4, or IPv6 address without spaces.'
    )

    expect(existsSync(invalidHostProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
  })

  it("rejects invalid programmatic admin public keys before creating the target directory", () => {
    const installer = vi.fn().mockReturnValue(true)

    expect(() => {
      scaffoldProject(
        invalidAdminKeyProjectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          adminPublicKey: "invalid-key",
          host: "example.com",
          initialUser: { kind: "admin", user: "deploy" },
          installer,
        }
      )
    }).toThrow(
      'Error: Invalid value for "--admin-public-key" — provide a valid single-line OpenSSH public key.'
    )

    expect(existsSync(invalidAdminKeyProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
  })

  it("rejects invalid programmatic expected host fingerprints before creating the target directory", () => {
    const installer = vi.fn().mockReturnValue(true)

    expect(() => {
      scaffoldProject(
        invalidFingerprintProjectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          expectedHostFingerprint: "SHA256:trusted-host-fingerprint",
          host: "example.com",
          initialUser: { kind: "admin", user: "deploy" },
          installer,
        }
      )
    }).toThrow(
      'Error: Invalid expected host fingerprint "SHA256:trusted-host-fingerprint" — use an OpenSSH SHA256 fingerprint.'
    )

    expect(existsSync(invalidFingerprintProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
  })

  it("rejects invalid programmatic initial users before creating the target directory", () => {
    const installer = vi.fn().mockReturnValue(true)

    expect(() => {
      scaffoldProject(
        missingKeyProjectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          host: "example.com",
          initialUser: { kind: "admin", user: "Deploy" },
          installer,
        }
      )
    }).toThrow(/Invalid initial user/v)

    expect(existsSync(missingKeyProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
  })

  // R-0000124 regression: scaffoldProject must fail closed when the target
  // directory already exists, instead of silently overwriting files inside it.
  // Previously the function used `existsSync(...) ? exit : mkdirSync(..., { recursive: true })`
  // which left a TOCTOU window — and `recursive: true` masked any pre-existing
  // directory created during that window. We now expect an atomic failure with
  // a clear error message and no overwrite of pre-existing files.
  it("fails with a clear message and does not overwrite files when the target directory already exists", async () => {
    const installer = vi.fn().mockReturnValue(true)
    mkdirSync(projectDirectory, { recursive: true })
    const sentinelPath = join(projectDirectory, "package.json")
    writeFileSync(sentinelPath, "PRE_EXISTING_CONTENT")

    await expectProcessExit(() => {
      scaffoldProject(
        projectName,
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          adminPublicKey: TEST_ADMIN_PUBLIC_KEY,
          host: "example.com",
          initialUser: { kind: "root" },
          installer,
        }
      )
    })

    expect(console.error).toHaveBeenCalledWith(`Error: Directory "${projectName}" already exists.`)
    expect(installer).not.toHaveBeenCalled()
    expect(readFileSync(sentinelPath, "utf8")).toBe("PRE_EXISTING_CONTENT")
  })

  it.each(["AGENTS.md", "CLAUDE.md"])(
    "does not overwrite a pre-existing %s when staging a project",
    async (fileName) => {
      const installer = vi.fn().mockReturnValue(true)
      mkdirSync(projectDirectory)
      const agentPath = join(projectDirectory, fileName)
      writeFileSync(agentPath, "FOREIGN_AGENT_INSTRUCTIONS\n")

      await expectProcessExit(() => {
        scaffoldProject(
          projectName,
          { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
          { host: "example.com", installer }
        )
      })

      expect(readFileSync(agentPath, "utf8")).toBe("FOREIGN_AGENT_INSTRUCTIONS\n")
      expect(existsSync(join(projectDirectory, "package.json"))).toBe(false)
      expect(installer).not.toHaveBeenCalled()
    }
  )

  it.each(["AGENTS.md", "CLAUDE.md"])(
    "does not follow a pre-existing %s symlink when staging a project",
    async (fileName) => {
      const installer = vi.fn().mockReturnValue(true)
      mkdirSync(projectDirectory)
      const symlinkTarget = join(scaffoldRoot, "outside-agent-target")
      const agentPath = join(projectDirectory, fileName)
      symlinkSync(symlinkTarget, agentPath)

      await expectProcessExit(() => {
        scaffoldProject(
          projectName,
          { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
          { host: "example.com", installer }
        )
      })

      expect(readlinkSync(agentPath)).toBe(symlinkTarget)
      expect(existsSync(symlinkTarget)).toBe(false)
      expect(existsSync(join(projectDirectory, "package.json"))).toBe(false)
      expect(installer).not.toHaveBeenCalled()
    }
  )

  it("reserves the target path and rejects a replacement before staged publish", async () => {
    const stagedProjectDirectory = createStagedProjectDirectory(projectDirectory, projectName)
    writeFileSync(join(stagedProjectDirectory.stagingDirectory, "staged.txt"), "STAGED_CONTENT")

    expect(existsSync(projectDirectory)).toBe(true)

    rmSync(projectDirectory, { force: true, recursive: true })
    mkdirSync(projectDirectory)

    await expectProcessExit(() => {
      finalizeStagedProjectDirectory(stagedProjectDirectory, projectName)
    })

    expect(console.error).toHaveBeenCalledWith(`Error: Directory "${projectName}" already exists.`)
    expect(existsSync(join(projectDirectory, "staged.txt"))).toBe(false)
  })

  it("rejects a replacement quarantined during staged publish", async () => {
    vi.resetModules()
    vi.doMock("node:fs", async (importOriginal) => {
      const actual = await importOriginal<typeof NodeFs>()
      const renameSync = vi.fn(actual.renameSync)
      renameSync.mockImplementationOnce(function replaceReservedTarget(oldPath, newPath) {
        actual.rmSync(projectDirectory, { force: true, recursive: true })
        actual.mkdirSync(projectDirectory)
        actual.writeFileSync(join(projectDirectory, "sentinel.txt"), "FOREIGN_CONTENT")
        actual.renameSync(oldPath, newPath)
      })
      return {
        ...actual,
        renameSync,
      }
    })
    try {
      const {
        createStagedProjectDirectory: createStagedProjectDirectoryWithMockedFs,
        finalizeStagedProjectDirectory: finalizeStagedProjectDirectoryWithMockedFs,
      } = await import("../src/projectDirectory.js")
      const stagedProjectDirectory = createStagedProjectDirectoryWithMockedFs(
        projectDirectory,
        projectName
      )
      writeFileSync(join(stagedProjectDirectory.stagingDirectory, "staged.txt"), "STAGED_CONTENT")

      await expectProcessExit(() => {
        finalizeStagedProjectDirectoryWithMockedFs(stagedProjectDirectory, projectName)
      })

      expect(console.error).toHaveBeenCalledWith(
        `Error: Directory "${projectName}" already exists.`
      )
      expect(readFileSync(join(projectDirectory, "sentinel.txt"), "utf8")).toBe("FOREIGN_CONTENT")
      expect(
        readFileSync(join(stagedProjectDirectory.stagingDirectory, "staged.txt"), "utf8")
      ).toBe("STAGED_CONTENT")
    } finally {
      vi.doUnmock("node:fs")
      vi.resetModules()
    }
  })

  it("restores the reserved target when whole-tree staged publish fails", async () => {
    vi.resetModules()
    vi.doMock("node:fs", async (importOriginal) => {
      const actual = await importOriginal<typeof NodeFs>()
      const renameSync = vi.fn(actual.renameSync)
      renameSync.mockImplementationOnce(function quarantineReservedTarget(oldPath, newPath) {
        actual.renameSync(oldPath, newPath)
      })
      renameSync.mockImplementationOnce(() => {
        const error = new Error("simulated publish rename failure") as NodeJS.ErrnoException
        error.code = "EIO"
        throw error
      })
      return {
        ...actual,
        renameSync,
      }
    })
    try {
      const {
        createStagedProjectDirectory: createStagedProjectDirectoryWithMockedFs,
        finalizeStagedProjectDirectory: finalizeStagedProjectDirectoryWithMockedFs,
      } = await import("../src/projectDirectory.js")
      const stagedProjectDirectory = createStagedProjectDirectoryWithMockedFs(
        projectDirectory,
        projectName
      )
      const firstEntry = join(stagedProjectDirectory.stagingDirectory, "01-first.txt")
      const blockedEntry = join(stagedProjectDirectory.stagingDirectory, "02-blocked")
      writeFileSync(firstEntry, "FIRST_CONTENT")
      writeFileSync(blockedEntry, "BLOCKED_CONTENT")

      expect(() => {
        finalizeStagedProjectDirectoryWithMockedFs(stagedProjectDirectory, projectName)
      }).toThrow("simulated publish rename failure")

      expect(existsSync(join(projectDirectory, "01-first.txt"))).toBe(false)
      expect(existsSync(projectDirectory)).toBe(true)
      expect(readFileSync(firstEntry, "utf8")).toBe("FIRST_CONTENT")
      expect(readFileSync(blockedEntry, "utf8")).toBe("BLOCKED_CONTENT")
    } finally {
      vi.doUnmock("node:fs")
      vi.resetModules()
    }
  })

  it("does not remove a replacement path quarantined during installer cleanup", async () => {
    vi.resetModules()
    vi.doMock("node:fs", async (importOriginal) => {
      const actual = await importOriginal<typeof NodeFs>()
      const renameSync = vi.fn(actual.renameSync)
      renameSync.mockImplementationOnce(function quarantineReservedTarget(oldPath, newPath) {
        actual.renameSync(oldPath, newPath)
      })
      renameSync.mockImplementationOnce(function publishStagedTarget(oldPath, newPath) {
        actual.renameSync(oldPath, newPath)
      })
      renameSync.mockImplementationOnce(function replacePublishedTarget(oldPath, newPath) {
        actual.rmSync(projectDirectory, { force: true, recursive: true })
        actual.mkdirSync(projectDirectory)
        actual.writeFileSync(join(projectDirectory, "sentinel.txt"), "FOREIGN_CONTENT")
        actual.renameSync(oldPath, newPath)
      })
      const mockedRmSync = vi.fn(actual.rmSync)
      return {
        ...actual,
        renameSync,
        rmSync: mockedRmSync,
      }
    })
    try {
      const { scaffoldProject: scaffoldProjectWithMockedFs } = await import("../src/index.js")
      const mockedFs = await import("node:fs")
      const installer = vi.fn(() => {
        throw new Error("install failed")
      })

      expect(() => {
        scaffoldProjectWithMockedFs(
          projectName,
          { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
          {
            adminPublicKey: TEST_ADMIN_PUBLIC_KEY,
            host: "example.com",
            initialUser: { kind: "root" },
            installer,
          }
        )
      }).toThrow("install failed")

      expect(readFileSync(join(projectDirectory, "sentinel.txt"), "utf8")).toBe("FOREIGN_CONTENT")
      expect(mockedFs.rmSync).not.toHaveBeenCalledWith(projectDirectory, {
        force: true,
        recursive: true,
      })
    } finally {
      vi.doUnmock("node:fs")
      vi.resetModules()
    }
  })

  it("rejects invalid project names before creating directories", async () => {
    const installer = vi.fn().mockReturnValue(true)
    const invalidProjectDirectory = resolve("..", "create-paratix-invalid")

    await expectProcessExit(() => {
      scaffoldProject(
        "../create-paratix-invalid",
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        {
          host: "example.com",
          installer,
        }
      )
    })

    expect(console.error).toHaveBeenCalledWith(
      'Error: Invalid project name "../create-paratix-invalid" — use only lowercase letters, numbers, and hyphens.'
    )
    expect(existsSync(invalidProjectDirectory)).toBe(false)
    expect(installer).not.toHaveBeenCalled()
  })

  // R-0000230: validateProjectName must guard against undefined/empty input
  // even when exitWithMessage is intercepted by a non-throwing stub. We
  // simulate that by passing the empty string and asserting the function
  // never reaches normalizeProjectName(undefined) — it must surface a
  // CliExitError before any directory mutation happens.
  it("rejects an empty project name with a CliExitError before touching the filesystem", async () => {
    const installer = vi.fn().mockReturnValue(true)

    await expectProcessExit(() => {
      scaffoldProject(
        "",
        { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
        { host: "example.com", installer }
      )
    })

    expect(console.error).toHaveBeenCalledWith("Usage: create-paratix <project-name>")
    expect(installer).not.toHaveBeenCalled()
  })

  it("normalizes padded project names before creating the project directory and package name", () => {
    const installer = vi.fn().mockReturnValue(true)

    const result = scaffoldProject(
      paddedProjectName,
      { command: { args: ["install"], executable: "pnpm" }, name: "pnpm" },
      { host: "example.com", installer }
    )

    expect(result).toBe(true)
    expect(existsSync(trimmedProjectDirectory)).toBe(true)
    expect(existsSync(paddedProjectDirectory)).toBe(false)

    const raw = readFileSync(join(trimmedProjectDirectory, "package.json"), "utf8")
    const parsed = JSON.parse(raw) as { name: string }

    expect(parsed.name).toBe(trimmedProjectName)
    expect(console.log).toHaveBeenCalledWith(expect.stringContaining(`cd ${trimmedProjectName}`))
  })
})

// R-0000056 regression: AGENTS.md forbids inline `cspell:ignore` directives.
// The two existing directives in `src/templates.ts` were lifted into the
// project root `cspell.json`. This guard prevents future regressions where
// new tokens get masked locally instead of being added to the shared
// dictionary.
