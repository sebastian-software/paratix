import { inspect } from "node:util"

import type { SecretRequest } from "./secretResolution.js"

import { resolveCachedSecret } from "../secretPrewarm.js"
import { registerRunScopedSecret, withRunScopedSecrets } from "../secretSink.js"

const brand: unique symbol = Symbol("SecretHandle")

/** An opaque provider-bound reference; only its originating registry can resolve it. */
export type SecretHandle = { readonly [brand]: true }

type Entry = { key: symbol; request: SecretRequest }

/**
 * Process-wide handle registry.
 *
 * paratix ships this module in two bundles: the library (`dist/index.js`,
 * where the playbook calls `secret.provider(…).deferred(…)`) and the CLI
 * (`dist/cli.js`, whose runner validates and resolves `SshConfig.passphrase`).
 * A module-local `WeakMap` would make every handle created by the library
 * unknown to the runner. A `Symbol.for`-keyed slot on `globalThis` collapses
 * every copy onto one registry, mirroring `secretSink.ts` and
 * `secretPrewarm.ts`.
 *
 * Version-1 contract: `handles` maps each frozen handle object to
 * `{ key: symbol, request: SecretRequest }`, where the resolver only reads
 * `request.early?.load()` and `request.resolve?.()`. Changing that shape must
 * raise `version`, so that mismatched copies fail closed.
 *
 * Only identity-registered objects count as handles: copies, JSON
 * reconstructions and foreign objects stay unknown. Any in-process code can
 * read the slot; this is accepted under the same-process trust that already
 * lets playbooks read every secret they use.
 */
type DeferredSecretRegistry = {
  readonly handles: WeakMap<object, Entry>
  readonly version: 1
}

const DEFERRED_SECRET_REGISTRY_KEY_NAME = "paratix.deferredSecret.registry"
const DEFERRED_SECRET_REGISTRY_KEY = Symbol.for(DEFERRED_SECRET_REGISTRY_KEY_NAME)

function isDeferredSecretRegistry(value: unknown): value is DeferredSecretRegistry {
  if (typeof value !== "object" || value === null) return false
  return Reflect.get(value, "version") === 1 && Reflect.get(value, "handles") instanceof WeakMap
}

function getSharedDeferredSecretRegistry(): DeferredSecretRegistry {
  const registry = globalThis as Record<symbol, unknown>
  const existing = registry[DEFERRED_SECRET_REGISTRY_KEY]
  if (existing === undefined) {
    const created: DeferredSecretRegistry = { handles: new WeakMap(), version: 1 }
    registry[DEFERRED_SECRET_REGISTRY_KEY] = created
    return created
  }
  if (isDeferredSecretRegistry(existing)) return existing
  throw new Error(
    `globalThis[Symbol.for("${DEFERRED_SECRET_REGISTRY_KEY_NAME}")] holds a value that is not a ` +
      "version-1 paratix deferred secret registry; another, incompatible paratix copy or version " +
      "is loaded in this process. Make sure the CLI and the playbook resolve the same paratix " +
      "installation."
  )
}

const handles = getSharedDeferredSecretRegistry().handles

/** Generic failure; provider and consumer details never escape. */
const DEFERRED_SECRET_FAILURE = "Deferred secret resolution or use failed"

/**
 * Creates no provider work and stores no decrypted values or promises.
 * @internal
 * @param request - Provider-bound request retained without resolving it.
 * @param key - Run-cache identity shared by this provider binding.
 * @returns A nominal, immutable secret handle.
 */
export function createSecretHandle(request: SecretRequest, key: symbol): SecretHandle {
  const handle = Object.freeze({
    [brand]: true as const,
    [inspect.custom]: () => "SecretHandle [redacted]",
    // eslint-disable-next-line @typescript-eslint/naming-convention -- standard JSON serialization hook
    toJSON(): never {
      throw new TypeError("SecretHandle cannot be serialized")
    },
    toString: () => "SecretHandle [redacted]",
  })
  handles.set(handle, { key, request })
  return handle
}

/**
 * Report whether `value` is an original, registered handle.
 * @internal
 * @param value - Value whose registry membership is checked.
 * @returns `true` only for handles created by `deferred()` in this process.
 */
export function isSecretHandle(value: unknown): value is SecretHandle {
  return typeof value === "object" && value !== null && handles.has(value)
}

/**
 * Reject copies, JSON reconstructions and values from foreign registries.
 * @internal
 * @param value - Value whose registry membership must be verified.
 */
export function assertSecretHandle(value: unknown): asserts value is SecretHandle {
  if (!isSecretHandle(value)) {
    throw new TypeError("A provider-bound SecretHandle is required")
  }
}

/**
 * Resolve a handle and pass its value to `consume`, only when the value is
 * actually needed; no environment/prewarm registration.
 *
 * The value is resolved through the run cache and registered for masking for
 * the rest of the enclosing run scope.
 * @internal
 * @param handle - The original provider-bound handle.
 * @param consume - Operation receiving the resolved secret.
 * @returns The consumer result, with provider failures translated at the boundary.
 */
export async function withDeferredSecret<T>(
  handle: SecretHandle,
  consume: (value: string) => Promise<T>
): Promise<T> {
  assertSecretHandle(handle)
  const entry = handles.get(handle)
  if (entry === undefined) throw new TypeError("Invalid SecretHandle")
  return withRunScopedSecrets(async () => {
    try {
      const value = await resolveCachedSecret(entry.key, async () => {
        const loaded = await entry.request.early?.load()
        const result = loaded ?? (await entry.request.resolve?.())
        // oxlint-disable-next-line unicorn/prefer-type-error -- internal sentinel for a missing resolver result, replaced by the generic failure below; not a caller type error
        if (typeof result !== "string") throw new Error("Missing secret resolver")
        registerRunScopedSecret(result)
        return result
      })
      registerRunScopedSecret(value)
      return await consume(value)
    } catch {
      // Provider exceptions can contain references, values, stdout and causes. None escape.
      throw new Error(DEFERRED_SECRET_FAILURE)
    }
  })
}

/**
 * Resolve a handle to its value through the run cache.
 *
 * The value stays registered for masking for the rest of the enclosing run
 * scope. Failures carry only the generic deferred-secret message.
 * @internal
 * @param handle - The original provider-bound handle.
 * @returns The resolved secret value.
 */
export async function resolveDeferredSecret(handle: SecretHandle): Promise<string> {
  return withDeferredSecret(handle, async (value) => {
    await Promise.resolve()
    return value
  })
}
