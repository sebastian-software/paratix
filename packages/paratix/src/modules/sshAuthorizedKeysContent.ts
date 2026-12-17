/**
 * Pure `authorized_keys` content analysis for `ssh.authorizedKeys`.
 *
 * Content is handled as a Latin-1 string so that every byte of the remote
 * file maps to exactly one character: lines the module does not own are
 * re-emitted byte-for-byte. A managed entry is identified by its key blob
 * (algorithm plus base64 key data), not by the exact line, so a change of the
 * options or the trailing comment replaces the existing line.
 */
import {
  advancePastAuthorizedKeyOptions,
  type AuthorizedKeyOptionEntry,
  parseAuthorizedKeyOptionEntries,
} from "./sshAuthorizedKeyOptions.js"
import { type AuthorizedKeyIdentity, isStrictBase64 } from "./sshPublicKeyValidation.js"

/** A classified `authorized_keys` line. `optionBlock` is `""` for option-free key lines. */
export type AuthorizedKeysLine =
  | { identity: AuthorizedKeyIdentity; kind: "key"; optionBlock: string }
  | { kind: "ignored" }
  | { kind: "unparseable" }

/**
 * The `sameOptionsAs` guard of a `present` target: the declared options must
 * equal the options of the existing line of another key (the old key during a
 * rotation) before any line is written.
 */
export type SameOptionsGuard = {
  /** Skip the comparison: the operator changes the options deliberately. */
  allowOptionChange: boolean
  /** The declared option block in its Latin-1 file form, `""` for none. */
  declaredOptionBlock: string
  /** Key type and blob of the comparison key. */
  identity: AuthorizedKeyIdentity
}

/** Why the `sameOptionsAs` guard refuses to write. Never carries option values. */
export type SameOptionsViolation =
  | { lineNumber: number; reason: "unreadable" }
  | { optionNames: string[]; reason: "mismatch" }
  | { reason: "variants"; variantCount: number }

/** Desired state of the managed entry. `line` is the Latin-1 form of the target line. */
export type AuthorizedKeysTarget = {
  identity: AuthorizedKeyIdentity
  line: string
  optionsProvided: boolean
  /** Optional `sameOptionsAs` guard; only for `present`. */
  sameOptions?: SameOptionsGuard
  state: "absent" | "present"
}

/** Outcome of analyzing the current content against the target. */
export type AuthorizedKeysContentPlan =
  | { content: string; kind: "rewrite" }
  | { kind: "conflict"; lineNumber: number }
  | { kind: "converged" }
  | { kind: "options-guard"; optionNames: string[] }
  | { kind: "same-options-guard"; violation: SameOptionsViolation }

/** The lines of one key blob, as `ssh.authorizedKeys` would match them. */
export type AuthorizedKeyEntries = {
  /** 1-based number of the first line that references the blob but cannot be matched safely. */
  conflictLineNumber: null | number
  /** Option blocks of the matching lines in file order; `""` for option-free lines. */
  optionBlocks: string[]
}

const LEADING_BLANKS_PATTERN = /^[ \t]+/v
const KEY_FIELDS_PATTERN = /^(?<keyType>[^ \t]+)[ \t]+(?<blob>[^ \t]+)/v
// Key type names of OpenSSH public keys and certificates (`ssh-ed25519`,
// `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`, `*-cert-v01@openssh.com`).
// A first token that does not look like a key type is read as an option block.
const KEY_TYPE_PATTERN = /^(?:ssh|ecdsa|sk|rsa-sha2)-[^\s"=,]+$/v
const ANY_WHITESPACE_PATTERN = /\s+/v
const SAFE_OPTION_NAME_PATTERN = /^[a-z0-9\-]+$/v
const UNRECOGNIZED_OPTION_SYNTAX = "(unrecognized option syntax)"
const CERT_AUTHORITY_OPTION = "cert-authority"

function readKeyFields(text: string): AuthorizedKeyIdentity | null {
  const groups = KEY_FIELDS_PATTERN.exec(text)?.groups
  if (groups === undefined) return null
  const { blob, keyType } = groups
  if (!KEY_TYPE_PATTERN.test(keyType) || !isStrictBase64(blob)) return null
  return { blob, keyType }
}

/**
 * Classify one line like sshd does: blank and `#` lines are ignored; a key
 * line is `<type> <base64> [comment]`, optionally preceded by an option block
 * that ends at the first space or tab outside double quotes.
 *
 * One trailing `\r` of a CRLF line is ignored; the caller keeps the original
 * line bytes for lines it does not replace.
 *
 * @param line - One line without its terminating `\n`.
 * @returns The classified line.
 */
export function parseAuthorizedKeysLine(line: string): AuthorizedKeysLine {
  // A CRLF line keeps one trailing `\r`, which sshd treats as a separator,
  // so `<type> <blob>\r` without a comment is still a valid key line.
  const withoutCarriageReturn = line.endsWith("\r") ? line.slice(0, -1) : line
  const text = withoutCarriageReturn.replace(LEADING_BLANKS_PATTERN, "")
  if (text.length === 0 || text.startsWith("#")) return { kind: "ignored" }
  const plainKey = readKeyFields(text)
  if (plainKey !== null) return { identity: plainKey, kind: "key", optionBlock: "" }
  const optionEnd = advancePastAuthorizedKeyOptions(text)
  if (optionEnd === null || optionEnd === 0) return { kind: "unparseable" }
  const key = readKeyFields(text.slice(optionEnd).replace(LEADING_BLANKS_PATTERN, ""))
  if (key === null) return { kind: "unparseable" }
  return { identity: key, kind: "key", optionBlock: text.slice(0, optionEnd) }
}

/**
 * Build the Latin-1 target line `<options> <key>`, or the key alone when the
 * option block is empty, so option-free lines stay byte-identical to the
 * lines earlier Paratix versions wrote.
 *
 * @param key - The public key string exactly as passed by the recipe.
 * @param optionBlock - The serialized option block.
 * @returns The target line as a Latin-1 string of its UTF-8 bytes.
 */
export function authorizedKeysTargetLine(key: string, optionBlock: string): string {
  const line = optionBlock.length === 0 ? key : `${optionBlock} ${key}`
  return Buffer.from(line, "utf8").toString("latin1")
}

/**
 * Collect the option names (never values) of an option block for diagnostics.
 *
 * @param optionBlock - A non-empty option block of an existing line.
 * @returns Lower-cased option names; malformed syntax is reported generically.
 */
function optionNamesOf(optionBlock: string): string[] {
  const entries = parseAuthorizedKeyOptionEntries(optionBlock)
  if (entries === null) return [UNRECOGNIZED_OPTION_SYNTAX]
  return entries.map(({ name }) => {
    const lowerName = name.toLowerCase()
    return SAFE_OPTION_NAME_PATTERN.test(lowerName) ? lowerName : UNRECOGNIZED_OPTION_SYNTAX
  })
}

/**
 * Whether an option block carries `cert-authority` (case-insensitive, like
 * sshd). Such a line trusts a certificate authority: sshd never uses it to
 * authorize the plain key and it does not shadow plain lines of that key, so
 * it is not an entry of the managed key.
 *
 * @param optionBlock - The option block of a parsed key line, `""` if none.
 * @returns `true` when the block parses and contains `cert-authority`.
 */
function hasCertAuthorityOption(optionBlock: string): boolean {
  if (optionBlock.length === 0) return false
  const entries = parseAuthorizedKeyOptionEntries(optionBlock)
  return entries?.some(({ name }) => name.toLowerCase() === CERT_AUTHORITY_OPTION) ?? false
}

function splitLines(content: string): { lines: string[]; trailingNewline: boolean } {
  if (content.length === 0) return { lines: [], trailingNewline: false }
  const lines = content.split("\n")
  const trailingNewline = content.endsWith("\n")
  if (trailingNewline) lines.pop()
  return { lines, trailingNewline }
}

function joinLines(lines: readonly string[], trailingNewline: boolean): string {
  if (lines.length === 0) return ""
  return `${lines.join("\n")}${trailingNewline ? "\n" : ""}`
}

type ClassifiedContent = {
  conflictIndex: null | number
  lines: string[]
  matches: Array<{ index: number; optionBlock: string }>
  trailingNewline: boolean
}

type LineRole = { kind: "conflict" } | { kind: "foreign" } | { kind: "match"; optionBlock: string }

const FOREIGN_LINE: LineRole = { kind: "foreign" }
const CONFLICT_LINE: LineRole = { kind: "conflict" }

/**
 * Decide what one line means for the managed key.
 *
 * @param line - One line without its terminating `\n`.
 * @param identity - The managed key blob.
 * @returns `match` for an entry of the key, `conflict` for a line that cannot
 *   be matched safely, and `foreign` for every other line.
 */
function lineRole(line: string, identity: AuthorizedKeyIdentity): LineRole {
  const parsed = parseAuthorizedKeysLine(line)
  if (parsed.kind === "ignored") return FOREIGN_LINE
  if (parsed.kind === "unparseable") {
    // sshd might still read an unparseable line that names the blob as a
    // token, so it cannot be matched or kept safely.
    return line.split(ANY_WHITESPACE_PATTERN).includes(identity.blob) ? CONFLICT_LINE : FOREIGN_LINE
  }
  // A `cert-authority` line is a foreign line, even for the same blob.
  if (parsed.identity.blob !== identity.blob || hasCertAuthorityOption(parsed.optionBlock)) {
    return FOREIGN_LINE
  }
  // The same blob under another key type cannot be matched safely.
  return parsed.identity.keyType === identity.keyType
    ? { kind: "match", optionBlock: parsed.optionBlock }
    : CONFLICT_LINE
}

function classifyContent(content: string, identity: AuthorizedKeyIdentity): ClassifiedContent {
  const { lines, trailingNewline } = splitLines(content)
  const matches: ClassifiedContent["matches"] = []
  let conflictIndex: null | number = null
  for (const [index, line] of lines.entries()) {
    const role = lineRole(line, identity)
    if (role.kind === "match") matches.push({ index, optionBlock: role.optionBlock })
    else if (role.kind === "conflict") conflictIndex ??= index
  }
  return { conflictIndex, lines, matches, trailingNewline }
}

/**
 * Re-join the kept lines. Every kept line keeps its own terminator: only the
 * original last line can lack the trailing newline, so the result ends
 * without `\n` only when that line is still the last one.
 *
 * @param classified - The split original content.
 * @param kept - The output lines with the index of the original line they replace.
 * @returns The new content.
 */
function joinKeptLines(
  classified: ClassifiedContent,
  kept: ReadonlyArray<{ line: string; sourceIndex: number }>
): string {
  const last = kept.at(-1)
  if (last === undefined) return ""
  const endsWithNewline =
    classified.trailingNewline || last.sourceIndex !== classified.lines.length - 1
  return joinLines(
    kept.map(({ line }) => line),
    endsWithNewline
  )
}

function presentPlan(
  classified: ClassifiedContent,
  target: AuthorizedKeysTarget
): AuthorizedKeysContentPlan {
  const { lines, matches } = classified
  const optionNames = matches.flatMap(({ optionBlock }) =>
    optionBlock.length === 0 ? [] : optionNamesOf(optionBlock)
  )
  if (!target.optionsProvided && optionNames.length > 0) {
    return { kind: "options-guard", optionNames: [...new Set(optionNames)].toSorted() }
  }
  if (matches.length === 1 && lines[matches[0].index] === target.line) return { kind: "converged" }
  if (matches.length === 0) {
    return { content: joinLines([...lines, target.line], true), kind: "rewrite" }
  }
  const [first, ...duplicates] = matches
  const duplicateIndexes = new Set(duplicates.map(({ index }) => index))
  const kept = lines.flatMap((line, sourceIndex) => {
    if (sourceIndex === first.index) return [{ line: target.line, sourceIndex }]
    return duplicateIndexes.has(sourceIndex) ? [] : [{ line, sourceIndex }]
  })
  return { content: joinKeptLines(classified, kept), kind: "rewrite" }
}

/**
 * Canonical form of one option for the set comparison: the name lower-cased
 * like sshd treats it, the dequoted value byte-exact.
 *
 * @param entry - A parsed option entry.
 * @returns A string that equals another one exactly when both options are the same.
 */
function optionKey(entry: AuthorizedKeyOptionEntry): string {
  return JSON.stringify([entry.name.toLowerCase(), entry.value ?? null])
}

/**
 * Parse an option block into the list of its canonical options, in the order
 * and with the multiplicity of the block.
 *
 * @param optionBlock - An option block, `""` for none.
 * @returns The list, or `null` when the block cannot be parsed.
 */
function optionListOf(optionBlock: string): null | string[] {
  if (optionBlock.length === 0) return []
  const entries = parseAuthorizedKeyOptionEntries(optionBlock)
  return entries === null ? null : entries.map((entry) => optionKey(entry))
}

/**
 * Signature of an option list. sshd applies `restrict` and the flags that
 * re-enable a capability in order, so a block with `restrict` keeps its order;
 * every other block compares order-independently. Multiplicity always counts.
 *
 * @param options - The canonical options of one block.
 * @returns A string that is equal for two blocks exactly when they are equivalent.
 */
function optionSetSignature(options: readonly string[]): string {
  const ordered = options.some((option) => option === optionKey({ name: "restrict" }))
  return JSON.stringify(ordered ? options : options.toSorted())
}

/**
 * Names (never values) of the options that differ between two sets.
 *
 * @param declared - The declared options.
 * @param existing - The options on the host.
 * @returns Sorted, de-duplicated option names; unsafe names are reported generically.
 */
function differingOptionNames(declared: readonly string[], existing: readonly string[]): string[] {
  const declaredSet = new Set(declared)
  const existingSet = new Set(existing)
  const differing = [
    ...declared.filter((option) => !existingSet.has(option)),
    ...existing.filter((option) => !declaredSet.has(option)),
  ]
  // Same options, but another order or multiplicity: name every option.
  if (differing.length === 0) differing.push(...declared, ...existing)
  const names = differing.map((option) => {
    const parsed: unknown = JSON.parse(option)
    const name: unknown = Array.isArray(parsed) ? parsed[0] : undefined
    return typeof name === "string" && SAFE_OPTION_NAME_PATTERN.test(name)
      ? name
      : UNRECOGNIZED_OPTION_SYNTAX
  })
  return [...new Set(names)].toSorted()
}

/**
 * Compare the declared options with the existing line of the comparison key.
 * Without a line of that key the guard is inactive.
 *
 * @param content - The current content as Latin-1 string.
 * @param guard - The `sameOptionsAs` guard.
 * @returns The violation, or `null` when the options match or the key is missing.
 */
function sameOptionsViolation(
  content: string,
  guard: SameOptionsGuard
): null | SameOptionsViolation {
  const classified = classifyContent(content, guard.identity)
  if (classified.conflictIndex !== null) {
    return { lineNumber: classified.conflictIndex + 1, reason: "unreadable" }
  }
  const variants = new Map<string, string[]>()
  for (const { index, optionBlock } of classified.matches) {
    const options = optionListOf(optionBlock)
    if (options === null) return { lineNumber: index + 1, reason: "unreadable" }
    variants.set(optionSetSignature(options), options)
  }
  if (variants.size === 0) return null
  if (variants.size > 1) return { reason: "variants", variantCount: variants.size }
  const [existing] = variants.values()
  // The serializer only emits parseable blocks; an empty list is the safe fallback.
  const declared = optionListOf(guard.declaredOptionBlock) ?? []
  if (optionSetSignature(declared) === optionSetSignature(existing)) return null
  return { optionNames: differingOptionNames(declared, existing), reason: "mismatch" }
}

/**
 * Find the lines of one key blob without planning a change.
 *
 * @param content - The current content as Latin-1 string, or `null` when the file is missing.
 * @param identity - The key blob to look up.
 * @returns The matching option blocks and the first conflicting line, if any.
 */
export function authorizedKeyEntries(
  content: null | string,
  identity: AuthorizedKeyIdentity
): AuthorizedKeyEntries {
  if (content === null) return { conflictLineNumber: null, optionBlocks: [] }
  const classified = classifyContent(content, identity)
  return {
    conflictLineNumber: classified.conflictIndex === null ? null : classified.conflictIndex + 1,
    optionBlocks: classified.matches.map(({ optionBlock }) => optionBlock),
  }
}

function absentPlan(classified: ClassifiedContent): AuthorizedKeysContentPlan {
  const { lines, matches } = classified
  if (matches.length === 0) return { kind: "converged" }
  const matchIndexes = new Set(matches.map(({ index }) => index))
  const kept = lines.flatMap((line, sourceIndex) =>
    matchIndexes.has(sourceIndex) ? [] : [{ line, sourceIndex }]
  )
  return { content: joinKeptLines(classified, kept), kind: "rewrite" }
}

/**
 * Decide how the current `authorized_keys` content must change.
 *
 * `present` keeps exactly one line for the key blob: the first existing line
 * is replaced in place and later lines of the same blob are removed, because
 * sshd uses the first line whose key and `from`/`expiry-time` match, so a
 * second unrestricted line would defeat `restrict`. Without explicit options
 * an existing line with options is never silently stripped. `absent` removes
 * every line of the blob. A line that may reference the blob but cannot be
 * parsed, or the same blob under another key type, blocks both states.
 * `cert-authority` lines are kept unchanged like unrelated lines.
 *
 * With a `sameOptionsAs` guard, `present` first compares the declared options
 * with the existing line of the comparison key, so a weaker line is never
 * written; check and dry-run see the same refusal. A missing comparison key
 * leaves the guard inactive; `allowOptionChange` skips the comparison.
 *
 * @param content - The current content as Latin-1 string, or `null` when the file is missing.
 * @param target - The desired entry.
 * @returns The plan; `rewrite` carries the complete new content.
 */
export function planAuthorizedKeysContent(
  content: null | string,
  target: AuthorizedKeysTarget
): AuthorizedKeysContentPlan {
  if (content === null) {
    return target.state === "present"
      ? { content: `${target.line}\n`, kind: "rewrite" }
      : { kind: "converged" }
  }
  const classified = classifyContent(content, target.identity)
  if (classified.conflictIndex !== null) {
    return { kind: "conflict", lineNumber: classified.conflictIndex + 1 }
  }
  if (target.state === "absent") return absentPlan(classified)
  const guard = target.sameOptions
  if (guard !== undefined && !guard.allowOptionChange) {
    const violation = sameOptionsViolation(content, guard)
    if (violation !== null) return { kind: "same-options-guard", violation }
  }
  return presentPlan(classified, target)
}
