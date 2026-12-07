// Child of kex-harness.test.mjs: one `check()` test that needs the `kex`
// requirement, run under its own `node --test` with a synthetic descriptor.
import { describe } from "node:test"

import { check } from "../integration/lib/context.mjs"

describe("kex requirement", () => {
  check("needs kex", () => {}, { needs: ["kex"] })
})
