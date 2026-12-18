# Changelog

## [0.28.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.27.1...paratix-v0.28.0) (2026-12-18)


### Features

* **ssh:** rotate SSH login keys in two steps ([#316](https://github.com/sebastian-software/paratix/issues/316)) ([ab4a1c7](https://github.com/sebastian-software/paratix/commit/ab4a1c7ef590dace4ddc1d48e90ce93d41904d08))

## [0.27.1](https://github.com/sebastian-software/paratix/compare/paratix-v0.27.0...paratix-v0.27.1) (2026-12-14)


### Miscellaneous Chores

* **paratix:** Synchronize paratix workspace packages versions

## [0.27.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.26.0...paratix-v0.27.0) (2026-12-07)


### Features

* **ssh-native:** offer hybrid SNTRUP key exchange ([#306](https://github.com/sebastian-software/paratix/issues/306)) ([005d4dc](https://github.com/sebastian-software/paratix/commit/005d4dcf15d59426c6a26dd9627e104c513254fa))


### Bug Fixes

* **deps:** apply pending Renovate dashboard updates and security fixes ([#311](https://github.com/sebastian-software/paratix/issues/311)) ([56984d6](https://github.com/sebastian-software/paratix/commit/56984d64e642594a77f594ad28d70308ead542c7)), closes [#58](https://github.com/sebastian-software/paratix/issues/58)

## [0.26.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.25.0...paratix-v0.26.0) (2026-11-11)


### Features

* **ssh:** restricted SSH accounts with authorized key options and sshd.match ([#288](https://github.com/sebastian-software/paratix/issues/288)) ([68cb56c](https://github.com/sebastian-software/paratix/commit/68cb56c30309be314876cb5483c9db0b36a8b20f))


### Bug Fixes

* **ssh:** handle trailing comments in host certificate directives ([a7d655c](https://github.com/sebastian-software/paratix/commit/a7d655c2748f08a9e0b22b6ab289b61a93f0f883))
* **ssh:** honor trailing comments in sshd Include and key file directives ([#292](https://github.com/sebastian-software/paratix/issues/292)) ([8c501bd](https://github.com/sebastian-software/paratix/commit/8c501bd2d5452dfc6a0795003228b407175bddae))
* **ssh:** reject relative sshd certificate paths ([#296](https://github.com/sebastian-software/paratix/issues/296)) ([dba22bd](https://github.com/sebastian-software/paratix/commit/dba22bd69347e2f05b87818630c958c5b048bae6))

## [0.25.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.24.0...paratix-v0.25.0) (2026-11-04)


### Features

* **ssh:** add host certificate issuance and renewal ([#278](https://github.com/sebastian-software/paratix/issues/278)) ([04adcc5](https://github.com/sebastian-software/paratix/commit/04adcc5afd24dd10df7ef8cf667f8c6fb306307d))
* **ssh:** manage per-user known-hosts certificate authorities ([#276](https://github.com/sebastian-software/paratix/issues/276)) ([6e45c51](https://github.com/sebastian-software/paratix/commit/6e45c51a5cb69ce51c425c77adf4869d88b8701a))
* **ssh:** manage server user certificate trust ([d1223c0](https://github.com/sebastian-software/paratix/commit/d1223c008236f501763379bc54d706791902174e))
* **ssh:** support OpenSSH user certificate files ([1737002](https://github.com/sebastian-software/paratix/commit/1737002a395220b22b083a06f0444f11af486b9e))
* **ssh:** trust controller host certificates from known_hosts ([718d0de](https://github.com/sebastian-software/paratix/commit/718d0de2a466853da7526c30d673133b245aa87c))

## [0.24.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.23.1...paratix-v0.24.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **paratix:** SSH operations require Linux x64/arm64 (glibc >= 2.35 or musl) or macOS x64/arm64 >= 13.5; Windows is unsupported. Private-key authentication no longer falls back to a password. Configurations combining privateKey with passwordFallback or agentForward are rejected. Agent forwarding requires agent authentication. Native SSH errors include their error code and the final port failure is appended to connection errors. Contributors building the native binding need the pinned Rust toolchain.

* Private key files must be unencrypted PEM or OpenSSH text. DSA (`ssh-dss`), security-key (`sk-*`), binary, corrupt, and unrecognized key files are unsupported. Load passphrase-protected keys into an SSH agent and omit `privateKey`.

### Features

* **paratix:** switch the default SSH transport to the native binding ([#269](https://github.com/sebastian-software/paratix/issues/269)) ([b69ffef](https://github.com/sebastian-software/paratix/commit/b69ffef982fe851f3126399cfcbaa3c5d3a48a7d))

## [0.23.1](https://github.com/sebastian-software/paratix/compare/paratix-v0.23.0...paratix-v0.23.1) (2026-10-31)


### Code Refactoring

* **paratix:** migrate SSH tests to transport fakes ([0426ba5](https://github.com/sebastian-software/paratix/commit/0426ba5cccdf773ebc6ee8e9d45b1c16df9c4a8a)), closes [#256](https://github.com/sebastian-software/paratix/issues/256)

## [0.23.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.22.0...paratix-v0.23.0) (2026-10-21)


### Features

* **paratix:** add persistent Podman registry authentication ([28fe77b](https://github.com/sebastian-software/paratix/commit/28fe77bea5e7dfa1ed5d3d783f9436c4a0794874))


### Bug Fixes

* **deps:** apply pending Renovate dashboard updates ([#241](https://github.com/sebastian-software/paratix/issues/241)) ([2e369df](https://github.com/sebastian-software/paratix/commit/2e369dfe1aac4df5e23280b4770ce3abee473dc5))

## [0.22.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.21.0...paratix-v0.22.0) (2026-10-15)


### Features

* **paratix:** add shared secret providers with per-access codes ([#240](https://github.com/sebastian-software/paratix/issues/240)) ([34a509d](https://github.com/sebastian-software/paratix/commit/34a509ded52f44f343a258eb33b3e541a9fbf59c))
* **paratix:** serialize concurrent archive extracts to one destination ([#232](https://github.com/sebastian-software/paratix/issues/232)) ([72ad98d](https://github.com/sebastian-software/paratix/commit/72ad98d3cdd910f5b4ca344faa0695ffa9a1b817)), closes [#224](https://github.com/sebastian-software/paratix/issues/224)


### Bug Fixes

* **paratix:** clear an interrupted archive apply's entry on a retry of the same archive ([#230](https://github.com/sebastian-software/paratix/issues/230)) ([bcb994d](https://github.com/sebastian-software/paratix/commit/bcb994d0a80995419e0123433f60727ca93e158b))
* **paratix:** harden archive.extract link checks and probe error handling ([#233](https://github.com/sebastian-software/paratix/issues/233)) ([de00be7](https://github.com/sebastian-software/paratix/commit/de00be779511a13efb737aefbcc2825de8893a98))
* **paratix:** keep isFirstRun() true for the whole --first-run apply lifecycle ([#229](https://github.com/sebastian-software/paratix/issues/229)) ([f19b1a5](https://github.com/sebastian-software/paratix/commit/f19b1a54420ff2ac9ffb591d705a9c7978a61fe0))
* **paratix:** share secret sink, abort signal and error identity across bundles ([#236](https://github.com/sebastian-software/paratix/issues/236)) ([0277708](https://github.com/sebastian-software/paratix/commit/0277708536b2a371294de0e832f79432961b5673))

## [0.21.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.20.0...paratix-v0.21.0) (2026-10-01)


### Features

* **paratix:** add purge option to package.absent ([#221](https://github.com/sebastian-software/paratix/issues/221)) ([8d003d3](https://github.com/sebastian-software/paratix/commit/8d003d3cc730dff701f2fe45f594a07868a828bd)), closes [#216](https://github.com/sebastian-software/paratix/issues/216)


### Bug Fixes

* **deps:** align vitest and coverage on 4.1.11 ([#225](https://github.com/sebastian-software/paratix/issues/225)) ([cf52af4](https://github.com/sebastian-software/paratix/commit/cf52af46b836e398dcca34842b7be6e795e3c765))
* **paratix:** accept archive symlinks into sibling directories ([#219](https://github.com/sebastian-software/paratix/issues/219)) ([#223](https://github.com/sebastian-software/paratix/issues/223)) ([abec54d](https://github.com/sebastian-software/paratix/commit/abec54d96fbafee638f16b9d5855d2962d7df9d2))
* **paratix:** make missing service teardown idempotent ([#226](https://github.com/sebastian-software/paratix/issues/226)) ([28c66e1](https://github.com/sebastian-software/paratix/commit/28c66e18e150dc89ec46932f00bafc65faa1e137))
* **paratix:** make mount.present idempotent for bind mounts ([#220](https://github.com/sebastian-software/paratix/issues/220)) ([a7e7c06](https://github.com/sebastian-software/paratix/commit/a7e7c06263f97942b2f5250465f70eb4bf51b4a6))
* **paratix:** name how to clear intended outward links after an archive containment failure ([#228](https://github.com/sebastian-software/paratix/issues/228)) ([238f1c1](https://github.com/sebastian-software/paratix/commit/238f1c151e70e7ddba4f27864b9d6cfa70a91f7b))

## [0.20.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.19.0...paratix-v0.20.0) (2026-09-23)


### Features

* **ci:** migrate workflows to hosted runners ([6b39ee2](https://github.com/sebastian-software/paratix/commit/6b39ee287d9cd00ded834be1d701c12f9ceb413c))


### Bug Fixes

* expose documented helper APIs ([1b3efd7](https://github.com/sebastian-software/paratix/commit/1b3efd70554efe4f0d61ba94d9e3615cf51d9d21))
* handle large archive member listings ([f957f33](https://github.com/sebastian-software/paratix/commit/f957f3355be4aef1d1425f4cda5c5273a9651b1a))
* keep packaged documentation links reachable ([#214](https://github.com/sebastian-software/paratix/issues/214)) ([d300566](https://github.com/sebastian-software/paratix/commit/d300566aba2999acfa0776f8afb3490a4e1616b2))
* **paratix:** synchronize public API documentation ([b60471d](https://github.com/sebastian-software/paratix/commit/b60471d1b1308b48444cd4e5af3926cd7d207064))
* remove obsolete homepage references ([#200](https://github.com/sebastian-software/paratix/issues/200)) ([de85501](https://github.com/sebastian-software/paratix/commit/de855012dc98ba6019b8a0955cd1bb569bada98c))

## [0.19.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.18.0...paratix-v0.19.0) (2026-08-06)


### Features

* **paratix:** resolve 1Password references before connecting ([#190](https://github.com/sebastian-software/paratix/issues/190)) ([5d3975a](https://github.com/sebastian-software/paratix/commit/5d3975ae37ba4cf27d7c0a7db44472194f463b48))

## [0.18.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.17.0...paratix-v0.18.0) (2026-08-05)


### ⚠ BREAKING CHANGES

* **paratix:** a failed signal aborts the remaining signals of its list. Playbooks that relied on later signals still running after a failure must put independent work into separate signal lists.

### Features

* **paratix:** add a chainable b64decode template modifier ([#186](https://github.com/sebastian-software/paratix/issues/186)) ([4ecb3ea](https://github.com/sebastian-software/paratix/commit/4ecb3ea6775473c930074978c0184f5739c7d6c0)), closes [#183](https://github.com/sebastian-software/paratix/issues/183)
* **paratix:** add onFailure option to timer.scheduled ([#165](https://github.com/sebastian-software/paratix/issues/165)) ([9bcd91d](https://github.com/sebastian-software/paratix/commit/9bcd91ddec41a89ff0a568988376ab2e31f15796))
* **paratix:** detect a foreign container before touching a Quadlet unit ([#167](https://github.com/sebastian-software/paratix/issues/167)) ([38f0508](https://github.com/sebastian-software/paratix/commit/38f050870b462e6346b149d2d3fe9566c582396e)), closes [#149](https://github.com/sebastian-software/paratix/issues/149)
* **paratix:** stop signal lists at the first failure and surface the restart cause ([#166](https://github.com/sebastian-software/paratix/issues/166)) ([93fbf59](https://github.com/sebastian-software/paratix/commit/93fbf594e33f9a853717e5648de7103955c86091)), closes [#149](https://github.com/sebastian-software/paratix/issues/149)


### Bug Fixes

* **paratix:** correct the stale integration assertions ([#185](https://github.com/sebastian-software/paratix/issues/185)) ([af674cd](https://github.com/sebastian-software/paratix/commit/af674cd92d5aeade75d2480a9e152e8c5b7e6906))
* **paratix:** itemize every nested recipe in a dry run ([#161](https://github.com/sebastian-software/paratix/issues/161)) ([8de0113](https://github.com/sebastian-software/paratix/commit/8de011327dadbd6e5769b54b6e840fe9c0c43e78)), closes [#160](https://github.com/sebastian-software/paratix/issues/160)
* **paratix:** itemize when() blocks in the run output ([#164](https://github.com/sebastian-software/paratix/issues/164)) ([36b966d](https://github.com/sebastian-software/paratix/commit/36b966dcfda383402e616795ce5dfe859a8aeed2)), closes [#163](https://github.com/sebastian-software/paratix/issues/163)
* **paratix:** make archive.extract work against a stock sshd ([#179](https://github.com/sebastian-software/paratix/issues/179)) ([769961e](https://github.com/sebastian-software/paratix/commit/769961e9416f9957cf03761e5a490ce1e4b17807))
* **paratix:** stage non-root downloads outside the sticky /tmp ([#188](https://github.com/sebastian-software/paratix/issues/188)) ([23bfc4f](https://github.com/sebastian-software/paratix/commit/23bfc4fe10d64713c7184ef774df8e675447d048)), closes [#184](https://github.com/sebastian-software/paratix/issues/184)

## [0.17.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.16.1...paratix-v0.17.0) (2026-07-26)


### Features

* **paratix:** report why dated flag modules changed ([#158](https://github.com/sebastian-software/paratix/issues/158)) ([36a8199](https://github.com/sebastian-software/paratix/commit/36a81992c144c1b08da984647de01e8451730b87))


### Bug Fixes

* **paratix:** stop dated flag markers from evicting each other ([#155](https://github.com/sebastian-software/paratix/issues/155)) ([c3fa0d4](https://github.com/sebastian-software/paratix/commit/c3fa0d45d55557202f99a7ddc7e8cb554b3e4396))

## [0.16.1](https://github.com/sebastian-software/paratix/compare/paratix-v0.16.0...paratix-v0.16.1) (2026-07-26)


### Bug Fixes

* **paratix:** match numerically declared owner and group in drift checks ([#151](https://github.com/sebastian-software/paratix/issues/151)) ([1a6da4e](https://github.com/sebastian-software/paratix/commit/1a6da4ef73495b095f605f33095521c431be9d7f)), closes [#147](https://github.com/sebastian-software/paratix/issues/147)

## [0.16.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.15.1...paratix-v0.16.0) (2026-07-15)


### Features

* **paratix:** add quadlet.network module for isolated multi-container stacks ([#146](https://github.com/sebastian-software/paratix/issues/146)) ([ebfb941](https://github.com/sebastian-software/paratix/commit/ebfb9413bfa4b3b0ff96f8be7a98880fc81dfbb3))


### Bug Fixes

* **paratix:** fall back to plain pull when podman-compose lacks config --format json ([#144](https://github.com/sebastian-software/paratix/issues/144)) ([7602aa1](https://github.com/sebastian-software/paratix/commit/7602aa167a8954c679d37032300554a00efc782e))

## [0.15.1](https://github.com/sebastian-software/paratix/compare/paratix-v0.15.0...paratix-v0.15.1) (2026-07-14)


### Bug Fixes

* **paratix:** tolerate non-zero version query on first install ([#140](https://github.com/sebastian-software/paratix/issues/140)) ([a19ee14](https://github.com/sebastian-software/paratix/commit/a19ee14655d78a944c09269e51709ac07bcb6d8d))

## [0.15.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.14.0...paratix-v0.15.0) (2026-07-14)


### Features

* **paratix:** support version pinning in package.installed ([#137](https://github.com/sebastian-software/paratix/issues/137)) ([1bd5410](https://github.com/sebastian-software/paratix/commit/1bd5410582cbe169915e3b53af478373910836fb))

## [0.14.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.13.0...paratix-v0.14.0) (2026-07-14)


### Features

* **paratix:** allow command timeout override ([#133](https://github.com/sebastian-software/paratix/issues/133)) ([0d1ca85](https://github.com/sebastian-software/paratix/commit/0d1ca85d361283a251a0d0a40c22ff97e391a49b))
* **paratix:** show live and final task run time in apply output ([#128](https://github.com/sebastian-software/paratix/issues/128)) ([0b881ee](https://github.com/sebastian-software/paratix/commit/0b881ee0fea9567ca03d7491fe46406e2c56d1e6))
* prepare the Paratix product website ([#132](https://github.com/sebastian-software/paratix/issues/132)) ([721cd94](https://github.com/sebastian-software/paratix/commit/721cd94c422d881fe55fcaea20bb500d38fddf0c))


### Bug Fixes

* **paratix:** surface apply options in top-level --help ([#135](https://github.com/sebastian-software/paratix/issues/135)) ([b490a7a](https://github.com/sebastian-software/paratix/commit/b490a7a8ec999404ff0f6482461cf97545c81a7e))

## [0.13.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.8...paratix-v0.13.0) (2026-07-09)


### Features

* **paratix:** add --filter flag to run selected recipes and skip the rest ([#98](https://github.com/sebastian-software/paratix/issues/98)) ([04cb293](https://github.com/sebastian-software/paratix/commit/04cb293c366083959e882dfb53257e3e5da394d7))


### Bug Fixes

* detect compose pull changes by image identifier ([#120](https://github.com/sebastian-software/paratix/issues/120)) ([429be69](https://github.com/sebastian-software/paratix/commit/429be69ad49f0552784ecd3c5a8e1565584b1f28))
* **paratix:** add last-resort error handlers so the CLI cleans up terminal, secrets, and SSH on unexpected errors ([#103](https://github.com/sebastian-software/paratix/issues/103)) ([e61d7ac](https://github.com/sebastian-software/paratix/commit/e61d7acb1a0f24140d386f8503a19e10b53e0426))
* **paratix:** correct JSDoc examples to use pkg.installed instead of non-existent apt.installed ([#100](https://github.com/sebastian-software/paratix/issues/100)) ([d331f15](https://github.com/sebastian-software/paratix/commit/d331f15139dcf2496b079406cb3cb4c2cd26486a))
* **paratix:** give reboots a 300s reconnect window and stop the attempt cap from cutting it short ([#104](https://github.com/sebastian-software/paratix/issues/104)) ([473d416](https://github.com/sebastian-software/paratix/commit/473d4165c71af2948b45dcac24ec1b5cef0c8280))
* **paratix:** stop shipping source maps in the npm package ([#102](https://github.com/sebastian-software/paratix/issues/102)) ([5812df4](https://github.com/sebastian-software/paratix/commit/5812df411a5dcfb63fc8e2a957c0f9bb95eeb3e1))
* **paratix:** use df -Pk so disk-full diagnosis is correct under POSIXLY_CORRECT ([#105](https://github.com/sebastian-software/paratix/issues/105)) ([aabb4e3](https://github.com/sebastian-software/paratix/commit/aabb4e3220ed371366e52c34037b360f6476fe2f))


### Performance Improvements

* **paratix:** batch remote file-write round-trips from ~6 to ~3 ([#107](https://github.com/sebastian-software/paratix/issues/107)) ([9865ea5](https://github.com/sebastian-software/paratix/commit/9865ea5fb3c76347a54afce6d601f36a1bad1461))

## [0.12.8](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.7...paratix-v0.12.8) (2026-07-03)


### Bug Fixes

* **paratix:** stop live-output jitter — share spinner state across CLI/library bundles ([#64](https://github.com/sebastian-software/paratix/issues/64)) ([bd608c3](https://github.com/sebastian-software/paratix/commit/bd608c30ec4b26b665b630f31e6966b781dcf86d))

## [0.12.7](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.6...paratix-v0.12.7) (2026-07-02)


### Bug Fixes

* **compose:** avoid --project-directory for podman-compose &lt;2 compatibility ([#61](https://github.com/sebastian-software/paratix/issues/61)) ([3cce645](https://github.com/sebastian-software/paratix/commit/3cce645dc9d5d4f85cc177b24a136a6174b53750))

## [0.12.6](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.5...paratix-v0.12.6) (2026-06-13)


### Bug Fixes

* treat close as completion event for sftpUpload and sftpDownload ([d043956](https://github.com/sebastian-software/paratix/commit/d043956fa79cea76aa0f5fdbdbac12e2d3b43d01))

## [0.12.5](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.4...paratix-v0.12.5) (2026-06-13)


### Bug Fixes

* treat close as completion event for sftpUploadContent ([5b17dd7](https://github.com/sebastian-software/paratix/commit/5b17dd7726c5bb88d6a8327cd80c27f36dda191e))

## [0.12.4](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.3...paratix-v0.12.4) (2026-06-12)


### Bug Fixes

* resolve sftpUploadContent when writable finishes before close ([36beda2](https://github.com/sebastian-software/paratix/commit/36beda2509c8925cad59e9195f256eae81993f7b)), closes [#37](https://github.com/sebastian-software/paratix/issues/37)

## [0.12.3](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.2...paratix-v0.12.3) (2026-06-12)


### Bug Fixes

* drop --  from flag-lock awk readbacks ([1fb3cf5](https://github.com/sebastian-software/paratix/commit/1fb3cf5b2b92315e8ffef164cb3486bc5fa7f754)), closes [#35](https://github.com/sebastian-software/paratix/issues/35)

## [0.12.2](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.1...paratix-v0.12.2) (2026-06-12)


### Documentation

* note daemon-reload pending suffix in quadlet diff table ([8ec5167](https://github.com/sebastian-software/paratix/commit/8ec5167352e7838d2d7ad47d75ad29ad4faecaef))

## [0.12.1](https://github.com/sebastian-software/paratix/compare/paratix-v0.12.0...paratix-v0.12.1) (2026-06-12)


### Miscellaneous Chores

* release patch 0.12.1 ([740b2dc](https://github.com/sebastian-software/paratix/commit/740b2dc40b5c283a289bc43bd0b0d1873837d4a3))

## [0.12.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.11.0...paratix-v0.12.0) (2026-06-12)


### Features

* add --diff flag for unified diff output in dry-run mode ([afd8fdb](https://github.com/sebastian-software/paratix/commit/afd8fdb0fce2ade44db5556d575ce2f9e80a364b))
* cap unified-diff LCS allocation to prevent OOM on large inputs ([438c9f2](https://github.com/sebastian-software/paratix/commit/438c9f2a993417843ed6aba628afa03aaf14549e))
* extend dry-run diff to cron, timer, swap, net.hosts, and quadlet ([c37d6be](https://github.com/sebastian-software/paratix/commit/c37d6beb7e23eddd21fddac78a820603c50710fb))
* skip binary local files in file.copy dry-run diff ([e40f954](https://github.com/sebastian-software/paratix/commit/e40f954ea1cb31a7269d5483411bab6ea01930f5))
* surface dry-run diff error codes via _dryRunDetail ([7bb8ccf](https://github.com/sebastian-software/paratix/commit/7bb8ccf6f0f9e65271d65d89b02ce73cd91a6038))
* surface pending quadlet daemon-reload in dry-run output ([7c666da](https://github.com/sebastian-software/paratix/commit/7c666dacf4db48eb75b8d6f1c74087d7980f360d))


### Bug Fixes

* resolve final validation errors from apply-review ([d7c3301](https://github.com/sebastian-software/paratix/commit/d7c330135af558529503871f6476176011691b24))
* resolve final validation errors from apply-review ([32ccecb](https://github.com/sebastian-software/paratix/commit/32ccecba480bfd2f4efed8e14877cc3af89d88aa))

## [0.11.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.10.0...paratix-v0.11.0) (2026-05-29)


### Features

* **ssh:** verify uploadFile destination via SHA-256 post-finalize ([0523fd6](https://github.com/sebastian-software/paratix/commit/0523fd6fc6fbb9a5520516072e59d85670db7681))


### Bug Fixes

* align ufw.enabled with structured mutex lock result ([fc7ce1b](https://github.com/sebastian-software/paratix/commit/fc7ce1bc5623c68296621f50e947ea179f96a0b3))
* **apt:** assert signed-by key path is absolute and bracket-free ([232afa1](https://github.com/sebastian-software/paratix/commit/232afa12c905d9342f56950467b3adc7c5f95f03))
* **apt:** isolate gpg --show-keys via dedicated homedir ([0d87036](https://github.com/sebastian-software/paratix/commit/0d8703693f4f24329b3f9a49210d538438d6dd8d))
* **apt:** refuse rollback when sources file has drifted since snapshot ([dbe8c0d](https://github.com/sebastian-software/paratix/commit/dbe8c0df65b992b506fd3893e2a7f6a4c56c0213))
* **apt:** verify sources.list snapshot integrity before write ([93e15ad](https://github.com/sebastian-software/paratix/commit/93e15ada251307371f0139cb26a12f8632e5f517))
* **archive:** harden destination merge against unusual extracted paths ([6879f60](https://github.com/sebastian-software/paratix/commit/6879f60688ccedb2faadd58de30980e41628e9e2))
* **archive:** recheck destination symlink immediately before merge cp ([de7e2a8](https://github.com/sebastian-software/paratix/commit/de7e2a81e6972f7d9cc338315a0eaf23d7361bec))
* **archive:** warn when staging cleanup fails instead of swallowing errors ([eb53da7](https://github.com/sebastian-software/paratix/commit/eb53da759efa4a22351b9af2ecf41f2ff9023115))
* avoid caching invalid accepted host keys ([7659e1e](https://github.com/sebastian-software/paratix/commit/7659e1e341f72260511ecd94b8c6bd769ff2ecd9))
* avoid leaking sysctl values in module names ([190bf2f](https://github.com/sebastian-software/paratix/commit/190bf2ff5512c48332e103ade05fddbe916e0c47))
* avoid persisting lazy otp codes outside run scope ([4384b39](https://github.com/sebastian-software/paratix/commit/4384b39aa0768cc1cb1e96b2c4f150c9a700692c))
* balance direct op secret registrations ([4b446c3](https://github.com/sebastian-software/paratix/commit/4b446c3a6e1b5e3a32436d83f8d4ba9206d0b25d))
* capture ssh transition errors after ready ([9203b56](https://github.com/sebastian-software/paratix/commit/9203b56da1183303fc43684284a35b6432694d6c))
* chain swap publish failure with restore and re-enable rollback errors ([201e877](https://github.com/sebastian-software/paratix/commit/201e8775f53c9de218496c4510e063fa3a37c2dd))
* **cli:** harden error redaction against proto pollution and getter side effects ([855f24a](https://github.com/sebastian-software/paratix/commit/855f24a97776379643c4f4af92f9085d478b5995))
* **cli:** keep import lock alive if previous playbook import rejects ([210a320](https://github.com/sebastian-software/paratix/commit/210a32035653b1e4dd9ad23f62eea41ebf41fa2f))
* **cli:** keep tsx registration promise reachable for parallel waiters ([fc201ef](https://github.com/sebastian-software/paratix/commit/fc201ef93777e4de4c1c07961b9d3d36b8e4672a))
* **cli:** prevent symbol key collisions in error redaction clone ([1f5b575](https://github.com/sebastian-software/paratix/commit/1f5b5752168ad874fd3edbef5abf0528a44011fb))
* **cli:** redact typed arrays and array buffers in error renderer ([0ed4724](https://github.com/sebastian-software/paratix/commit/0ed47244fcf70afdf7e0f6df45aed95d0cff8864))
* **cli:** require integer seconds for positive number cli flags ([842f18f](https://github.com/sebastian-software/paratix/commit/842f18f3eb405809f48689e04c69781eb345de01))
* **cli:** restore dist CLI output and lifecycle in postbuild tests ([1fa4c76](https://github.com/sebastian-software/paratix/commit/1fa4c76c7208a92564708c553f2d3038ac87dfd0))
* **cli:** track non-error cause objects to prevent cycle leaks ([dacaf3e](https://github.com/sebastian-software/paratix/commit/dacaf3e0a2de2849c81e20460b9f1033ce0c08f1))
* close sudo stdin after password write ([66b573f](https://github.com/sebastian-software/paratix/commit/66b573f753006870737fdb8639d296d9471b8a21))
* **command:** refuse control characters in shell command and check strings ([307544d](https://github.com/sebastian-software/paratix/commit/307544de8d5ff3350d991d4776cdf3889a615915))
* compare mock SSH allowlist paths literally ([0f3acee](https://github.com/sebastian-software/paratix/commit/0f3aceed3707d4cb13a9a8009c548071326640d1))
* **compose:** cache compose.config source content between check and apply ([905c8f0](https://github.com/sebastian-software/paratix/commit/905c8f00ce4515af55a1aa7d452da641ac167da4))
* **compose:** cap container state JSON parse at 1 MiB ([529b57b](https://github.com/sebastian-software/paratix/commit/529b57ba0e146fb0f8d8b1c5a589a9ecf938c9ab))
* **compose:** pipe encoded systemd unit content through stdin ([892143c](https://github.com/sebastian-software/paratix/commit/892143c51876d851f2b29206be58aeebca98a1f2))
* **compose:** route systemd-unit stat checks through ssh.exec ([4b87d26](https://github.com/sebastian-software/paratix/commit/4b87d266deead580197e706a680ba54c926e866f))
* consistently pass -- sentinel to rm and mktemp invocations ([886e73d](https://github.com/sebastian-software/paratix/commit/886e73da08e60d11af98d1f60d62c6c91a0c1f9d))
* create archive destinations with inline guards ([a83a7ad](https://github.com/sebastian-software/paratix/commit/a83a7ade79c297431af943df8550e63e9ff388fa))
* create file directories with inline guards ([3dcc54a](https://github.com/sebastian-software/paratix/commit/3dcc54a66bff4ea9de0a9960741a3dba5c616e4e))
* **cron:** detect unmarked duplicate cron lines during present mutation ([d6622e2](https://github.com/sebastian-software/paratix/commit/d6622e2b884e6253c157bd987c60ca1bcb6b7a1f))
* **cron:** prevent orphan job line after legacy-marker absent ([f4b6a62](https://github.com/sebastian-software/paratix/commit/f4b6a62e434cf7b4951b0bc1553d181f677b8c40))
* **cron:** validate user against posix name pattern before crontab access ([e953f07](https://github.com/sebastian-software/paratix/commit/e953f07d4200d7562848e126807132a080aeeaf6))
* derive target_owner from parent directory when remote file is missing ([03fffd3](https://github.com/sebastian-software/paratix/commit/03fffd3e077b01705162329f9afd7c06210374ac))
* detect IPv6 interface default gateways ([6282c62](https://github.com/sebastian-software/paratix/commit/6282c625cc6e2ae84ce8cc63577062ef3a436dea))
* detect symlinked route drop-ins as drift ([526a7ac](https://github.com/sebastian-software/paratix/commit/526a7acd25a6a39f8d66416aa2b8628645b7b29c))
* **download:** add -- separator to dirname in mktemp helper ([00121cf](https://github.com/sebastian-software/paratix/commit/00121cf69fb4f466c370e75f9152663e671bd231))
* **download:** make unverified hash marker read-only and document tampering limit ([734b2dd](https://github.com/sebastian-software/paratix/commit/734b2dd86694e7d01155d834e4f375a1ea3b4e54))
* **download:** persist version flag unconditionally after successful apply ([a36d3a5](https://github.com/sebastian-software/paratix/commit/a36d3a56ff07f137091a024470a99c4a75d4cfec))
* **download:** route cleanup errors through the registered secret sink ([01fc40c](https://github.com/sebastian-software/paratix/commit/01fc40c85fa1377639434ab929fd3fbb24addf9d))
* drop unused lint-disable and typo in alignment test comments ([1e4f670](https://github.com/sebastian-software/paratix/commit/1e4f67067d1417139011525e26ce71de057f5788))
* **environment:** bound dotenv file and value sizes and reject control bytes ([66497ff](https://github.com/sebastian-software/paratix/commit/66497ffdcb39ca0513f1be28eae019c1f3f9d89b))
* **environment:** refuse dotenv values containing carriage returns ([3e940e6](https://github.com/sebastian-software/paratix/commit/3e940e6818e1ee7d7b7e6bf67b4943921acca063))
* **environment:** refuse dotenv values containing literal NUL bytes ([1839e9c](https://github.com/sebastian-software/paratix/commit/1839e9cd8156dd9b9da6901c931450ba7c0c9a37))
* fail closed on group lookup errors ([ba19b51](https://github.com/sebastian-software/paratix/commit/ba19b51e1770d6e5c59c9ad3aeee5153aae8e28c))
* fail closed on mount probes ([0d051ef](https://github.com/sebastian-software/paratix/commit/0d051ef40def15d0fbefee5e918499fe62e929d7))
* fail closed on service probes ([e7550be](https://github.com/sebastian-software/paratix/commit/e7550be7e340fd59c9f77f3530711a401aa3f442))
* fail release upgrade on sources enumeration errors ([416c4c7](https://github.com/sebastian-software/paratix/commit/416c4c78af54c0648978f8fb47c3f8cff35fde8f))
* **file.replace:** treat replacement string as literal to avoid backreference substitution ([6c24cae](https://github.com/sebastian-software/paratix/commit/6c24cae4bee93ec853971637ad3ed4b955918863))
* **file:** add -- separator to rm -rf in file.absent ([9306de6](https://github.com/sebastian-software/paratix/commit/9306de6f3a7b36e2aad1a278c42e8b74d10e509d))
* **file:** handle invalid regex pattern in file.extra.replace gracefully ([cd3ead7](https://github.com/sebastian-software/paratix/commit/cd3ead7523e478687cdf230ed131703d17c35dc5))
* **file:** refuse follow-symlink chown when finalising file.copy ([c7927ba](https://github.com/sebastian-software/paratix/commit/c7927ba0d2fc024abe2d823ff2ba145b85413053))
* **file:** refuse to overwrite concurrently created file in file.line append ([a6b48e4](https://github.com/sebastian-software/paratix/commit/a6b48e480de9f2dbc79efb8970f2f984b9c01589))
* **file:** refuse to overwrite races in file.line createOnly path ([c77f750](https://github.com/sebastian-software/paratix/commit/c77f7502ddcc44bb9977d3ab9b4ea029597f2f5d))
* **file:** share regex compile guard between file.replace and file.line ([4cf972e](https://github.com/sebastian-software/paratix/commit/4cf972e16aee0a2aa881f02afa7ab6cd10d05d62))
* **first-run-context:** honour nested first-run overrides via dedicated clear scope ([06fa14b](https://github.com/sebastian-software/paratix/commit/06fa14b3515c961476b5cfbc943da0b619565552))
* **flag-lock:** add -- separator to all path-bearing shell invocations ([d507332](https://github.com/sebastian-software/paratix/commit/d507332c8d800f099d69cfe6ba1317308dda2eae))
* **flag-lock:** clarify reclaim token verification scope ([c341757](https://github.com/sebastian-software/paratix/commit/c341757095657ff5c53621278d9e17ed0d221f03))
* **flag-lock:** fail acquire when holder marker write fails silently ([5bf4c56](https://github.com/sebastian-software/paratix/commit/5bf4c562a5799db11bb335245e4c773d433bd0d5))
* **flag-lock:** quote marker paths in awk invocations ([d095b9b](https://github.com/sebastian-software/paratix/commit/d095b9bbb825d0b557ce46dc08f6400620a7bf48))
* **flag-lock:** use x-prefix POSIX comparison when releasing flag lock ([8bb1cb1](https://github.com/sebastian-software/paratix/commit/8bb1cb1cb1f09434099ccfa5f2048394083381bd))
* **git:** clean up partial clone after failed fallback checkout ([6f100e1](https://github.com/sebastian-software/paratix/commit/6f100e14748a5c3973698ea788363ba2f664b56f))
* **git:** quote the full remote-tracking reference token ([247a166](https://github.com/sebastian-software/paratix/commit/247a166e382b4c3d79c8c9d55cdc6fff02067eb6))
* **git:** validate clone destination path to prevent destructive rm -rf ([0b807ea](https://github.com/sebastian-software/paratix/commit/0b807ea153156c6d4afebf1ba70c874f45216df1))
* **git:** validate sha format when resolving remote references ([89a8ff7](https://github.com/sebastian-software/paratix/commit/89a8ff784c9a71492cf999d4ec6b23bcf861a07d))
* guard assembled file metadata updates ([b7909b5](https://github.com/sebastian-software/paratix/commit/b7909b52ff91ac736868d9c8a9b559e90ce0ddba))
* guard compose systemd ownership changes ([eb6f41c](https://github.com/sebastian-software/paratix/commit/eb6f41c52c94cde0439a53d213e14a4e92ac775d))
* guard directory ancestor creation ([a487ba9](https://github.com/sebastian-software/paratix/commit/a487ba934d0159450c65c7518c8ccbbb730bdadb))
* guard directory metadata updates ([ac1e9f5](https://github.com/sebastian-software/paratix/commit/ac1e9f59bf7cb78f9a16620cc202ef5c032b1183))
* guard dotenv loading with pre-read size check ([b9e7144](https://github.com/sebastian-software/paratix/commit/b9e71440f184f88485e46ba93a0c7361e88a8b87))
* guard download metadata healing ([973744d](https://github.com/sebastian-software/paratix/commit/973744d7dc3b22d5699bfe4efb0e46520a34cbc3))
* guard download metadata updates ([85679a8](https://github.com/sebastian-software/paratix/commit/85679a8462e904558761eb298cfa2e9f7b8f53dc))
* guard file property metadata updates ([a45e63c](https://github.com/sebastian-software/paratix/commit/a45e63ce3a7c26685494f2068b001a55b57a14f6))
* guard hosts check against symlinks ([b6cee66](https://github.com/sebastian-software/paratix/commit/b6cee66bc8c78d330ada51348f97fc38c7ca51d0))
* guard sshd port restart after config write ([02d4667](https://github.com/sebastian-software/paratix/commit/02d4667bc60900a07044ae8bcb5fa976c2cf5acc))
* guard swap snapshot and restore against symlink swap ([841e9ad](https://github.com/sebastian-software/paratix/commit/841e9ad98a880a0227f926c9ef6a6ed6f8bc31e1))
* handle compose config mktemp failures ([0dacad4](https://github.com/sebastian-software/paratix/commit/0dacad4de75fefc8865cc4c851a5e75e3ce1411b))
* handle fstab read errors during mount checks ([1f58f20](https://github.com/sebastian-software/paratix/commit/1f58f205b58207caaab46643db34bdf51bd3671a))
* handle invalid archive members markers ([6bd8538](https://github.com/sebastian-software/paratix/commit/6bd85384a94bb95694437c6804e5583bc67569dd))
* handle route drop-in symlinks on absent apply ([cd694e7](https://github.com/sebastian-software/paratix/commit/cd694e7f1ade6032c664b70a1e183edaab6815f0))
* handle user id probe failures ([16eb6b1](https://github.com/sebastian-software/paratix/commit/16eb6b10f9ba9ae497f664c4b22fac56f23448bb))
* harden authorized_keys backup hardlink against symlink race ([55a080e](https://github.com/sebastian-software/paratix/commit/55a080e68b880e11006a902af8c4f3648f331762))
* harden file absent symlink ancestor removal ([cd9db88](https://github.com/sebastian-software/paratix/commit/cd9db886ff0162ae1ff45de1a5a81615cc23d91b))
* harden git clone path mutations ([eeb05fe](https://github.com/sebastian-software/paratix/commit/eeb05fe913a430d7400a2388ab9af79c3ad6b2a3))
* ignore inherited environment keys ([f3e1b8e](https://github.com/sebastian-software/paratix/commit/f3e1b8e0558c7cf48f1b3d8a772e2f08305fcb7d))
* include command streams in integration failures ([deda2f2](https://github.com/sebastian-software/paratix/commit/deda2f2c33a649c8e3905b7bd221f57aa9182fcf))
* invoke pre-aborted SFTP connection handler synchronously ([e5026b3](https://github.com/sebastian-software/paratix/commit/e5026b3fe4c992ef9a992e17b9d499ea3d14ca24))
* keep authorized_keys recoverable via hardlink backup during atomic replace ([0c34039](https://github.com/sebastian-software/paratix/commit/0c340399514be83fbe452e2b4c35c8177200f997))
* keep error listener attached across SSH client teardown ([b7ecb9a](https://github.com/sebastian-software/paratix/commit/b7ecb9ae9e737ff7aec33a6c71ef95cdd86ef9e2))
* keep post-rollback sshd reload from killing the live SSH session ([c04e393](https://github.com/sebastian-software/paratix/commit/c04e393d448e812b4082cb74d55469553f71e7e1))
* keep reboot grace timer alive until reconnect ([4f2024d](https://github.com/sebastian-software/paratix/commit/4f2024d73f588c8f5a5e4f55b492c566f7ddc733))
* keep sudo commands noninteractive ([54307e4](https://github.com/sebastian-software/paratix/commit/54307e41c363d6b0504211222264d4d429be5109))
* **known-hosts:** create known_hosts file with restrictive 0600 mode ([6b25b36](https://github.com/sebastian-software/paratix/commit/6b25b360ddd5993c282540cab7b0246b32b8186e))
* **known-hosts:** refuse remote-supplied algorithm names that fail the allowlist ([b044d4a](https://github.com/sebastian-software/paratix/commit/b044d4a50e365167d511533122a539711f7f4481))
* **known-hosts:** skip duplicate known host entries during append ([c2941f2](https://github.com/sebastian-software/paratix/commit/c2941f285cda9f4804c63aa84cd32c4eb0f685db))
* mask scoped short secrets ([d8a5f4f](https://github.com/sebastian-software/paratix/commit/d8a5f4fbafe59f50eeb3fc6ab0e589b3cb0811b4))
* **meta:** validate env meta names against the dotenv key pattern ([9f05ef0](https://github.com/sebastian-software/paratix/commit/9f05ef0919f8905f24e0bcccc81d937bf728f69b))
* **module-helpers:** restrict versioned flag cleanup to plain files ([ce73e61](https://github.com/sebastian-software/paratix/commit/ce73e61897443758571e877406f6c18184420b28))
* **mount:** mention previous mount restoration in failure message ([e1cbdef](https://github.com/sebastian-software/paratix/commit/e1cbdef988a6a465b6c9c01b7ac74a6cc96dfae2))
* **mount:** preserve original mount error when restore also fails ([3ece3c8](https://github.com/sebastian-software/paratix/commit/3ece3c832e401c7fcc6b5a7a7e8180f2a9a0787d))
* **mount:** walk mount-path components per-step with symlink rechecks ([e72d5ad](https://github.com/sebastian-software/paratix/commit/e72d5ad431d1d1b7d1afc3f962ed373518f51bbb))
* name compose control character bounds ([78085fb](https://github.com/sebastian-software/paratix/commit/78085fb025798ab8f49e7d8d58cc2c1b12442003))
* **net-helpers:** surface transport failures when http condition probe fails ([87e23aa](https://github.com/sebastian-software/paratix/commit/87e23aa04dcf154d1b24a51f9058b245c88d21c5))
* **net:** add -- separator to interface rollback and dropin cleanup rms ([4f3ddae](https://github.com/sebastian-software/paratix/commit/4f3ddaebc453fccecdfc0af305b87a479e75655e))
* **net:** note live network divergence when interface rollback write fails ([d5e3c43](https://github.com/sebastian-software/paratix/commit/d5e3c4341eae46b1bbb289ce8f5004868c30b838))
* **net:** recheck resolv.conf symlink state immediately before write ([ab37f88](https://github.com/sebastian-software/paratix/commit/ab37f885d663b0ad096bacff54f46716e87db62c))
* **op:** handle CR-LF and lone-CR line endings in collectOpFailureOutputs ([f432922](https://github.com/sebastian-software/paratix/commit/f432922e308ee426adfdce8d593dfc0e0aa94042))
* **op:** honour synchronous aborted signal in attachSpawnLifecycle ([bf30585](https://github.com/sebastian-software/paratix/commit/bf3058556180408f1b42530b36d9a830b676ba40))
* **op:** insert -- separator before reference argument ([785d02a](https://github.com/sebastian-software/paratix/commit/785d02a41c2180c5e1f7aaa311076b5e5a93e078))
* **op:** kill child on async stdin error event ([a214477](https://github.com/sebastian-software/paratix/commit/a21447758a19279712e16cff482c0c89ecdcd4d6))
* **op:** kill child process on stdin.end failure ([bab3392](https://github.com/sebastian-software/paratix/commit/bab33920b1b48bac19b32c9c43ac3e76ead43dc8))
* **op:** kill child process when stdin pipe is unavailable ([03d1c27](https://github.com/sebastian-software/paratix/commit/03d1c274f4610a296dab4db408c14eb953c5a875))
* **op:** mask captured op stdout/stderr in resolve error path ([ee1a1de](https://github.com/sebastian-software/paratix/commit/ee1a1de390dafb6a0291d83af4aff9b63d7fb45e))
* **op:** reject early when child.stdin is unavailable ([9adf711](https://github.com/sebastian-software/paratix/commit/9adf7111b3fb58825db9befba8e680a9cd6fea31))
* **op:** sanitize TOTP error messages from leaking otpauth URI ([8c8518c](https://github.com/sebastian-software/paratix/commit/8c8518cf945af8daf1de1e317b30bcba1a14845c))
* **output:** mask command output secrets defensively before writing to stderr ([ecbdcff](https://github.com/sebastian-software/paratix/commit/ecbdcff1d82ac2a52b693495c1ff2e42e27e3caf))
* **package:** reject trailing remove/keep suffixes in package names ([2c37fe1](https://github.com/sebastian-software/paratix/commit/2c37fe1226129ea785419f017e193e9a6a5207a5))
* **package:** skip caching negative detection results ([e5b891d](https://github.com/sebastian-software/paratix/commit/e5b891d9f19e5b141d2d4f93802d1b64d94b178d))
* **paratix:** detect dangling symlinks in mount path guard ([fc2248b](https://github.com/sebastian-software/paratix/commit/fc2248bb8c6c75a08103c7dfe8f08e0d752bd7d8))
* **paratix:** guard file.stat.apply stat via exec ignoreExitCode ([9e1b434](https://github.com/sebastian-software/paratix/commit/9e1b434e9fa85490dc298daf42b917665b9406a9))
* **paratix:** guard hostnamectl --static probe via exec ignoreExitCode ([7442f11](https://github.com/sebastian-software/paratix/commit/7442f110ded258dbd3f1ba1d5806855db3b75c0f))
* **paratix:** guard readOwnership stat via exec ignoreExitCode ([1a41231](https://github.com/sebastian-software/paratix/commit/1a412315c2eb2a6e641fc9fcd1864054776bbbd6))
* parse colima running status exactly ([9d15384](https://github.com/sebastian-software/paratix/commit/9d153842c232bc791c4408d1ba8eaf8a21e73c35))
* prefer available docker runtime before colima fallback ([f6cc7a9](https://github.com/sebastian-software/paratix/commit/f6cc7a9fdf9460dbd1bce35a0ef51b78c59c1630))
* preserve known_hosts during replace failures ([4448bc2](https://github.com/sebastian-software/paratix/commit/4448bc2c8a5185fed0a437e601191227318f36b1))
* preserve primary integration test failures ([e42e1db](https://github.com/sebastian-software/paratix/commit/e42e1db548a87ea9382d52b5b980a04381245e02))
* preserve release upgrade rollback snapshots ([a08c0b9](https://github.com/sebastian-software/paratix/commit/a08c0b95691377aac8f5581791cb8f749d482039))
* preserve ssh socket state on disable failure ([7e843c2](https://github.com/sebastian-software/paratix/commit/7e843c2a368b79f40cb5579fdb8676164a509377))
* preserve unrelated known_hosts entries on drift ([b407706](https://github.com/sebastian-software/paratix/commit/b407706478e79827ab75872cbf894f5aad0313e8))
* preserve utf8 across ssh output chunks ([698a2ad](https://github.com/sebastian-software/paratix/commit/698a2ad1a5ec7cb9662a64b431f2db0e31ca64b1))
* prevent enabling ufw with queued ssh deny rules ([a62ed22](https://github.com/sebastian-software/paratix/commit/a62ed22cfdebeda4f95ddbeaa7b35c1e667ba210))
* probe live sshd listener before applying deny rule in ufw.rule ([b834787](https://github.com/sebastian-software/paratix/commit/b8347876122831430d799e042d862f081d418030))
* **quadlet:** harden environment value quoting ([4ced19d](https://github.com/sebastian-software/paratix/commit/4ced19d7756e929d903cc84aab8f66ea4857648c))
* **quadlet:** keep podman pull stderr separate from stdout ([2865614](https://github.com/sebastian-software/paratix/commit/2865614147199db1d3c62218965c7fb46d9d1508))
* **quadlet:** normalise stat mode by zero-padding to four digits ([f82eea9](https://github.com/sebastian-software/paratix/commit/f82eea9505d009a514ab736915575607461ad0c9))
* **quadlet:** normalize stat output to canonical 4-digit octal mode ([ab72769](https://github.com/sebastian-software/paratix/commit/ab72769c4237a303688efe6b0a08c6b8e4118944))
* **quadlet:** refuse symlinked unit file when checking convergence ([2cb553f](https://github.com/sebastian-software/paratix/commit/2cb553f78918429bf4bf8379d917f8c6742cfd76))
* **quadlet:** refuse to apply quadlet file through symlink ([bc366b8](https://github.com/sebastian-software/paratix/commit/bc366b8da6269611056d904dde18e6e6cbbfb964))
* **quadlet:** reject purely punctuated unit names ([52b3f96](https://github.com/sebastian-software/paratix/commit/52b3f96df29c3da201cb774b8c11755a9a739369))
* **quadlet:** use strict ASCII path pattern for authFile ([1e01934](https://github.com/sebastian-software/paratix/commit/1e01934538028bfbe43ef98b8af1e058a2ed0804))
* raise MIN_MASKED_SECRET_PREFIX_LENGTH to 8 to prevent TOTP and token prefix leaks ([05ee7c7](https://github.com/sebastian-software/paratix/commit/05ee7c796ef3fce232e3584fd9e90542b38341a1))
* raise MINIMUM_SECRET_LENGTH to 8 to avoid TOTP and short-token collisions ([fb6862a](https://github.com/sebastian-software/paratix/commit/fb6862a76eb44e3cc305e9b4de8c54e135ade517))
* read authorized_keys via dd iflag=nofollow to close TOCTOU race ([33a1948](https://github.com/sebastian-software/paratix/commit/33a1948f7fcaf1eff2caef5131f8ad5472409eae))
* read known_hosts append source via dd iflag=nofollow ([67a93fd](https://github.com/sebastian-software/paratix/commit/67a93fd32d54a788c501f2db49ec39c3b572fae8))
* **recipe:** surface interrupted check as needs-apply instead of ok ([7e0a059](https://github.com/sebastian-software/paratix/commit/7e0a0594c1d834c0fe730febba4b27f1699c8145))
* redact binary values in error cause output ([4236483](https://github.com/sebastian-software/paratix/commit/42364833fa032064e98dfc9777cda7c06a5aa1de))
* redact credential fields in diagnostics ([27c2e0f](https://github.com/sebastian-software/paratix/commit/27c2e0fdbf34c3212e41c8d5964c4fb6eb93b3e5))
* redact sysctl set failure values ([89ef7af](https://github.com/sebastian-software/paratix/commit/89ef7afd8a619b5030685c2f7510f7af9f61ee93))
* refuse sshd restart when originalPort cannot anchor a rollback ([f742bb8](https://github.com/sebastian-software/paratix/commit/f742bb8d81f3d024305dade65ce06c3eaafd034b))
* reject apt sources directory and trailing-slash paths in isAcceptableSourcesPath ([5387343](https://github.com/sebastian-software/paratix/commit/5387343231d453a425af3278219410fc5b4f407a))
* reject conflicting accept-new host keys ([11fcfbb](https://github.com/sebastian-software/paratix/commit/11fcfbb3de086c612c37fe135fc9aed644995911))
* reject control characters in compose unit paths ([f484516](https://github.com/sebastian-software/paratix/commit/f4845160897b01e3e1d366a61e4d9b03860ada59))
* reject control characters in quadlet fields ([68bc00e](https://github.com/sebastian-software/paratix/commit/68bc00e9b247ef1e3add10da2dfb3653a339bada))
* reject directory symlink races ([9faebae](https://github.com/sebastian-software/paratix/commit/9faebaee5ac0b4546def07e751a4e0a168c19add))
* reject symlinked git clone paths ([675650c](https://github.com/sebastian-software/paratix/commit/675650c281dbcf887e607fbf5353cff8d5f56285))
* reject symlinked ssh directories in authorized keys check ([07dab78](https://github.com/sebastian-software/paratix/commit/07dab788c69e1235e036c97b7713961aacfa5720))
* reject symlinked systemd unit files in checks ([6daf6dc](https://github.com/sebastian-software/paratix/commit/6daf6dc8e025ea506900364300714772058e781f))
* reject symlinked timer unit files ([ff8b4c2](https://github.com/sebastian-software/paratix/commit/ff8b4c2352c52301367dafd24d789e68859ef50b))
* reject unsafe host labels ([ef3db0c](https://github.com/sebastian-software/paratix/commit/ef3db0cb26be49dac468cce15cf97c2c299cac56))
* release op resolved secrets after runs ([867fdcb](https://github.com/sebastian-software/paratix/commit/867fdcb0b94dad5da1a6b2629eccdae965b7efc9))
* **release-upgrade:** parse codename only from InRelease body after pgp header ([225bd2d](https://github.com/sebastian-software/paratix/commit/225bd2d734a6893c02e03788bb3424fe78e16190))
* **releaseUpgrade:** re-probe symlink status before per-file read ([bd95634](https://github.com/sebastian-software/paratix/commit/bd95634081e620324f2c18fe3a18de13f38db971))
* report Debian codename read failures ([20a2a4e](https://github.com/sebastian-software/paratix/commit/20a2a4e760d81ab33b87aad1126bbbe49fc90506))
* require all configured host key pins to match ([9084f98](https://github.com/sebastian-software/paratix/commit/9084f98d3d744174eff52a8754d028170f9fc712))
* require archive members marker for extraction checks ([e1f63b1](https://github.com/sebastian-software/paratix/commit/e1f63b1266087e16bf3e72b03e4213896a52baf6))
* require cron orphan adoption opt-in ([1ec7943](https://github.com/sebastian-software/paratix/commit/1ec79437bf467fe385c9c2ad0f1d8101ac22f108))
* require devices for absent routes ([2b978f7](https://github.com/sebastian-software/paratix/commit/2b978f75acc2b489c3d08117e77cf7f6449ee4e0))
* require explicit mock SSH mutator allowlists ([d468fc8](https://github.com/sebastian-software/paratix/commit/d468fc8592c6e62a71e71a0ad982b1736cb9391d))
* resolve final validation errors and apply prettier formatting ([60530ab](https://github.com/sebastian-software/paratix/commit/60530ab1b8a6d0c60e2d1f11d346edd93787f357))
* resolve final validation errors and apply prettier formatting ([3ea2598](https://github.com/sebastian-software/paratix/commit/3ea25988e9d33a9f3ad091475578cb833514263c))
* resolve final validation errors and apply prettier formatting ([6dc6174](https://github.com/sebastian-software/paratix/commit/6dc6174b90e131d645fa4ab54cb4a4b35a07b39f))
* resolve final validation failures ([e927ed8](https://github.com/sebastian-software/paratix/commit/e927ed86c55d4cad845e740c48a7ed73995108ba))
* resolve final validation issues ([44b2d9a](https://github.com/sebastian-software/paratix/commit/44b2d9ad84ceadfc1b6b3fff96843c4d93057dda))
* resolve lint and format issues from apply-review changes ([49b9bc0](https://github.com/sebastian-software/paratix/commit/49b9bc0623fc7c98d24f2ddfdb0259a0270ab762))
* resolve lint findings from review-driven probe and rollback updates ([48db5c1](https://github.com/sebastian-software/paratix/commit/48db5c1f43ca0611f6369cc32f3a6fd657800d3f))
* resolve validation errors from final check ([61e539f](https://github.com/sebastian-software/paratix/commit/61e539f5238508e8898a5f3ebed2528879391006))
* resolve validation errors from final check ([1eb461a](https://github.com/sebastian-software/paratix/commit/1eb461a4a8c8117e3be984e3030b04ecaf164711))
* resolve validation errors from final check ([2d18366](https://github.com/sebastian-software/paratix/commit/2d183666d1da8acf8f1813111742fc737606f977))
* resolve validation errors from final check ([f31d37e](https://github.com/sebastian-software/paratix/commit/f31d37eec9f6ab2ae492b02d7f5130c6910d8bfe))
* resolve validation errors from final check ([6f4790c](https://github.com/sebastian-software/paratix/commit/6f4790c687c6d9b4c53ab878f5742fa44deaf339))
* resolve validation errors from final check ([603e62a](https://github.com/sebastian-software/paratix/commit/603e62ad9190bf1c6dcbdf5438ba383560295177))
* resolve validation errors from final check ([5d2f38a](https://github.com/sebastian-software/paratix/commit/5d2f38a883ad206cf775d08c1fa8dd0eed0637ad))
* resolve validation errors from final check ([7fbd9b4](https://github.com/sebastian-software/paratix/commit/7fbd9b4a9d50219832c7728878d5dc9d429e8bd0))
* resolve validation errors from final check ([03286d2](https://github.com/sebastian-software/paratix/commit/03286d28e3aee1ee62f579c0c1a287357e04e3d8))
* resolve validation errors from final check ([fb4480b](https://github.com/sebastian-software/paratix/commit/fb4480b44cbb98e86cf72ad6bb56157cc8eb1c60))
* **resolve-host-timeout:** allow event loop to exit when timer is pending ([0b93cde](https://github.com/sebastian-software/paratix/commit/0b93cdea5ceaf772500eb0a4c851d69fd92e8c63))
* **resolveHost:** cancel in-flight resolver work on timeout ([0662e0d](https://github.com/sebastian-software/paratix/commit/0662e0d96abe267aceb1acb86d866d883d205c30))
* restore exact managed routes ([441c75c](https://github.com/sebastian-software/paratix/commit/441c75c7fa2672fe734db34b2bd5676222d4f387))
* restore route drop-ins after write failures ([ba73f44](https://github.com/sebastian-software/paratix/commit/ba73f442929fe289794d3f65924ba1920e0e2c89))
* roll back Debian sources after thrown upgrade errors ([8d5a259](https://github.com/sebastian-software/paratix/commit/8d5a2597532e9fafb378643e23cae367b27f9f32))
* roll back net route reload failures ([240086c](https://github.com/sebastian-software/paratix/commit/240086c4a4f30b47fffd51da3f93166d55df64ec))
* roll back release upgrade source rewrites ([2764b12](https://github.com/sebastian-software/paratix/commit/2764b12357c2ec9b37c135f5d3803f63bb830947))
* route stat checks through ssh.exec to absorb race-condition failures ([6e74bc2](https://github.com/sebastian-software/paratix/commit/6e74bc2cc98215ef217377ccfe18ddb183d42d61))
* **rsync:** cleanup verified known_hosts when later setup throws ([0798b7d](https://github.com/sebastian-software/paratix/commit/0798b7d9dd8d18bee00461c5dc57813bbaf816c6))
* **rsync:** reject src/dest paths that start with '-' ([4629d4d](https://github.com/sebastian-software/paratix/commit/4629d4da66222999f4416a33fd83e5f0f415d3de))
* **rsync:** resolve immediately when abort signal already fired ([1811c48](https://github.com/sebastian-software/paratix/commit/1811c488edf1732666ca52f55c00e6703173d843))
* **rsync:** treat signal-terminated child as exited in kill escalation ([766217d](https://github.com/sebastian-software/paratix/commit/766217de33f438dd6caaf4d2636e17147230af65))
* **runner:** finish ssh disconnect microtask before second-SIGINT exit ([2440630](https://github.com/sebastian-software/paratix/commit/24406309c7f29c28c6503057940a242fe936f187))
* sanitize remote terminal output ([216496b](https://github.com/sebastian-software/paratix/commit/216496bca40808be8f4e3ad6fc8343a4ffd180b9))
* satisfy mount probe lint rules ([71596fa](https://github.com/sebastian-software/paratix/commit/71596fa4df0a2d404a3120c5f3a535852b2bf25d))
* scope Debian stable codename cache by connection ([d4923e0](https://github.com/sebastian-software/paratix/commit/d4923e02df18303e91315f448a0378e93f014614))
* **script:** reject all-dot script names alongside pattern check ([01112c6](https://github.com/sebastian-software/paratix/commit/01112c657cd47195217d2edfd8606bc4b69e1fa4))
* **secret-sink:** cover common credential field synonyms in cause masking ([efa45d4](https://github.com/sebastian-software/paratix/commit/efa45d4e2f5a05e2be20f863223469dcb555c7ca))
* **secret-sink:** mask additional credential field synonyms in causes ([926eb39](https://github.com/sebastian-software/paratix/commit/926eb39832825ca6889ae6b94739155c870d6335))
* **secret-sink:** release previous sudo password from sink during cache refresh ([8ec5b55](https://github.com/sebastian-software/paratix/commit/8ec5b55dd6b4d5ac2cbd17ba6fd668c55d39e60a))
* select net route IP family ([bf663ce](https://github.com/sebastian-software/paratix/commit/bf663ceb4507f5610824457e61ad5422403d7b76))
* **sftp:** hoist handleConnectionAbort to avoid TDZ in clearTimer ([17d59fd](https://github.com/sebastian-software/paratix/commit/17d59fdc277d7e7a50ded96834956edda9036bbe))
* **sftp:** release noop stream error listeners after transfer settlement ([0fd91da](https://github.com/sebastian-software/paratix/commit/0fd91da257fadea1156dc9148404b781e52e78c4))
* **sftp:** silence late SFTP wrapper errors after settle ([c811e58](https://github.com/sebastian-software/paratix/commit/c811e582c14f7b4b1c950ff7cf152fafb4b33044))
* share live-sshd-port probe to close ufw rule fail-open ([5fe6d09](https://github.com/sebastian-software/paratix/commit/5fe6d09ece7cec5cb4204cafe34b63368336b292))
* skip absent authorized keys when target is missing ([11fdec4](https://github.com/sebastian-software/paratix/commit/11fdec4bac7756562951c6f12ae5db9c84fe23d2))
* skip env merge for failed recipe child modules ([9b251f0](https://github.com/sebastian-software/paratix/commit/9b251f066517fea066cda11df47b771690b49c8b))
* skip rollback sshd restart when sshd already serves originalPort ([5431edd](https://github.com/sebastian-software/paratix/commit/5431eddb9764b3c6205a94267f0997ff3fc8000c))
* snapshot replaced net routes by identity ([39757f9](https://github.com/sebastian-software/paratix/commit/39757f9a3498d034983fe6a01c920beaddf8e5b2))
* snapshot swap file via hardlink before absent fstab update ([984c683](https://github.com/sebastian-software/paratix/commit/984c683e39fc187a4a1087ae49c0bf29150fb669))
* **ssh-helpers:** attach teardown error sink before detaching listeners ([da00895](https://github.com/sebastian-software/paratix/commit/da00895f26db055f97c6549ce6493d47a1f659f6))
* **ssh-helpers:** make connect failure handler idempotent against late error events ([acd5908](https://github.com/sebastian-software/paratix/commit/acd5908fcddb9a8a5f84ba75b1a25d10c600e0e6))
* **ssh:** abort in-flight connect when disconnect is requested ([810e279](https://github.com/sebastian-software/paratix/commit/810e27991892d4578873ad20f7311487b5985e94))
* **sshd:** accumulate rollback step errors instead of bailing on first failure ([aa14d10](https://github.com/sebastian-software/paratix/commit/aa14d104aac09c0ec11e6597748f72620a66ebd1))
* **sshd:** accumulate sshd.port restart-rollback errors per step ([85a5482](https://github.com/sebastian-software/paratix/commit/85a54825bf1282df869d69cd374b7883c1874590))
* **sshd:** allocate prospective config path via mktemp and path validation ([73ff395](https://github.com/sebastian-software/paratix/commit/73ff395fc1d462be92f130b69f4a0c0c3185f792))
* **ssh:** detect truncated stdout in remote-write hash verification ([9fdb8fc](https://github.com/sebastian-software/paratix/commit/9fdb8fcdfc230ae6935c577bfc41cf3a257417f5))
* **sshd:** leave originalConfig untouched when originalPort is not configured ([ad38db6](https://github.com/sebastian-software/paratix/commit/ad38db6e16fae9f82fad361df3f2dba897ee1c6d))
* **sshd:** probe both ssh.socket and sshd.socket when capturing socket state ([182bec7](https://github.com/sebastian-software/paratix/commit/182bec7c923bf7239dbb4c0dba9560321d2ad0a6))
* **sshd:** reload sshd after rolling back the config so the daemon picks it up ([dd6159f](https://github.com/sebastian-software/paratix/commit/dd6159f41e15c4aa54fc698b5e6a27d8ab0dcde0))
* **sshd:** roll back config and unit state when reconnect on the new port fails ([c3e9639](https://github.com/sebastian-software/paratix/commit/c3e96395f994c8c0401b9bd299468923ba48fcd9))
* **ssh:** drop stderr redirect from ssh-keyscan command ([8aaeb0f](https://github.com/sebastian-software/paratix/commit/8aaeb0f7d1fac087b6861241099a3374e5730596))
* **sshd:** serialise sshd_config read-modify-write cycles with a shared mutex ([10a2678](https://github.com/sebastian-software/paratix/commit/10a26783a3788dce0438bf3c81c7bdaced3b9525))
* **sshd:** skip rollback restart when port probe outcome is unknown ([f10a0ef](https://github.com/sebastian-software/paratix/commit/f10a0effdf7d04bc670743049e4b005619b066be))
* **sshd:** surface privilege separation directory failures as module result ([f326476](https://github.com/sebastian-software/paratix/commit/f326476ce97d831519b939190acd9fd3f7b3b48d))
* **sshd:** surface prospective config write failures structurally ([a24c3cc](https://github.com/sebastian-software/paratix/commit/a24c3cc215cd640ca4a6ac90f9c27d7f31ab535b))
* **sshd:** surface ss probe errors instead of silently returning no-listener ([2b08c2f](https://github.com/sebastian-software/paratix/commit/2b08c2f03f37a6f48ca469d27bc4a3f4fe75a74e))
* **ssh:** mask command interpolation in remaining error paths ([2c55329](https://github.com/sebastian-software/paratix/commit/2c553295b9c95483409001d3ba4d85417909d3a3))
* **ssh:** reject truncated stdout in readFile and sha256 ([d3373ad](https://github.com/sebastian-software/paratix/commit/d3373ad56377f179f5343fed7b9e1374e6b6c34c))
* **ssh:** skip temp cleanup once disconnect cleared the client ([33d4ec8](https://github.com/sebastian-software/paratix/commit/33d4ec89e35a03c8f0990830b7970932e3fa4db8))
* **ssh:** treat known host lookup errors as needs-apply during check ([20020a6](https://github.com/sebastian-software/paratix/commit/20020a698e86c04329fc3690bad015db31a753f3))
* stage file line creates before guarded publish ([b42ddbb](https://github.com/sebastian-software/paratix/commit/b42ddbbe3d15629ff0cace376e7061a53c077ab2))
* surface CommandError stdout/stderr in cause chain and bound non-Error inspect output ([56cc411](https://github.com/sebastian-software/paratix/commit/56cc4118fdcf4ead42add6f57f808f35a231a3e3))
* surface service probe failures ([cb87b6c](https://github.com/sebastian-software/paratix/commit/cb87b6c5daac500f4bfdf6ec716fef9c19ee02e3))
* surface shadow lookup failures in user check ([0a32360](https://github.com/sebastian-software/paratix/commit/0a32360521d26f6ef4da2722883b0592e4cbe0a1))
* surface sshd rollback failures ([af43295](https://github.com/sebastian-software/paratix/commit/af4329597faa45cdba090ff0d94c2be0089b324f))
* surface stale sshd_config mutex path on terminal reconnect failure ([61f78ba](https://github.com/sebastian-software/paratix/commit/61f78ba280d9555ec5af2270ea67f06fba1c187a))
* surface unit rollback remove failures ([4c5d388](https://github.com/sebastian-software/paratix/commit/4c5d388f843f1ca465a96a2ff1389c4f81aca588))
* **swap-absent-flow:** preserve snapshot when restore backup fails ([94b366e](https://github.com/sebastian-software/paratix/commit/94b366ece272d84b73e5937723b23cf45cecc07d))
* **swap-backup:** fail loudly when backup removal hits non-enoent error ([a2dcae9](https://github.com/sebastian-software/paratix/commit/a2dcae96fb88022b6581ef50205734ff449ddae1))
* **swap-file:** clean up partial fallback writes and force fsync on dd ([efb8df6](https://github.com/sebastian-software/paratix/commit/efb8df6b8fa6564f7ee254c6ec337872ad93c89f))
* **swap:** handle stat and fstab read failures as structured results ([d5915d4](https://github.com/sebastian-software/paratix/commit/d5915d408a9920ec3bd9399fdeea9288ec0a9d3b))
* **swap:** probe swap parent directory without following symlinks ([483e845](https://github.com/sebastian-software/paratix/commit/483e84549e059d4d1f16645306558510fb2383b9))
* **swap:** reactivate swap when absent flow aborts before fstab edit ([1ec6ece](https://github.com/sebastian-software/paratix/commit/1ec6ece4fb11fcd8a8678bd0593c7b90b17315cb))
* **sysctl:** mask previousValue in rollback failure diagnostics ([46e55e5](https://github.com/sebastian-software/paratix/commit/46e55e59a847c194b17792b90aec7c7a044ba0bc))
* **sysctl:** propagate persistence-file read failures from snapshot ([ce34a0a](https://github.com/sebastian-software/paratix/commit/ce34a0aff676318386f35cf091f96a1082e28d85))
* **sysctl:** refuse rollback writes through symlinked persistence files ([7869868](https://github.com/sebastian-software/paratix/commit/7869868a39b1cb62ed5d6051c8efda43f2b25210))
* **sysctl:** refuse snapshot read through symlinked persistence files ([737e009](https://github.com/sebastian-software/paratix/commit/737e009ca1ec177f332e789c715f7cdadda500be))
* **sysctl:** roll back persistence file when live reset fails on absent ([72985d2](https://github.com/sebastian-software/paratix/commit/72985d2aa05c0cf8d4cfd7403efe037236bfda01))
* **sysctl:** treat transient read errors during check as needs-apply ([eaf1b26](https://github.com/sebastian-software/paratix/commit/eaf1b260266b5180f4bcc530d4df0ebd49774891))
* **sysctl:** widen persistence file hash from 48 to 96 bits ([696cd6e](https://github.com/sebastian-software/paratix/commit/696cd6e9db73db7b1666c7036d0458e9afb915d9))
* **systemd-unit-snapshot:** refuse symlinked unit files during snapshot restore ([b2a100f](https://github.com/sebastian-software/paratix/commit/b2a100fa5b86dfb959ec609fc8e203111dfa58af))
* **systemd:** reject "." and ".." as systemd unit names ([13b1a33](https://github.com/sebastian-software/paratix/commit/13b1a33d8ca69ddbd3a89d5a9a9c811f95d80a98))
* **systemd:** surface masked-probe toolchain failures structurally ([5f1f70d](https://github.com/sebastian-software/paratix/commit/5f1f70d92e3603e4eefc3829424e6fc29ae8915e))
* **systemd:** trap rollback read errors before they shadow original failure ([726f6e5](https://github.com/sebastian-software/paratix/commit/726f6e525ca605b3cb841849b129f849280f40c0))
* **systemd:** warn when post-flag rollback skips due to upstream drift ([1307f8a](https://github.com/sebastian-software/paratix/commit/1307f8ad8a121933304120a255ea5e5ef74c138a))
* **system:** handle crlf and asymmetric quotes in os-release parser ([a1f1ddd](https://github.com/sebastian-software/paratix/commit/a1f1dddf71c231bf32ec0d2e4e794a9498c17922))
* **system:** validate ipv4 octets before reporting private ip ([b1f838e](https://github.com/sebastian-software/paratix/commit/b1f838e220eb0d361b1f1d330995441b5ce05d84))
* **system:** validate public ipv4 octets before reporting in meta ([5ba988d](https://github.com/sebastian-software/paratix/commit/5ba988da857623101753db09145ed2f453a9289c))
* **system:** validate resolved reboot host before emitting reconnect meta ([b01c532](https://github.com/sebastian-software/paratix/commit/b01c5327e5d9b053f12a581ed45e78959e4f653f))
* terminate mv options for compose config activation ([13081f3](https://github.com/sebastian-software/paratix/commit/13081f392a9e09d5f7022b9a1283f71af79ce02b))
* **timer:** distinguish toolchain failures from disabled state in probes ([757582d](https://github.com/sebastian-software/paratix/commit/757582ddacc59b76c1fea1142831a845b7ea7bbe))
* **timer:** fail when disable swallows real stop failure despite missing unit ([d510873](https://github.com/sebastian-software/paratix/commit/d5108731c587b40380fe50f73dc99892ec5c1f6a))
* **timer:** keep activation snapshot reliable when systemctl probe fails ([ec60937](https://github.com/sebastian-software/paratix/commit/ec609379fb86f4b1c9695ed54bb56bfc5956b0ea))
* **timer:** keep probe failures distinct from disable failures in absent flow ([fd03f19](https://github.com/sebastian-software/paratix/commit/fd03f197834c1982ce53e8a91d4198db08df385c))
* **timer:** reload daemon and restore activation after reload failure ([14c2242](https://github.com/sebastian-software/paratix/commit/14c224211e553d5a0d12a538f445c84338fe9bff))
* **timer:** restore activation snapshot when disable fails during absent apply ([6b7056d](https://github.com/sebastian-software/paratix/commit/6b7056d84e8ff92f4929d0a431b0fcdf4a304ea4))
* **timer:** restore activation when unit removal fails during absent apply ([575ae29](https://github.com/sebastian-software/paratix/commit/575ae29763e4053373f31b605f7c27b4704a08fc))
* tolerate unit read failures during checks ([333b2a3](https://github.com/sebastian-software/paratix/commit/333b2a327cb08e52515d18b91d9971d5cfd4009c))
* **totp:** bound base32 input size and avoid quadratic string accumulation ([9b76c6d](https://github.com/sebastian-software/paratix/commit/9b76c6d3cc5e752168f2f46cf906d35de3852c89))
* **ufw-rule-helpers:** distinguish missing from unreadable ufw show added ([98e2a38](https://github.com/sebastian-software/paratix/commit/98e2a381553ec5f38f5ea848da29df433f1aa079))
* **ufw-rule-helpers:** validate current ssh port before lockout protection ([d3936ac](https://github.com/sebastian-software/paratix/commit/d3936ac5f95f6f84fda258c8abef8bb891bac795))
* **ufw:** serialise enable critical section under a dedicated mutex lock ([667b929](https://github.com/sebastian-software/paratix/commit/667b929d0bc85c5177508ee510394083124b32ef))
* **ufw:** treat missing ufw as inactive in classifyUfwAccessOrUnknown ([61df12c](https://github.com/sebastian-software/paratix/commit/61df12c5c22d886080d0ce1b8994f562ff1cdf80))
* **ufw:** treat unreadable status as needs-apply in disabled check ([a359019](https://github.com/sebastian-software/paratix/commit/a3590193de4f8067f345386f2998284cd20346d3))
* **user:** differentiate shadow hash toolchain errors from mismatches ([0936199](https://github.com/sebastian-software/paratix/commit/0936199bf32219d2b6c1b8728b3ecde142cb1d78))
* **user:** refuse to chmod symlinked home directories ([0290685](https://github.com/sebastian-software/paratix/commit/0290685e4df9a8b21a5a1421bec84a199c61d6fc))
* **user:** require exactly seven fields when parsing passwd entries ([82d62d2](https://github.com/sebastian-software/paratix/commit/82d62d2d872f74c87e45a7f3023bc7aa0e3c9df2))
* **user:** require non-empty uid home shell when parsing passwd entries ([8606f2c](https://github.com/sebastian-software/paratix/commit/8606f2c2624f76abc4fb3d5ea6a630b915c9133b))
* **user:** structure id command failures during group comparison ([c95b778](https://github.com/sebastian-software/paratix/commit/c95b7789ca79aaabad1160b291903254be9a8e31))
* **user:** surface getent parse failures structurally ([63fb7b0](https://github.com/sebastian-software/paratix/commit/63fb7b0eef425ead6ac6f70bd4fd81d96037310d))
* **user:** verify home directory inode identity after chmod ([e383eef](https://github.com/sebastian-software/paratix/commit/e383eef9729948e52f25873764b6e307a75b606d))
* validate apt keyring directory symlinks ([bcf13d6](https://github.com/sebastian-software/paratix/commit/bcf13d65263652bda11e4ed1c25ce299bd09140d))
* validate authorized keys home paths ([bc479ca](https://github.com/sebastian-software/paratix/commit/bc479cab992de440d433f8a18c94329212ee3f5a))
* validate compose runtime in getRuntime for all check pathways ([78dd2d6](https://github.com/sebastian-software/paratix/commit/78dd2d6106ce145228770a2de26ef8bb44e6ddb9))
* validate exported server hosts ([48341b7](https://github.com/sebastian-software/paratix/commit/48341b7f4e5c65c7ce2cefb6ad73ef0cba38bedc))
* validate file block markers ([9b50cdd](https://github.com/sebastian-software/paratix/commit/9b50cddc1e222a0ef01800edda3cb8993285c9b2))
* validate file line staging paths ([8391c66](https://github.com/sebastian-software/paratix/commit/8391c6686cce9167829ab2d31f4129a0cc6f4ffe))
* validate net request HTTP methods ([ae74751](https://github.com/sebastian-software/paratix/commit/ae747512a8d20c22fde41c74dd26c7a2de593d13))
* validate release upgrade reconnect hosts ([c94a012](https://github.com/sebastian-software/paratix/commit/c94a0120bdde106a105ebf0030604e7e8c9806dc))
* validate rsync timeout option ([a56b480](https://github.com/sebastian-software/paratix/commit/a56b48003e26bc6ce16833d741f57a59338b5003))
* verify ssh directory identity during metadata update ([2c6c48f](https://github.com/sebastian-software/paratix/commit/2c6c48f4f616ccbdd334cc334b58a91469b55c40))
* verify untrusted large download contents ([144ebf4](https://github.com/sebastian-software/paratix/commit/144ebf4a4a904c435c4d4aae4a3eecac8512d669))


### Performance Improvements

* prefer non-sudo path for post-finalize sha256 verification ([3d5da65](https://github.com/sebastian-software/paratix/commit/3d5da65c89d39cd6bd268c5099e5a722e20d5df0))

## [0.10.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.9.0...paratix-v0.10.0) (2026-05-02)


### Features

* **paratix:** add cron.absent and timer.absent uninstall methods ([808ce46](https://github.com/sebastian-software/paratix/commit/808ce46f6730071fff5afb72d1499d8fe0f5981c))
* **paratix:** add timer.scheduled module for systemd timer units ([406bb01](https://github.com/sebastian-software/paratix/commit/406bb01d4a648444f7b9ea00f0fd14da1deae1aa))


### Bug Fixes

* [R-0000002] return ok from timer.scheduled apply when already in desired state ([c87c3c2](https://github.com/sebastian-software/paratix/commit/c87c3c2f1a3d87c8fb260aa8bbf05719ac266c2f))
* [R-0000003] reject newlines in randomizedDelaySec and accuracySec ([dc5eff9](https://github.com/sebastian-software/paratix/commit/dc5eff907f117896fac27f1b5b6dbb7dc7e68f55))
* [R-0000009] reject blank values for optional timer fields ([983e4bd](https://github.com/sebastian-software/paratix/commit/983e4bd3acf905066205975ccc466e11de99cdbc))
* [R-0000010] clarify timer.absent JSDoc behavior vs timer.scheduled ([be977ab](https://github.com/sebastian-software/paratix/commit/be977abce9835f0e21d6bbab6915fc6ef6ede3ff))

## [0.9.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.8.0...paratix-v0.9.0) (2026-05-01)


### Features

* **paratix:** add timeout option to package and apt upgrade modules ([3349fd9](https://github.com/sebastian-software/paratix/commit/3349fd9e58ed3379a6e8bcd619b8ccad41610af7))

## [0.8.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.7.0...paratix-v0.8.0) (2026-03-31)


### Features

* **paratix:** prefer registry digest over local image ID in quadlet.updateImage detail ([8cd91af](https://github.com/sebastian-software/paratix/commit/8cd91af816037edcde29320286d311e28938d098))

## [0.7.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.6.0...paratix-v0.7.0) (2026-03-31)


### Features

* **paratix:** show new image ID in quadlet.updateImage output ([0161488](https://github.com/sebastian-software/paratix/commit/01614889965a7f066fa4be3f9fee3be8420ee751))

## [0.6.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.5.0...paratix-v0.6.0) (2026-03-27)


### Features

* **paratix:** add environmentFiles and healthcheck support to quadlet.container ([31b9fdf](https://github.com/sebastian-software/paratix/commit/31b9fdf9675035cbd712860ebeffdd1775a29bda))
* **paratix:** add quadlet.updateImage module for targeted container image pulls ([508cb3e](https://github.com/sebastian-software/paratix/commit/508cb3e1e56b6e9c251f6f8d08b97d4373df414c))
* **paratix:** detect disk-full condition on zero-byte write failures ([4e24c99](https://github.com/sebastian-software/paratix/commit/4e24c991089fb06846ace61459361acfe9cbe95f))
* **paratix:** extend quadlet.container with complete field coverage and extract helpers ([2c7e807](https://github.com/sebastian-software/paratix/commit/2c7e8075a142e36791ec56191a55997324d0c3e3))

## [0.5.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.4.0...paratix-v0.5.0) (2026-03-24)


### Features

* **paratix:** add chmod and chown file modules ([b45cc59](https://github.com/sebastian-software/paratix/commit/b45cc5974500f5c671d1b8dd905ac904838b6a44))
* **paratix:** add file-backed swap module ([b9b2fbc](https://github.com/sebastian-software/paratix/commit/b9b2fbc80e17362b94bd8aacb0d854affccaff36))
* **paratix:** add guide dots to nested recipe output ([d9d6530](https://github.com/sebastian-software/paratix/commit/d9d6530d319d826917d60e44936a51f401e36a26))
* **paratix:** add podman quadlet container module ([401c869](https://github.com/sebastian-software/paratix/commit/401c869a7e9d13e19ed00a7b2e755e62b36cb44a))
* **paratix:** append git hash to cli display version ([563a8cf](https://github.com/sebastian-software/paratix/commit/563a8cfbf9e2841b2492e7052bfc7dcc2f60690b))
* **paratix:** improve compose systemd unit generation ([256fbf3](https://github.com/sebastian-software/paratix/commit/256fbf3c60a3d264d74ebed05eb924e25374b5d2))


### Bug Fixes

* **paratix:** increase contrast for recipe guide dots ([427a315](https://github.com/sebastian-software/paratix/commit/427a3153b928ef9df82f77c82916c12f9b79e464))
* **paratix:** recover compose units after empty atomic writes ([58d2e73](https://github.com/sebastian-software/paratix/commit/58d2e7308aa86e48dd71998a91f5a0d380b1cf6b))
* **paratix:** refine recipe guide dot rendering ([7ebfdb2](https://github.com/sebastian-software/paratix/commit/7ebfdb28ba1e32854fb72271b67105487c1a9d0e))
* **paratix:** reject empty remote files after sftp writes ([ae5ac6d](https://github.com/sebastian-software/paratix/commit/ae5ac6daa6a0f95a040ed95d4b84852b538dcddd))
* **paratix:** replace full matched lines in file.line ([f9d240b](https://github.com/sebastian-software/paratix/commit/f9d240b2e0971a98e26afd833898ae5675bdf8fb))
* **paratix:** reset compose systemd targets before rewrite ([af172d6](https://github.com/sebastian-software/paratix/commit/af172d65ee18fd2f4169665792edb9f5c2bfd029))
* **paratix:** validate generated compose systemd units ([0706be3](https://github.com/sebastian-software/paratix/commit/0706be30634cbfc1fc6d6e62dd347f896109d682))
* **paratix:** verify remote write sizes and recover via shell ([83ca524](https://github.com/sebastian-software/paratix/commit/83ca5248a7281fc9fed5042c50140879c13633e6))

## [0.4.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.3.0...paratix-v0.4.0) (2026-03-24)


### Features

* **paratix:** add host-state guards and ufw disable module ([29e27d0](https://github.com/sebastian-software/paratix/commit/29e27d06a233d8757d9a028e0e8fb0d8c8fc5391))

## [0.3.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.2.0...paratix-v0.3.0) (2026-03-24)


### Features

* **repo:** trigger release-please minor release ([013cd08](https://github.com/sebastian-software/paratix/commit/013cd08cefe4adc24c6a4234ad23cd9581b5bbaf))

## [0.2.0](https://github.com/sebastian-software/paratix/compare/paratix-v0.1.0...paratix-v0.2.0) (2026-03-24)


### Features

* add apt.key, apt.repository, and apt.debconf modules ([6705d47](https://github.com/sebastian-software/paratix/commit/6705d474b935b6be2a9690d52904d487aca6e307))
* add archive module for tar/zip extraction with upload support ([41689ba](https://github.com/sebastian-software/paratix/commit/41689bae1bdf00a40186f026949f2f10482a3bc8))
* add compose module for Docker/Podman Compose stack management ([fb6ba11](https://github.com/sebastian-software/paratix/commit/fb6ba117f860b37f1d3cec681f6636fdec62fef7))
* add cron module for idempotent crontab job management ([618b616](https://github.com/sebastian-software/paratix/commit/618b616f0718f216d3bacc422f41e6a9a6effdb2))
* add distro-agnostic package module, refactor apt to focus on Debian config ([cfd3e76](https://github.com/sebastian-software/paratix/commit/cfd3e76bf811e2c2fc62b9d22e76cbc109575f70))
* add download module for URL and GitHub release asset fetching ([065ebf1](https://github.com/sebastian-software/paratix/commit/065ebf1d4c517cf49c31c1b18e72727330620f4e))
* add file.assemble, file.block, file.properties, file.replace, and file.stat modules ([d52bd4e](https://github.com/sebastian-software/paratix/commit/d52bd4e0a294da3e5497eb87b94448773e35638f))
* add git module for idempotent repository cloning and updates ([db945f1](https://github.com/sebastian-software/paratix/commit/db945f1e7e23485913d740468ba44bf8a36a63b9))
* add graceful SSH shutdown on SIGINT/SIGTERM with correct exit codes ([4c6fb96](https://github.com/sebastian-software/paratix/commit/4c6fb9684c463ac61179ba998f5105f241e67074))
* add guardedWriteFile to prevent lost updates from concurrent file modifications ([cd15268](https://github.com/sebastian-software/paratix/commit/cd152681454a5ab0296e28eea90b9e1a7dbefd41))
* add HostKeyVerificationError and propagate it immediately instead of trying next port ([021f586](https://github.com/sebastian-software/paratix/commit/021f5867ff72a7d9b5ce0086322e31a6ccb2de27))
* add in-memory host key cache as fallback when disk persist fails ([e01eebf](https://github.com/sebastian-software/paratix/commit/e01eebfd46dac61847bd7c429286504cab3c85f4))
* add maxReconnectAttempts option to cap SSH reconnection retries ([d9c5804](https://github.com/sebastian-software/paratix/commit/d9c5804194dcf42a2c303a8f367534716c3fd135))
* add missing sub-modules for download, net, and system ([097c0b7](https://github.com/sebastian-software/paratix/commit/097c0b768a159a3d68877e3cad9ddc3782e3802e))
* add mount module for filesystem mounts, tmpfs, and fstab persistence ([9f261b6](https://github.com/sebastian-software/paratix/commit/9f261b6984e3bec4530b2a69baefe5c86f06bbfd))
* add net module for hosts, interface, resolv.conf, and route management ([e9b7917](https://github.com/sebastian-software/paratix/commit/e9b7917936dc1349802a5fbabbef8627454e27f6))
* add op module for 1Password secret resolution and built-in TOTP generator ([37ce284](https://github.com/sebastian-software/paratix/commit/37ce2843cbfa6acd197b229a8eb8217c7379d2a5))
* add optional mode parameter to uploadFile and writeFile for remote chmod ([cc5499e](https://github.com/sebastian-software/paratix/commit/cc5499e5fe6d66e73a3b281c3ea9ff1e0b98afdc))
* add releaseUpgrade module for Debian/Ubuntu major version upgrades ([b62e6de](https://github.com/sebastian-software/paratix/commit/b62e6de9ddd5582d448b3c3d189df14100fcf9b0))
* add rsync module for local-to-remote file synchronization ([6243067](https://github.com/sebastian-software/paratix/commit/62430675a8a177c0a012819c18c11d87ac71d6de))
* add runtime validation for CLI server definition imports ([bc69db1](https://github.com/sebastian-software/paratix/commit/bc69db1a32f0189164a47a25878ac23ffa357f3b))
* add script module for one-time local script execution on remote hosts ([2ca6f2e](https://github.com/sebastian-software/paratix/commit/2ca6f2e7add0dacae54e661f874488cf2c0487dc))
* add service.facts module for systemd service status collection ([0e76f5c](https://github.com/sebastian-software/paratix/commit/0e76f5c4a377b2d3c264e0ed0aa13bb5e38cbd99))
* add SHA-256 integrity verification to download.large ([ea70a38](https://github.com/sebastian-software/paratix/commit/ea70a38755553a8cc194b10b7e3aaf03e09982aa))
* add sliding-window stream masker for cross-chunk secret masking in live output ([a718043](https://github.com/sebastian-software/paratix/commit/a7180436adecadde222941016ee5cee2d85c0281))
* add SSH agent authentication as alternative to private key files ([452d2a5](https://github.com/sebastian-software/paratix/commit/452d2a503f5185edb95eee44f816cb86b2133fb6))
* add SSH host key verification against ~/.ssh/known_hosts ([528274f](https://github.com/sebastian-software/paratix/commit/528274fe17628e5a09ebe711603cc4c7dfd038c3))
* add ssh module for authorized_keys and known_hosts management ([6488f6e](https://github.com/sebastian-software/paratix/commit/6488f6e0a515a3c6da185ad090702714221d286a))
* add strict mode and raw modifier to template engine ([c59ee36](https://github.com/sebastian-software/paratix/commit/c59ee3646fe935e79177ce53c784bb98a35925e0))
* add structured error reporting with cause chain and --verbose stack traces ([4cbe57a](https://github.com/sebastian-software/paratix/commit/4cbe57aac5609bd739485fd2961aea5efc0f8720))
* add sysctl module for kernel parameter management with persistence ([04f6e6c](https://github.com/sebastian-software/paratix/commit/04f6e6c74c3934c0f12db0855908bc024006dc38))
* add system module with reboot and uptime, handle reconnect after reboot ([21a63ad](https://github.com/sebastian-software/paratix/commit/21a63ad2e0c276b797769dd35ad34f783ddb7a63))
* add systemd module for unit files, masking, and daemon-reload ([161fbab](https://github.com/sebastian-software/paratix/commit/161fbabe12287626d32f3e3cca125fb5106f4b28))
* add template modifier support with shell quote via {{key|shell}} syntax ([5935c06](https://github.com/sebastian-software/paratix/commit/5935c06be6d51f5aed8f48e841e329af5653a8f2))
* add timeout to SFTP transfers to prevent indefinite hangs ([580c3e2](https://github.com/sebastian-software/paratix/commit/580c3e27fcc6c61cfe0ff77b85912752c9cfdb05))
* check sudo availability before probing and return needsPassword from sudoCommand ([0dea7c8](https://github.com/sebastian-software/paratix/commit/0dea7c8473037a18a116f036c4de47a5177c4b5d))
* default ssh host verification to strict mode ([a51c70e](https://github.com/sebastian-software/paratix/commit/a51c70e046dade6725bc06d30be362a37b4c3f24))
* enable strict template mode by default to require explicit modifiers ([28c8d28](https://github.com/sebastian-software/paratix/commit/28c8d281e1e0f7e944686e882f727a331ed2e4cb))
* implement core Paratix framework with modules and CLI ([ee12559](https://github.com/sebastian-software/paratix/commit/ee125596b8291ecde33be490c7d534c1d799e144))
* implement recipe check() to skip apply when all children are ok ([11c7ca9](https://github.com/sebastian-software/paratix/commit/11c7ca977bc95c5fcde6b6df8a4754c5d01b7ff5))
* inject package version at build time via PACKAGE_VERSION define ([030f5f0](https://github.com/sebastian-software/paratix/commit/030f5f0c5cfb985c1497e8542daa84b38dd29c4b))
* make rsync StrictHostKeyChecking configurable with accept-new default ([73eb094](https://github.com/sebastian-software/paratix/commit/73eb094fab6039350ce1038998afea37ad0e1bf9))
* **paratix:** add explicit signal flush checkpoints ([73a5add](https://github.com/sebastian-software/paratix/commit/73a5add93f0b48ca626b1e1f2979bf56c0b749be))
* **paratix:** add first-run cli bootstrap flag ([c043cb6](https://github.com/sebastian-software/paratix/commit/c043cb660d0c0c95b5cb2216e32c0b5f68a6ea9a))
* **paratix:** add first-run stop staging boundary ([627b24d](https://github.com/sebastian-software/paratix/commit/627b24d504eeb341acd8b4b8681080952034f333))
* **paratix:** add real SSH integration test harness ([378aed1](https://github.com/sebastian-software/paratix/commit/378aed1ec327e06a9f56a2b8e01b0c6294bad929))
* **paratix:** add typed module meta entries ([4fc264e](https://github.com/sebastian-software/paratix/commit/4fc264e48b448e1e6fc8e01fab0539f290839711))
* **paratix:** compact package module cli output ([aa60b90](https://github.com/sebastian-software/paratix/commit/aa60b9084ded2da533e0c0148879d3827d8abfb0))
* **paratix:** export compose net and script modules ([e854764](https://github.com/sebastian-software/paratix/commit/e8547643222c4b940ae25db326aad85b73fa0f34))
* **paratix:** indent nested recipe cli output ([82f3ced](https://github.com/sebastian-software/paratix/commit/82f3ced6fafb7c5b59541a805c8ed67cc948d4b1))
* **paratix:** print cli ascii header ([b239ec5](https://github.com/sebastian-software/paratix/commit/b239ec5a0efeb76d69f8d176a98de8328cf83689))
* **paratix:** print run context before bootstrap ([f86c564](https://github.com/sebastian-software/paratix/commit/f86c564a058f81874514826bacef5fee05e55a75))
* **paratix:** reuse verified session host keys for rsync ([a4b51f0](https://github.com/sebastian-software/paratix/commit/a4b51f0371d1bb26cb853e7bd2ae1c4210f1d122))
* **paratix:** show live spinner for running modules ([6b2bfd2](https://github.com/sebastian-software/paratix/commit/6b2bfd269bb97c6d03531713d5db181f82629a90))
* **paratix:** support custom ports in ssh.knownHosts ([eeb957d](https://github.com/sebastian-software/paratix/commit/eeb957d732e5f6bbd663ad17cb22a9108126bf91))
* pass null instead of SSH connection for local modules ([8b2faa6](https://github.com/sebastian-software/paratix/commit/8b2faa6c1c306b9d73e5b10f5bb42e9d899d0fef))
* pass SSH agent socket to rsync transport via IdentityAgent flag ([3a7f97b](https://github.com/sebastian-software/paratix/commit/3a7f97bc80c16ac0d1445294ccb83d40e9f064ba))
* pin host key on first connection and reject changes on reconnect ([259f145](https://github.com/sebastian-software/paratix/commit/259f14575953c34826b5297ee315276542e856b1))
* print command output on failure in command.shell module ([19d22c1](https://github.com/sebastian-software/paratix/commit/19d22c1985078d6ed4612991010ba85e56568376))
* **repo:** add full paratix integration check path ([5b7b16e](https://github.com/sebastian-software/paratix/commit/5b7b16ebc6770e99e3da8e432f279467d1e1bfef))
* show actionable error when tsx is missing for TypeScript playbooks ([ff7412e](https://github.com/sebastian-software/paratix/commit/ff7412e49dea9e3ec301b88af64f4c71a4bafafe))
* show SSH key fingerprint warning when accepting new host keys ([b4a6460](https://github.com/sebastian-software/paratix/commit/b4a646072fd6dc23d7b7967851e8bdfbfc791d4c))
* stop recipe execution after shutdown signal ([579be4e](https://github.com/sebastian-software/paratix/commit/579be4ecdb0e9d69832696e0ed4821d749589e11))
* support dry-run mode for recipe modules ([11ee6d3](https://github.com/sebastian-software/paratix/commit/11ee6d3f752fce31f9daa1ad441ca208d22ce6f9))
* support escape sequences and inline comments in dotenv parser ([fa8305a](https://github.com/sebastian-software/paratix/commit/fa8305aaca45aac941c89a15677cb7012a6019e2))
* support passwordFallback for SSH agent authentication path ([9a26acd](https://github.com/sebastian-software/paratix/commit/9a26acdfe22c7e80cb219470563cfe6ad81f058a))
* support SHA256 and SHA512 algorithms in TOTP code generation ([cf70ad8](https://github.com/sebastian-software/paratix/commit/cf70ad8f1a2815a4f3be54edfffc4ecaabf3c01f))
* truncate error output and thread --verbose flag for full details ([0b8aac9](https://github.com/sebastian-software/paratix/commit/0b8aac9de7b7efff3a7a34c62a959ba582a1f737))
* use SFTP upload for large writeFile payloads exceeding 64 KB ([865e6b6](https://github.com/sebastian-software/paratix/commit/865e6b60c6632ba361738252dadedbcc4ac88988))
* validate sshd config with sshd -t and rollback on failure before restart ([167e10e](https://github.com/sebastian-software/paratix/commit/167e10e4899ddd3929d78a828c29124102cde7d7))
* validate URL scheme in download.url and download.large to allow only http/https ([cf79db4](https://github.com/sebastian-software/paratix/commit/cf79db4aaee86e2925c90fe3f0461497e7134cd0))


### Bug Fixes

* abort reconnect immediately on SSH connection closed error ([24cd927](https://github.com/sebastian-software/paratix/commit/24cd927d800fbbc0dd505a459552304bcec88e6d))
* add missing readStream error handlers in sftp and clean up test lint suppressions ([b3953d4](https://github.com/sebastian-software/paratix/commit/b3953d4d74c8cbab384623a59825e69f2e36987c))
* add timeout to execRaw to prevent hanging on unresponsive commands ([2f3d757](https://github.com/sebastian-software/paratix/commit/2f3d757357f7c05cb870463b1544e65041cbdb38))
* apply chmod on temp file before mv to avoid brief window with wrong permissions ([f8b676c](https://github.com/sebastian-software/paratix/commit/f8b676cb9e392e714b29816e42a79d5c283b2755))
* apply CLI --env overrides after definition.env for correct priority ([240678d](https://github.com/sebastian-software/paratix/commit/240678d5a8c72368bc649ac94c5626dec98bbfe3))
* avoid sudo-owned temp files in ssh transfers ([7e10104](https://github.com/sebastian-software/paratix/commit/7e101048b0b2ec625138c9a271999d3c14596695))
* await host key persistence before returning from connect to ensure disk write completes ([7965351](https://github.com/sebastian-software/paratix/commit/79653517561fc00b2e1a19d115f625f3474e0958))
* break module loop early when shutdown signal is received ([11a52af](https://github.com/sebastian-software/paratix/commit/11a52afa2be2347f7f1932a1d8359cd156d2a0dd))
* cache detected package manager per SSH connection to avoid repeated roundtrips ([cb599ae](https://github.com/sebastian-software/paratix/commit/cb599aeb97b0a3fbd2fbde95c8d80afc2bbe9744))
* call addPort before restarting sshd to allow reconnect on new port ([e82a03a](https://github.com/sebastian-software/paratix/commit/e82a03a4b747b369745675726521774254d1c7d0))
* cap reconnect backoff sleep to remaining time before deadline ([693c0a1](https://github.com/sebastian-software/paratix/commit/693c0a19665c1cee2e9ec9fd8717c3fc4b2c1689))
* catch and report signal errors instead of crashing the recipe ([fec43c2](https://github.com/sebastian-software/paratix/commit/fec43c2a6e610edc8b58a537d98a1863529af817))
* catch recipe apply() exceptions to prevent playbook crash ([e260b6e](https://github.com/sebastian-software/paratix/commit/e260b6e31a408e4ac8eea893a5546ecc8fbc0f04))
* clean up remote temp file in downloadFile on SFTP failure ([a966c9b](https://github.com/sebastian-software/paratix/commit/a966c9b9b8eca105605d78e8f7f23601e0837cac))
* clean up remote tmp file in uploadFile on mv failure ([5fe2d31](https://github.com/sebastian-software/paratix/commit/5fe2d31fe49c9b90cce7886b39ea6135ddc12081))
* clean up remote tmp file in writeFile finally block ([2204397](https://github.com/sebastian-software/paratix/commit/2204397d2099202987c2ff33f286911e6779b08c))
* compare shadow hash before re-applying user password ([1c2900e](https://github.com/sebastian-software/paratix/commit/1c2900e199fe9a4f4fd4051110385ee0c3f6ce8d))
* configure pending dpkg state before apt upgrade ([a55a309](https://github.com/sebastian-software/paratix/commit/a55a309ea0cbc38fb6854e50fc2647142a6b5dcd))
* correct homepage URL domain from .de to .com ([f0dfc27](https://github.com/sebastian-software/paratix/commit/f0dfc278127c8f326371d7d077298499bdcd87ed))
* count failed signals in stats by incrementing before try block ([5ab7a9e](https://github.com/sebastian-software/paratix/commit/5ab7a9e6699575b15ecef7c43f036ec519b1acb5))
* create ssh temp files next to destination paths ([fb17b70](https://github.com/sebastian-software/paratix/commit/fb17b701380ec30cf9e87cf08c0c55e309af7c73))
* defer template file read to check/apply time for fresh content ([3a97797](https://github.com/sebastian-software/paratix/commit/3a9779780de683af1fdca1496b2cbedecbb355bb))
* destroy counterpart streams and prevent double-reject in sftp error handlers ([ddae78d](https://github.com/sebastian-software/paratix/commit/ddae78d1dce05c8baa934707a7796a777e5b96fb))
* enforce restrictive permissions on ssh temp uploads ([472be81](https://github.com/sebastian-software/paratix/commit/472be815fe0d7f5cdca1d99acd2d7e30c86aa75d))
* guard SFTP close handlers with settled flag to prevent resolve after reject ([34d55a8](https://github.com/sebastian-software/paratix/commit/34d55a885a2c5a6657381d1a1c62ead57a350beb))
* handle stream error events in collectStreamOutput to prevent hanging promises ([0f39f81](https://github.com/sebastian-software/paratix/commit/0f39f81a1232cf78723838f32df51ec6029ec169))
* harden authorized_keys rewrites against symlink attacks ([a70c40b](https://github.com/sebastian-software/paratix/commit/a70c40b76367e55cbdcd396fb13797ea11c22740))
* honor hashed and revoked known_hosts entries ([9d69903](https://github.com/sebastian-software/paratix/commit/9d6990371660e9875bf40fcf86b7c96323838d01))
* improve host key persist failure warning with actionable context ([6f09c01](https://github.com/sebastian-software/paratix/commit/6f09c011faf1af6c0be7be8b27e4d9b45ec2d8d1))
* improve invalid URL error message to mention expected http/https scheme ([ec3476a](https://github.com/sebastian-software/paratix/commit/ec3476a049e5f0bbd739cf21275313b5f927c6b0))
* improve reconnect error message to include port and firewall hint ([f063fc8](https://github.com/sebastian-software/paratix/commit/f063fc8e1474596f1d64c3f251332a1c11311c9d))
* include both attempt count and timeout in reconnect error message ([d484f45](https://github.com/sebastian-software/paratix/commit/d484f45b9139a3cb30321eb9ad93aa1db53fb4ae))
* log error message before returning failed status in op.resolve catch block ([7d0ae46](https://github.com/sebastian-software/paratix/commit/7d0ae46cceae19f0044d8042a31083b0e83c1d77))
* log warnings when remote temp file cleanup fails in upload/writeFile ([1d848e6](https://github.com/sebastian-software/paratix/commit/1d848e6614ffa0d47f13131cc142c64ec923bb3f))
* mask longer secrets first to prevent partial replacement of overlapping substrings ([49d499a](https://github.com/sebastian-software/paratix/commit/49d499add40dfc4713c071d0909dc95042bc92ae))
* mask secrets in command timeout error messages ([88bbd77](https://github.com/sebastian-software/paratix/commit/88bbd772243d1532d1a5ad7605c2ed1a3b52324d))
* mask secrets in live stdout/stderr output during command execution ([b839e4d](https://github.com/sebastian-software/paratix/commit/b839e4d880db4553548829d1a87b6cdb985d2ce5))
* mask secrets in resolved stdout/stderr on successful exit ([1e2e60f](https://github.com/sebastian-software/paratix/commit/1e2e60fc8e6d270e4aeb9ed56ce7f5efe8f1be12))
* mask shell-quoted secrets in ssh output ([bc9e1c6](https://github.com/sebastian-software/paratix/commit/bc9e1c648afe975fc59106d26ff307e8bf4f7e90))
* mask sudo password in probeSudo error messages ([c28c9b2](https://github.com/sebastian-software/paratix/commit/c28c9b2debc19458448c8490110a59c08db46adf))
* mask sudo password in temp file cleanup error messages for uploadFile and writeFile ([0bddf32](https://github.com/sebastian-software/paratix/commit/0bddf322430fdce4021cc3f9eed119b9baa2478d))
* mask URL-encoded variants of secrets in addition to raw values ([6c17434](https://github.com/sebastian-software/paratix/commit/6c17434bad89f11f5c83c1fed6d2a8677a733c30))
* move addPort after sshd restart to avoid registering port on failure ([386baac](https://github.com/sebastian-software/paratix/commit/386baac56f0d709b188a98b9e04ed728b11ef278))
* move hexHashesEqual to fileHelpers, use in assemble, and reject null bytes in header values ([2f86055](https://github.com/sebastian-software/paratix/commit/2f860559c19a000bf4277885fcbde562e405d0bb))
* **paratix:** abort bootstrap prompts on shutdown ([6153949](https://github.com/sebastian-software/paratix/commit/61539499a3eac8073c81e8f8876f9a0b4a86085b))
* **paratix:** accept matching known_hosts trust anchors ([7a434dd](https://github.com/sebastian-software/paratix/commit/7a434dd5b9a8314fc0cb58e56d0331ebf7b11732))
* **paratix:** add structured failures to apt archive and compose ([e7e59e2](https://github.com/sebastian-software/paratix/commit/e7e59e2c0043958c379548590de71aca74481387))
* **paratix:** allow password fallback without ssh agent ([521c622](https://github.com/sebastian-software/paratix/commit/521c622c4da7746cc7ffcce1ff368790847b6c46))
* **paratix:** always execute op.resolve modules ([d56b6f4](https://github.com/sebastian-software/paratix/commit/d56b6f427e57be59f4c259de70f9f09ec84e83d5))
* **paratix:** annotate recipe child exceptions ([6cff9a4](https://github.com/sebastian-software/paratix/commit/6cff9a45b8a635c62d99dede38c30e57a087bebe))
* **paratix:** avoid counting shutdown interruptions as failures ([0b2ae0d](https://github.com/sebastian-software/paratix/commit/0b2ae0d219737e15b0955ac9f2d0bfc3909c10ba))
* **paratix:** avoid duplicate authorized_keys entries ([570d88b](https://github.com/sebastian-software/paratix/commit/570d88b0bb642e3f73e6a1c8149cfa164e482099))
* **paratix:** await async cli command parsing ([7221f4c](https://github.com/sebastian-software/paratix/commit/7221f4ccd01e8ed731a6a56d0761641b28d7d849))
* **paratix:** await deferred host key persistence ([df66564](https://github.com/sebastian-software/paratix/commit/df66564f09b783e5b93e70e6be067d8d38c77dd2))
* **paratix:** bracket ipv6 rsync destinations ([5bf07d1](https://github.com/sebastian-software/paratix/commit/5bf07d1f17e24b56eb2d8706307565d619895684))
* **paratix:** centralize and harden ssh config validation ([45e1e52](https://github.com/sebastian-software/paratix/commit/45e1e526c4fe5150406ef9ad8801f88a3ef676ca))
* **paratix:** centralize module failure diagnostics ([9ce4569](https://github.com/sebastian-software/paratix/commit/9ce4569dcdf3595715793c23166d4129111f5772))
* **paratix:** clarify env override precedence ([23c303a](https://github.com/sebastian-software/paratix/commit/23c303a7da73af143df5368113c4bf0e0b004af6))
* **paratix:** compare user supplementary groups correctly ([3775d88](https://github.com/sebastian-software/paratix/commit/3775d88b52556e2d3e261747453d9c5092b1e0d0))
* **paratix:** create /run/sshd before config validation ([eaf42bb](https://github.com/sebastian-software/paratix/commit/eaf42bb039e2210b8727ae52ecdbadb2a934e14a))
* **paratix:** detect direct cli execution through symlinks ([c385431](https://github.com/sebastian-software/paratix/commit/c38543105b5fd3862f49db8faac1a32873e72b19))
* **paratix:** disable ssh.socket before restarting sshd ([9f94f34](https://github.com/sebastian-software/paratix/commit/9f94f343edd354525c43360e45dde6b7f3ea59cc))
* **paratix:** expand ssh private key home paths ([f86bd2b](https://github.com/sebastian-software/paratix/commit/f86bd2b602c8dfbb461199c957b984a635ada0e5))
* **paratix:** extend centralized module failure helpers ([9b322c5](https://github.com/sebastian-software/paratix/commit/9b322c5963fda5acd2281c4bd0974741f0f1b55d))
* **paratix:** extend structured failures across core modules ([3e8ba26](https://github.com/sebastian-software/paratix/commit/3e8ba26bcc2e2bafb95668d86e5c9f96af2d6a01))
* **paratix:** fail closed on unresolved authorized_keys homes ([cb69ac8](https://github.com/sebastian-software/paratix/commit/cb69ac8c97e6306d1348220d466fd80fb0fa15c5))
* **paratix:** fail file.line apply when match is missing ([c31df8e](https://github.com/sebastian-software/paratix/commit/c31df8e5ed2eb0ea6adc757613a71f6adaf29f3d))
* **paratix:** handle missing authorized_keys in checks ([123bc24](https://github.com/sebastian-software/paratix/commit/123bc249ece5a1e5874c83264428554498610741))
* **paratix:** handle sftp download finalize failures ([9afebbc](https://github.com/sebastian-software/paratix/commit/9afebbc01729be7c6cbde36d5e7d7bfd57e7c8f4))
* **paratix:** handle shutdown during runner startup ([e3908b0](https://github.com/sebastian-software/paratix/commit/e3908b00e0db5059f5b97a305ffc8da680a3f11e))
* **paratix:** harden large download flag validation ([171ae15](https://github.com/sebastian-software/paratix/commit/171ae15b0af78c222f9b5de923b934a0fe0fcd2c))
* **paratix:** honor dry-run blockers in recipes and runs ([87eff18](https://github.com/sebastian-software/paratix/commit/87eff1842088f2d7255c48cb158f16067acf95ef))
* **paratix:** isolate ssh runtime state from config ([d6f3d96](https://github.com/sebastian-software/paratix/commit/d6f3d9633982ca03f255174faec4e5468c6327f3))
* **paratix:** keep status spacing for wide module names ([2c73fdf](https://github.com/sebastian-software/paratix/commit/2c73fdfc21c27d75d54657595beded2f3a568a5d))
* **paratix:** match file.line checks by exact lines ([405dc8c](https://github.com/sebastian-software/paratix/commit/405dc8c32e7ec7b49f72ff86665a0c36d1091da9))
* **paratix:** match known_hosts keys across algorithms ([ec706fd](https://github.com/sebastian-software/paratix/commit/ec706fd18975141cc889d41801bb7557c92e5e68))
* **paratix:** normalize undefined ssh close codes ([56ca87b](https://github.com/sebastian-software/paratix/commit/56ca87bb0fa677dd5d8cb1924c3a55a54e20837e))
* **paratix:** pass null to local recipe signals ([ad47f3a](https://github.com/sebastian-software/paratix/commit/ad47f3a9ee57d41855f6ffa0ff287c6f829d84ea))
* **paratix:** persist only verified known_hosts keys ([9626c8c](https://github.com/sebastian-software/paratix/commit/9626c8c15b6eddb0be8fbe3755c32482e021b9fe))
* **paratix:** preserve builtin failure details ([2c87cc4](https://github.com/sebastian-software/paratix/commit/2c87cc4737ab05c51cef7e2da2946345b8bd4da6))
* **paratix:** preserve conditional dry-run module semantics ([169aa0e](https://github.com/sebastian-software/paratix/commit/169aa0e5bac00861d7e44e7c2c84916fe2bf6172))
* **paratix:** preserve download errors on cleanup failure ([a3bfd5e](https://github.com/sebastian-software/paratix/commit/a3bfd5ebf0185a500ebc0f80fbf95894791925c8))
* **paratix:** preserve failed recipe signal status ([f3969a8](https://github.com/sebastian-software/paratix/commit/f3969a892453e3062059eaf5cc7da9b83735ab7f))
* **paratix:** preserve hosts file mode on writes ([99a93bb](https://github.com/sebastian-software/paratix/commit/99a93bbe06db1cb345d481b012c9d6b8fe92c5f5))
* **paratix:** preserve verbose dry-run recipe diagnostics ([1e0405f](https://github.com/sebastian-software/paratix/commit/1e0405f11cbf9af89690b8384fe310b23d62d5dd))
* **paratix:** print final module status after meta handling ([b3892a1](https://github.com/sebastian-software/paratix/commit/b3892a166a2cb0d3cac4fc527cc252a3421cc5fb))
* **paratix:** print verbose recipe child diagnostics ([97fb8d3](https://github.com/sebastian-software/paratix/commit/97fb8d36d70e83cfc02a2730315a1a00bccdd4ea))
* **paratix:** print verbose stacks for plain errors ([ef06f83](https://github.com/sebastian-software/paratix/commit/ef06f83ec856ff658462a73410b893b72c643b9c))
* **paratix:** probe sudo lazily on first command ([5bdfe4c](https://github.com/sebastian-software/paratix/commit/5bdfe4cf4b2ddf9ac422bdd9113a8d6c92f4a7d4))
* **paratix:** process recipe child control-plane meta eagerly ([105b34f](https://github.com/sebastian-software/paratix/commit/105b34f5afebdb929d814bbd9048fd064a946034))
* **paratix:** propagate dry-run meta producers ([924cdba](https://github.com/sebastian-software/paratix/commit/924cdba1a6a91daa394fe739cc7932150e3e5e51))
* **paratix:** propagate service facts in dry runs ([e0773d9](https://github.com/sebastian-software/paratix/commit/e0773d9418510848a1c71fda891ed98271df5778))
* **paratix:** propagate signal failures in recipes ([acc6320](https://github.com/sebastian-software/paratix/commit/acc6320ade5b3379064c6d5040f04251c7e579cc))
* **paratix:** propagate signal meta across signal runs ([4cf8e1e](https://github.com/sebastian-software/paratix/commit/4cf8e1efe73731c224e56c8b3362d91c29cd2eec))
* **paratix:** propagate verbose diagnostics into recipes ([73bb13f](https://github.com/sebastian-software/paratix/commit/73bb13f8ec07b0b9fce758cdfc9f25510170d843))
* **paratix:** refine recipe cli alignment and headers ([0d1ff9f](https://github.com/sebastian-software/paratix/commit/0d1ff9fed4499146167da0100360e7e70211192b))
* **paratix:** reject destructive file.absent paths ([ad4425f](https://github.com/sebastian-software/paratix/commit/ad4425f0a61266c10711ef9e42637f436d3cd535))
* **paratix:** reject malformed totp numeric parameters ([81da2a3](https://github.com/sebastian-software/paratix/commit/81da2a344c7232fbf2c067cda99fda1c64a79fc3))
* **paratix:** reject rsync password-auth sessions ([f160965](https://github.com/sebastian-software/paratix/commit/f160965075240d37e81032188574772b21c6fbd4))
* **paratix:** reload sshd after config changes ([bdb737d](https://github.com/sebastian-software/paratix/commit/bdb737d394b569bf72f37690ec7868a57d3f3c0b))
* **paratix:** report system reboot command failures ([65b5bc1](https://github.com/sebastian-software/paratix/commit/65b5bc119fccf2b39e9c938cb76989c366071e06))
* **paratix:** require explicit modes for remote file writes ([127a792](https://github.com/sebastian-software/paratix/commit/127a792cbea9402a4e5f0d401705f3314036cec4))
* **paratix:** resolve distro-specific ssh service units ([5eadc84](https://github.com/sebastian-software/paratix/commit/5eadc8434d9c364250bb0a1fb2afc52216f835e7))
* **paratix:** restrict download redirects by protocol ([e1173e1](https://github.com/sebastian-software/paratix/commit/e1173e175f8d5b41bcf53f459e6a81e42ccb418b))
* **paratix:** run pending signals after first-run stop ([71b69c3](https://github.com/sebastian-software/paratix/commit/71b69c351594aabaf0afacee8676746a35d39818))
* **paratix:** scope archive markers by destination ([9bebe0f](https://github.com/sebastian-software/paratix/commit/9bebe0f6229b9243d48771cc4e3b0c5a84a15fd6))
* **paratix:** send diagnostics to stderr consistently ([0a39fda](https://github.com/sebastian-software/paratix/commit/0a39fdaa6733af1e1dfa041d6e258f166164f0f2))
* **paratix:** ship tsx as a runtime dependency ([b8ca8fc](https://github.com/sebastian-software/paratix/commit/b8ca8fc57584190543c15396a31a30db1f15e070))
* **paratix:** short-circuit file.line checks on missing files ([78f6cf6](https://github.com/sebastian-software/paratix/commit/78f6cf628d37eedc9da2562f6da8e862d089ffde))
* **paratix:** show clean spinner for top-level recipes ([33880c1](https://github.com/sebastian-software/paratix/commit/33880c1115ab56eb146a82b93e1defafe8078eb1))
* **paratix:** skip top-level signals after failed runs ([980be04](https://github.com/sebastian-software/paratix/commit/980be0401859125639af96dac3614e3205c04f13))
* **paratix:** skip top-level signals in dry runs ([7d925bb](https://github.com/sebastian-software/paratix/commit/7d925bb2ebed877cb9be951df796bfab12b4f2ea))
* **paratix:** stage privileged file writes via /tmp ([31c42d4](https://github.com/sebastian-software/paratix/commit/31c42d44f3018263accbdb344385d1176ad9f084))
* **paratix:** stop bootstrap after post-connect shutdown ([55a4da2](https://github.com/sebastian-software/paratix/commit/55a4da299c28d89de337d1741db64418d2a103f4))
* **paratix:** stop module apply after post-check shutdown ([d8f508d](https://github.com/sebastian-software/paratix/commit/d8f508da9a42767164ac53ed121fcd9ceb833234))
* **paratix:** stop recipe signals after shutdown ([dcbf9ea](https://github.com/sebastian-software/paratix/commit/dcbf9eab51570db3bef057e699c4b44a59d22a1c))
* **paratix:** stop running signals after shutdown ([f21fa27](https://github.com/sebastian-software/paratix/commit/f21fa27652edc0cf62902e7997ae40ad69e865b0))
* **paratix:** stringify cli errors safely ([f3767d5](https://github.com/sebastian-software/paratix/commit/f3767d569c1fd3cfc048c796d579679a0dc55f91))
* **paratix:** strip tab-separated env inline comments ([43e0f84](https://github.com/sebastian-software/paratix/commit/43e0f84138c1cb3e13713a810e8406a9dadddd6d))
* **paratix:** surface rsync check execution failures ([0cf3df1](https://github.com/sebastian-software/paratix/commit/0cf3df13af7773a38701dfa4a7caabfeae79243b))
* **paratix:** track actual ssh auth method ([ea77ed5](https://github.com/sebastian-software/paratix/commit/ea77ed5e59a05474f351a9387f6d4bc39d7877ec))
* **paratix:** treat missing authorized_keys users as drift ([743f7b5](https://github.com/sebastian-software/paratix/commit/743f7b547b8bdd0407403de54bb11bf37a833b3c))
* **paratix:** treat sensitive download URLs as secrets ([d797a28](https://github.com/sebastian-software/paratix/commit/d797a28364ad3db9065e0516236980afdbd1d31c))
* **paratix:** use braille frames for live spinner ([0fceb4a](https://github.com/sebastian-software/paratix/commit/0fceb4a83d3ef181f34ac50ff5fd67c7a25b2090))
* **paratix:** validate authorized_keys security state ([d0cea00](https://github.com/sebastian-software/paratix/commit/d0cea00c3f84d4fd687892606b1f0b0848b9e353))
* **paratix:** validate cli env variable names ([3a15fdd](https://github.com/sebastian-software/paratix/commit/3a15fdd5d36247208ae776f08d626eaf4a6a07d0))
* **paratix:** validate download metadata during checks ([edaedf7](https://github.com/sebastian-software/paratix/commit/edaedf72ca13f5dcde70f8b927ea8c947121f993))
* **paratix:** validate file metadata during checks ([49db3e4](https://github.com/sebastian-software/paratix/commit/49db3e495b589e588eb82e9515ff6ab738f0b231))
* **paratix:** validate file.template metadata in checks ([0cc0ce9](https://github.com/sebastian-software/paratix/commit/0cc0ce9a5f7bd39e293fa5d850e859d6244524b7))
* **paratix:** validate ssh writeFile modes clearly ([38acb8b](https://github.com/sebastian-software/paratix/commit/38acb8b7793153c34c15c9a6f4e4c40350ea9404))
* **paratix:** validate tcp ports against 65535 ([4941c78](https://github.com/sebastian-software/paratix/commit/4941c782e049a56d514340a8cc0c8b722f07f760))
* **paratix:** verify apt keys by fingerprint ([50f3e39](https://github.com/sebastian-software/paratix/commit/50f3e39eed923e4bfd4e89da0802783e5ebd2256))
* **paratix:** verify sshd config during dry runs ([8348989](https://github.com/sebastian-software/paratix/commit/8348989df15b3dae0d46a42a67cf587ad36ee226))
* pass sudo password via stdin instead of embedding in command string ([7d19aca](https://github.com/sebastian-software/paratix/commit/7d19acaeae63683dcac1424eb12809948f13b861))
* pause stdin after data event in pause() to prevent process hang ([3b0d46b](https://github.com/sebastian-software/paratix/commit/3b0d46b67f3c5e6b4977f34972bb6bab18419b95))
* percent-encode owner and repo segments in GitHub release download URL ([970aa76](https://github.com/sebastian-software/paratix/commit/970aa76a6ea95ec85acc22a17e59bfaa71025db2))
* percent-encode tag and asset in GitHub download URL ([a2525b0](https://github.com/sebastian-software/paratix/commit/a2525b090e520e639149828dd7ea228807e05adf))
* place env vars inside sudo bash -c argument to prevent stripping ([7f5edf2](https://github.com/sebastian-software/paratix/commit/7f5edf2a843bc4585296a790c06a19a2ec772f44))
* preserve cached sudo password across reconnect by extracting disconnectTransport ([2c4b479](https://github.com/sebastian-software/paratix/commit/2c4b479cb96b6661ead4229be5035cbcc000384b))
* preserve reconnect port on sshd restart disconnect ([91ff810](https://github.com/sebastian-software/paratix/commit/91ff8106fb59d38ac0db3dd2548e3c7d3c9769dd))
* prevent SIGINT/SIGTERM listener leak when SSH connection fails ([f3fc325](https://github.com/sebastian-software/paratix/commit/f3fc325d43f189ceb44a7eadffe55a9a71f6c496))
* prevent sshd_config directive duplication when value already matches ([f356a5c](https://github.com/sebastian-software/paratix/commit/f356a5c44f18c10f0e2fe6538cc5823d4723b474))
* propagate header values as secrets in download.url and download.large curl calls ([a43ea28](https://github.com/sebastian-software/paratix/commit/a43ea280654936db36059f161b0e2abf529aff05))
* propagate meta values from inner modules in conditional blocks ([3744b76](https://github.com/sebastian-software/paratix/commit/3744b7619a3e48244e12b52b558e230542d75bb7))
* propagate reconnect errors after port change and reboot to abort playbook ([77c1956](https://github.com/sebastian-software/paratix/commit/77c1956dd77f62959ac9d51045f30559e3c4b394))
* read private key as Buffer and zero-fill after connection attempt ([cc810cd](https://github.com/sebastian-software/paratix/commit/cc810cd4a73e9a8a4210abf47ed271df816e7675))
* recover pending dpkg state before package upgrade ([dcd8966](https://github.com/sebastian-software/paratix/commit/dcd896611a09e20b3d97b73a3c8e3c7386d973fb))
* redact secrets in command module output ([dc935c5](https://github.com/sebastian-software/paratix/commit/dc935c56050a0c044199e8c9831e6fc7638f420e))
* reduce max TOTP digits from 10 to 8 to stay within safe 32-bit integer range ([97b98e7](https://github.com/sebastian-software/paratix/commit/97b98e7e9feef98a173f35a1d10a74ae6b51ec1c))
* refactor renderTemplate to cursor-based assembly for correct multi-occurrence and special-char handling ([78b78bd](https://github.com/sebastian-software/paratix/commit/78b78bd9083ab7e125de448b6b6d2db1ba3e2c2a))
* register execRaw in pendingRejects so disconnect settles it immediately ([91a6dcc](https://github.com/sebastian-software/paratix/commit/91a6dccf884d23bbfe110d9bcee2e57ded3ac3f6))
* register stream listeners before writing sudo password to stdin ([0c0ef05](https://github.com/sebastian-software/paratix/commit/0c0ef05863f47656270c81340af425774782e3b2))
* reject pending exec promises on disconnect to prevent hanging ([8fb7c88](https://github.com/sebastian-software/paratix/commit/8fb7c88d0b4f27847e25ec28c715c00f41b04cf0))
* reject secrets containing the redaction placeholder in maskSecrets ([eeeed8e](https://github.com/sebastian-software/paratix/commit/eeeed8e299af8fd3fb22e5254579c51aa55c4884))
* reject sudo passwords containing newline characters to prevent command injection ([96389a4](https://github.com/sebastian-software/paratix/commit/96389a458fe2f230fe19118641e136cbf3343bdc))
* remove partial files after sftp download failure ([6fb9284](https://github.com/sebastian-software/paratix/commit/6fb92842fe4fbf8e32152482104d34682bd536c2))
* remove shellQuote from script flagPrefix to allow glob expansion ([fd8b09b](https://github.com/sebastian-software/paratix/commit/fd8b09bd046a110e882ddc9cf15019b0125cfb10))
* replace all duplicate sshd_config directives with global regex flag ([1c7f719](https://github.com/sebastian-software/paratix/commit/1c7f719d14d4af26472a57d94c921df7d4744bc1))
* replace grep/sed-based sshd.port with readFile and applySshdSetting ([e23f8bb](https://github.com/sebastian-software/paratix/commit/e23f8bbe69359704d2f6f0a5a0f93c887901e12a))
* replace rm -f glob with find -delete for safer versioned flag cleanup ([c9360d9](https://github.com/sebastian-software/paratix/commit/c9360d902f23dd7b1f9b28ae1dc7e9752f77a010))
* replace sed-based sshd_config editing with readFile/writeFile ([f982b3f](https://github.com/sebastian-software/paratix/commit/f982b3fd01167b1bb750466806681eb6a4f1e497))
* replace sed/grep-based file.line with client-side readFile/writeFile ([0cc40bf](https://github.com/sebastian-software/paratix/commit/0cc40bf48ac89ae7acc94db0a65baf44ad984407))
* require explicit integrity policy for downloads ([c01e2e3](https://github.com/sebastian-software/paratix/commit/c01e2e3f3ee63fb4ff89c56f9e57ac80df8f3f78))
* require opt-in for insecure download urls ([05bba0a](https://github.com/sebastian-software/paratix/commit/05bba0a2cd6c24a4134eb2473ae54e4ca24e6ff6))
* resolve home directory via SSH before building paths in ssh.authorizedKeys ([2b3f0ac](https://github.com/sebastian-software/paratix/commit/2b3f0acd3442e668744c50f59129bf5f5e3a86a6))
* resolve open issues in user module, reconnect, when() and chpasswd ([c758fbc](https://github.com/sebastian-software/paratix/commit/c758fbc8541fc1222e3a72a457ef8c7bc1d78b01))
* resolve ssh secrets lazily for masking ([15d9d07](https://github.com/sebastian-software/paratix/commit/15d9d071dde233ba7582c5b2644a31a30c2c02ee))
* respect local flag for child modules inside recipes ([2cce2b1](https://github.com/sebastian-software/paratix/commit/2cce2b1818e19c9b025b8d2b82eb87c4e63d7444))
* restore authorized_keys permissions after key removal ([24d4730](https://github.com/sebastian-software/paratix/commit/24d47302ad889efffdf243ee21b6ce7da1bdff9b))
* run dpkg --configure -a before full-upgrade to recover from interrupted installs ([5c901cf](https://github.com/sebastian-software/paratix/commit/5c901cff06275000896fb52626affcc1aed76bf1))
* set mode 0o600 on local file created by sftpDownload to prevent world-readable downloads ([0f5575b](https://github.com/sebastian-software/paratix/commit/0f5575bb74e782ce1b2329e1f8f6c0dab0f6da15))
* set mode 0o600 on local temp file in writeFile to prevent world-readable content ([2e984bb](https://github.com/sebastian-software/paratix/commit/2e984bbdf25f6ad7fb3bdacd28b064232163471f))
* shell-quote flagPrefix in setVersionedFlag to prevent command injection ([2c02ebd](https://github.com/sebastian-software/paratix/commit/2c02ebdb3cac0ea384d2c09acbc6aa535d52a7f3))
* shell-quote hostname in ssh-keyscan hint to prevent injection ([9033f8c](https://github.com/sebastian-software/paratix/commit/9033f8c603eb7839c644522d60c27f4472c72b85))
* skip port-change reconnect when system.reboot is pending ([3800a16](https://github.com/sebastian-software/paratix/commit/3800a168da15142fc822e68a6a94f68f5b74a417))
* skip sftp cleanup before local file creation ([e921b82](https://github.com/sebastian-software/paratix/commit/e921b82e92fdbb514dd0ba690ea678d3f6958169))
* stage downloads before replacing destination files ([bfd0dcb](https://github.com/sebastian-software/paratix/commit/bfd0dcb9b8444e7758eb4cea64d32066d9c108a1))
* stage sftp downloads before replacing local files ([8bc6c07](https://github.com/sebastian-software/paratix/commit/8bc6c074cd8b6e9aae55ae143a1b2b9df8a01422))
* suppress sudo password prompt to prevent username disclosure in stderr ([9a4abde](https://github.com/sebastian-software/paratix/commit/9a4abde8ea0caf5e76be1ca91ce7b930344adbdf))
* track signal module results in run stats for correct exit codes ([ab3a82c](https://github.com/sebastian-software/paratix/commit/ab3a82ce85a2a78ed5025900d5cc731c2a62ac35))
* use chmod 600 instead of 644 for temporary download copies ([b2c1e4b](https://github.com/sebastian-software/paratix/commit/b2c1e4b5f8d0da01c3fb417ea53e57a6b0432281))
* use generic error message in op.resolve to avoid leaking sensitive stderr details ([26dcc00](https://github.com/sebastian-software/paratix/commit/26dcc0063ffb556f7a48b3dbbd19e3c678595eab))
* use pathToFileURL for reliable entry script detection ([1a28cbe](https://github.com/sebastian-software/paratix/commit/1a28cbec866bfa9eae5dbc5411bc0d6aebbb2d9a))
* use randomUUID for local tmp filenames in writeFile to prevent symlink attacks ([c1e9e06](https://github.com/sebastian-software/paratix/commit/c1e9e06b72424fb62724cb7f41a1efad8e78096c))
* use SFTP path for writeFile when content contains NUL bytes ([1067bd1](https://github.com/sebastian-software/paratix/commit/1067bd131b88a4f14685418c02a08f8b726b237b))
* use shellQuote for rsync privateKeyPath to handle spaces and special chars ([3d6f6c3](https://github.com/sebastian-software/paratix/commit/3d6f6c3c1babf989becfcfb06cadd1dd0600be55))
* use timingSafeEqual for download checksum verification to prevent timing side-channel ([b8b3396](https://github.com/sebastian-software/paratix/commit/b8b3396f551ddd072e89a0a89a99ea1677e4416d))
* use timingSafeEqual for hash comparisons in file.copy, file.template, and download ([d878d44](https://github.com/sebastian-software/paratix/commit/d878d44d01b42b7dacea4ef3adb1a36cdbef5df0))
* use timingSafeEqual for host key comparison to prevent timing side-channel ([5277013](https://github.com/sebastian-software/paratix/commit/5277013c846b35d7cba14e9e52fe4aed2d940520))
* validate --reconnect-timeout as a positive number instead of silently accepting NaN ([32d48b0](https://github.com/sebastian-software/paratix/commit/32d48b06a0a1900f7614f994b35b8f64a37655b6))
* validate environment variable names in buildEnvPrefix to prevent command injection ([f683c67](https://github.com/sebastian-software/paratix/commit/f683c67b94cd642895ad9a16b7abeb4ded58a5be))
* validate file mode in file.assemble before passing to chmod ([6c1fd84](https://github.com/sebastian-software/paratix/commit/6c1fd84ff00583f687d863e68cf24f76ada33368))
* validate file mode strings are valid octal before passing to chmod ([fa0e09d](https://github.com/sebastian-software/paratix/commit/fa0e09d05eedff59f22d7a56136ec0655a329db1))
* validate flag names in moduleHelpers to reject shell-special characters ([856fe79](https://github.com/sebastian-software/paratix/commit/856fe79513fa867696b79b9d7cc97b0336ec5b1d))
* validate GitHub release tag and asset to reject empty values and path traversal ([00f9c55](https://github.com/sebastian-software/paratix/commit/00f9c55f7a3029fb1c8e52225fd91dc2a56d3289))
* validate HTTP header names and mask download tokens in error output ([0830025](https://github.com/sebastian-software/paratix/commit/0830025dd4898b147105bd11911d12e51b8d39fa))
* validate HTTP header values to prevent CRLF injection ([3ecb049](https://github.com/sebastian-software/paratix/commit/3ecb0493356f517fa91d47fb0f6d0c514edfa021))
* validate known_hosts entries against trust anchors ([5ac52a4](https://github.com/sebastian-software/paratix/commit/5ac52a44b27ddb57a508fad384d6d1300fe9ec95))
* validate mktemp output to prevent command injection via crafted paths ([54d6a9b](https://github.com/sebastian-software/paratix/commit/54d6a9b7759584cc9ace7bdd861f5f8995ead629))
* validate otpauth totp uri scheme ([85a4a3a](https://github.com/sebastian-software/paratix/commit/85a4a3a9a7a3f82d54ecf8620700bf7b14965fa5))
* validate SSH_AUTH_SOCK path exists before attempting agent connection ([c0d35d8](https://github.com/sebastian-software/paratix/commit/c0d35d8875f6db1411e7186be6483321ee9729a6))
* validate systemd unit names to prevent path traversal ([772086e](https://github.com/sebastian-software/paratix/commit/772086efe863ce7ffe78b5e8c8d023af54852e96))
* validate TOTP period and digits parameters to reject invalid values ([883684a](https://github.com/sebastian-software/paratix/commit/883684aac0bf9298e6be604bfb9fd563091c8d52))
* verify ssh-keyscan results before trusting host keys ([b23137b](https://github.com/sebastian-software/paratix/commit/b23137b0f85bdc3b16000f8a9cc71cd0f83142d1))
* zero-fill TOTP key, counter, and HMAC buffers after code generation ([01a63bf](https://github.com/sebastian-software/paratix/commit/01a63bf2c5ab4629bdc8caa116d8012716aa4740))
