# Changelog

## [0.28.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.27.1...create-paratix-v0.28.0) (2026-12-18)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.27.1](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.27.0...create-paratix-v0.27.1) (2026-12-14)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.27.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.26.0...create-paratix-v0.27.0) (2026-12-07)


### Bug Fixes

* **deps:** apply pending Renovate dashboard updates and security fixes ([#311](https://github.com/sebastian-software/paratix/issues/311)) ([56984d6](https://github.com/sebastian-software/paratix/commit/56984d64e642594a77f594ad28d70308ead542c7)), closes [#58](https://github.com/sebastian-software/paratix/issues/58)

## [0.26.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.25.0...create-paratix-v0.26.0) (2026-11-11)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.25.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.24.0...create-paratix-v0.25.0) (2026-11-04)


### Features

* **ssh:** trust controller host certificates from known_hosts ([718d0de](https://github.com/sebastian-software/paratix/commit/718d0de2a466853da7526c30d673133b245aa87c))

## [0.24.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.23.1...create-paratix-v0.24.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **paratix:** SSH operations require Linux x64/arm64 (glibc >= 2.35 or musl) or macOS x64/arm64 >= 13.5; Windows is unsupported. Private-key authentication no longer falls back to a password. Configurations combining privateKey with passwordFallback or agentForward are rejected. Agent forwarding requires agent authentication. Native SSH errors include their error code and the final port failure is appended to connection errors. Contributors building the native binding need the pinned Rust toolchain.

* Private key files must be unencrypted PEM or OpenSSH text. DSA (`ssh-dss`), security-key (`sk-*`), binary, corrupt, and unrecognized key files are unsupported. Load passphrase-protected keys into an SSH agent and omit `privateKey`.

### Features

* **paratix:** switch the default SSH transport to the native binding ([#269](https://github.com/sebastian-software/paratix/issues/269)) ([b69ffef](https://github.com/sebastian-software/paratix/commit/b69ffef982fe851f3126399cfcbaa3c5d3a48a7d))

## [0.23.1](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.23.0...create-paratix-v0.23.1) (2026-10-31)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.23.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.22.0...create-paratix-v0.23.0) (2026-10-21)


### Features

* **paratix:** add persistent Podman registry authentication ([28fe77b](https://github.com/sebastian-software/paratix/commit/28fe77bea5e7dfa1ed5d3d783f9436c4a0794874))


### Bug Fixes

* **deps:** apply pending Renovate dashboard updates ([#241](https://github.com/sebastian-software/paratix/issues/241)) ([2e369df](https://github.com/sebastian-software/paratix/commit/2e369dfe1aac4df5e23280b4770ce3abee473dc5))

## [0.22.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.21.0...create-paratix-v0.22.0) (2026-10-15)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.21.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.20.0...create-paratix-v0.21.0) (2026-10-01)


### Bug Fixes

* **deps:** align vitest and coverage on 4.1.11 ([#225](https://github.com/sebastian-software/paratix/issues/225)) ([cf52af4](https://github.com/sebastian-software/paratix/commit/cf52af46b836e398dcca34842b7be6e795e3c765))

## [0.20.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.19.0...create-paratix-v0.20.0) (2026-09-23)


### Features

* add agent guidance and CLI help to create-paratix ([4690a59](https://github.com/sebastian-software/paratix/commit/4690a593645a012577d532d069bca877f93fb149))


### Bug Fixes

* keep packaged documentation links reachable ([#214](https://github.com/sebastian-software/paratix/issues/214)) ([d300566](https://github.com/sebastian-software/paratix/commit/d300566aba2999acfa0776f8afb3490a4e1616b2))
* remove obsolete homepage references ([#200](https://github.com/sebastian-software/paratix/issues/200)) ([de85501](https://github.com/sebastian-software/paratix/commit/de855012dc98ba6019b8a0955cd1bb569bada98c))

## [0.19.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.18.0...create-paratix-v0.19.0) (2026-08-06)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.18.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.17.0...create-paratix-v0.18.0) (2026-08-05)


### Features

* **create-paratix:** scaffold projects with TypeScript 7 and 6 side by side ([#174](https://github.com/sebastian-software/paratix/issues/174)) ([d6d644a](https://github.com/sebastian-software/paratix/commit/d6d644acdfa521d16c2acf3d4fe458dab7e3a2e8))
* **create-paratix:** verify that a scaffolded project passes its own checks ([#176](https://github.com/sebastian-software/paratix/issues/176)) ([9268b6e](https://github.com/sebastian-software/paratix/commit/9268b6e455768980463f083a64dcf62d51777c18))


### Bug Fixes

* **create-paratix:** make a scaffolded project pass its own checks ([#175](https://github.com/sebastian-software/paratix/issues/175)) ([c45232e](https://github.com/sebastian-software/paratix/commit/c45232e6d0518fb99afdf412001f536ef266f77b))

## [0.17.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.16.1...create-paratix-v0.17.0) (2026-07-26)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.16.1](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.16.0...create-paratix-v0.16.1) (2026-07-26)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.16.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.15.1...create-paratix-v0.16.0) (2026-07-15)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.15.1](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.15.0...create-paratix-v0.15.1) (2026-07-14)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.15.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.14.0...create-paratix-v0.15.0) (2026-07-14)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.14.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.13.0...create-paratix-v0.14.0) (2026-07-14)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.13.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.8...create-paratix-v0.13.0) (2026-07-09)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.8](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.7...create-paratix-v0.12.8) (2026-07-03)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.7](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.6...create-paratix-v0.12.7) (2026-07-02)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.6](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.5...create-paratix-v0.12.6) (2026-06-13)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.5](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.4...create-paratix-v0.12.5) (2026-06-13)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.4](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.3...create-paratix-v0.12.4) (2026-06-12)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.3](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.2...create-paratix-v0.12.3) (2026-06-12)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.2](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.1...create-paratix-v0.12.2) (2026-06-12)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.12.1](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.12.0...create-paratix-v0.12.1) (2026-06-12)


### Miscellaneous Chores

* release patch 0.12.1 ([740b2dc](https://github.com/sebastian-software/paratix/commit/740b2dc40b5c283a289bc43bd0b0d1873837d4a3))

## [0.12.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.11.0...create-paratix-v0.12.0) (2026-06-12)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.11.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.10.0...create-paratix-v0.11.0) (2026-05-29)


### Bug Fixes

* **create-paratix:** align initial-user TTY gate condition with sibling prompts ([c386c77](https://github.com/sebastian-software/paratix/commit/c386c7781075559e016377197605be2cad14ed62))
* **create-paratix:** derive host key payload offset from parsed wire string ([a741c84](https://github.com/sebastian-software/paratix/commit/a741c8473ac987fa89f46e5f4f47d1a7c9391b54))
* **create-paratix:** derive package name with platform-appropriate basename ([3b0505d](https://github.com/sebastian-software/paratix/commit/3b0505d527ba2220a3adbfaedb7af00d18ead173))
* **create-paratix:** drop unreachable throw in fingerprint scan failure handler ([44ef992](https://github.com/sebastian-software/paratix/commit/44ef9924c02ccc1f84588e8450d39aab2a5264c8))
* **create-paratix:** escape project name in success and partial success output ([6fa7fc6](https://github.com/sebastian-software/paratix/commit/6fa7fc68e5016ab52b19ff9b05206ed38d376126))
* **create-paratix:** exit explicitly after handling late rejections ([663fbc1](https://github.com/sebastian-software/paratix/commit/663fbc11e2ff265ddb81af4c1144c9d74a47f632))
* **create-paratix:** exit with cli error when select fallback is unavailable ([d2f52b7](https://github.com/sebastian-software/paratix/commit/d2f52b7a452e087993823c857701358779c219c8))
* **create-paratix:** guarantee terminal select cleanup on stdin errors ([e01b6c8](https://github.com/sebastian-software/paratix/commit/e01b6c8194e97c0c8939961190926e319c12f098))
* **create-paratix:** log ancestor symlinks resolving the public key path ([1ea82a3](https://github.com/sebastian-software/paratix/commit/1ea82a3a06731e47e3029fd452aacad320fe97fb))
* **create-paratix:** make argument validation deterministically throwing ([2f2253e](https://github.com/sebastian-software/paratix/commit/2f2253e27d674b04706671db6a8fe1da658b39ca))
* **create-paratix:** operate read-admin-public-key on resolved realpath consistently ([e67f301](https://github.com/sebastian-software/paratix/commit/e67f301f492b4c06b8c6eaa9d9b1a14e7e4e123c))
* **create-paratix:** reject mpint values with non-canonical leading zeros ([5e2ecbf](https://github.com/sebastian-software/paratix/commit/5e2ecbf4699f380b55b06646f16626b9fc86c640))
* **create-paratix:** route late rejections and uncaught exceptions through handleCliExit ([d70859f](https://github.com/sebastian-software/paratix/commit/d70859f27aac72cde8c94a6163efe696d9aec6a3))
* **create-paratix:** separate missing-argument and flag-like-value diagnostics ([975c7af](https://github.com/sebastian-software/paratix/commit/975c7af4431e78f7f58cb90d63fd7f5b1360849c))
* **create-paratix:** validate admin key file path length and bytes early ([e4f6162](https://github.com/sebastian-software/paratix/commit/e4f61625c0d469aa9b3402cf5e7af075dbb82989))
* **create-paratix:** verify ssh fingerprint decodes to 32 raw bytes ([f943405](https://github.com/sebastian-software/paratix/commit/f943405e7473fdd9d8355b1e9a52843b86d4ac47))
* detect reserved project directory replacement on linux ([1a1d8aa](https://github.com/sebastian-software/paratix/commit/1a1d8aa3505134d77d7dee07549df64c0cb430c9))
* escape public key symlink provenance logs ([364118b](https://github.com/sebastian-software/paratix/commit/364118bd4f414629a106eb42e8b9d554372d6c0c))
* harden scaffold directory publish cleanup ([5f3ffab](https://github.com/sebastian-software/paratix/commit/5f3ffab1e6fbbd3792bdc719b174ec9f9c66527c))
* read admin public keys through file descriptors ([af5681e](https://github.com/sebastian-software/paratix/commit/af5681e84400487c0cce770068cb5883bdc0471d))
* read scaffold first-run state from paratix context ([c0eacdd](https://github.com/sebastian-software/paratix/commit/c0eacdd1d9543df47856c4dfe8cc05d3fac022c9))
* report dependency install timeouts clearly ([0433dc1](https://github.com/sebastian-software/paratix/commit/0433dc130c0319f7f7927aa1d815b0247b931456))
* reserve scaffold target before publishing ([9a8f475](https://github.com/sebastian-software/paratix/commit/9a8f4758eee58b9cfc6c7f640c8a1f154e771df3))
* resolve final validation errors and apply prettier formatting ([6dc6174](https://github.com/sebastian-software/paratix/commit/6dc6174b90e131d645fa4ab54cb4a4b35a07b39f))
* resolve final validation failures ([e927ed8](https://github.com/sebastian-software/paratix/commit/e927ed86c55d4cad845e740c48a7ed73995108ba))
* resolve lint and test fallout from review apply ([a6bb1cb](https://github.com/sebastian-software/paratix/commit/a6bb1cb012b01ad878ee811e238d58df7e71b7ac))
* resolve validation errors from final check ([28a6e66](https://github.com/sebastian-software/paratix/commit/28a6e66f8dbff228ec8b94fa28d5ef46a53b9ef4))
* roll back partial scaffold publication ([6b0a045](https://github.com/sebastian-software/paratix/commit/6b0a045f879180f325fb0b5e8831ac3890606e6c))
* show single local public key before selection ([9cd3d2a](https://github.com/sebastian-software/paratix/commit/9cd3d2af1995d8836f86af81faa3b574799e5e64))

## [0.10.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.9.0...create-paratix-v0.10.0) (2026-05-02)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.9.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.8.0...create-paratix-v0.9.0) (2026-05-01)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.8.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.7.0...create-paratix-v0.8.0) (2026-03-31)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.7.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.6.0...create-paratix-v0.7.0) (2026-03-31)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.6.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.5.0...create-paratix-v0.6.0) (2026-03-27)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.5.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.4.0...create-paratix-v0.5.0) (2026-03-24)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.4.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.3.0...create-paratix-v0.4.0) (2026-03-24)


### Miscellaneous Chores

* **create-paratix:** Synchronize paratix workspace packages versions

## [0.3.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.2.0...create-paratix-v0.3.0) (2026-03-24)


### Features

* **repo:** trigger release-please minor release ([013cd08](https://github.com/sebastian-software/paratix/commit/013cd08cefe4adc24c6a4234ad23cd9581b5bbaf))

## [0.2.0](https://github.com/sebastian-software/paratix/compare/create-paratix-v0.1.0...create-paratix-v0.2.0) (2026-03-24)


### Features

* **create-paratix:** add arrow-key initial user prompt ([52ff8ce](https://github.com/sebastian-software/paratix/commit/52ff8cead998b8ce245ad044740e972202decdbb))
* **create-paratix:** add cli admin key options ([b9d0eb2](https://github.com/sebastian-software/paratix/commit/b9d0eb229d003eb3c97fda4f8cf51b7f90dc0cae))
* **create-paratix:** add explicit first-run scaffold flag ([9b5ad80](https://github.com/sebastian-software/paratix/commit/9b5ad8043b76bfaa90aa8bc33ae3b8d3233700cc))
* **create-paratix:** add explicit host-key bootstrap ([8cd9986](https://github.com/sebastian-software/paratix/commit/8cd9986a312addf54dd9392902efd3a185d7ac15))
* **create-paratix:** add initial-user selection flow ([6610b87](https://github.com/sebastian-software/paratix/commit/6610b8733eb69a70f93d6c6564e139e2fdf7ac69))
* **create-paratix:** add secure scaffold bootstrap modes ([21ec0f6](https://github.com/sebastian-software/paratix/commit/21ec0f66b9e136f2afe37964568aa666a6a6fce2))
* **create-paratix:** default scaffold admin user to paratix ([7903f79](https://github.com/sebastian-software/paratix/commit/7903f7982d31ab64e2fe1a2f5d68a4acbaaed71a))
* **create-paratix:** offer local public key selection ([3b64f8c](https://github.com/sebastian-software/paratix/commit/3b64f8c992e447878ced495a4f0b6995d184badd))
* **create-paratix:** prompt for scaffold host ([c1296e0](https://github.com/sebastian-software/paratix/commit/c1296e0898f2aa5386e0049548eef224ec10f399))
* **create-paratix:** scaffold admin nopasswd sudo bootstrap ([2b80552](https://github.com/sebastian-software/paratix/commit/2b805520d426798e40a85b994211e1842b03af23))
* **create-paratix:** scaffold eslint by default ([2360bb0](https://github.com/sebastian-software/paratix/commit/2360bb0270354b20cc02a1054a7a2c56645ff8f8))
* **create-paratix:** scaffold prettier by default ([75599de](https://github.com/sebastian-software/paratix/commit/75599deedd307600553dbdbf8c595633609fbaf4))
* **create-paratix:** scan and pin bootstrap host fingerprints ([5cb8129](https://github.com/sebastian-software/paratix/commit/5cb8129ba70710928dc96a9b94808d0d6d66a10f))
* implement core Paratix framework with modules and CLI ([ee12559](https://github.com/sebastian-software/paratix/commit/ee125596b8291ecde33be490c7d534c1d799e144))
* **paratix:** add first-run cli bootstrap flag ([c043cb6](https://github.com/sebastian-software/paratix/commit/c043cb660d0c0c95b5cb2216e32c0b5f68a6ea9a))
* **paratix:** add first-run stop staging boundary ([627b24d](https://github.com/sebastian-software/paratix/commit/627b24d504eeb341acd8b4b8681080952034f333))


### Bug Fixes

* add 2-minute timeout to dependency install in create-paratix ([af3792a](https://github.com/sebastian-software/paratix/commit/af3792a303f4aff225d864b669c52ee01b16611a))
* correct homepage URL domain from .de to .com ([f0dfc27](https://github.com/sebastian-software/paratix/commit/f0dfc278127c8f326371d7d077298499bdcd87ed))
* **create-paratix:** add hosts entry before hostname change ([24d9c4b](https://github.com/sebastian-software/paratix/commit/24d9c4bc6e40b12a80b04c329f289f25a89593ac))
* **create-paratix:** align default installed packages ([d82eed8](https://github.com/sebastian-software/paratix/commit/d82eed873d48494291624cb101f1a61cf16fc66d))
* **create-paratix:** align scaffold template imports ([8140369](https://github.com/sebastian-software/paratix/commit/814036963549ee94fed5e1b2599a2f245e199d1f))
* **create-paratix:** close host prompt sessions reliably ([254e3d0](https://github.com/sebastian-software/paratix/commit/254e3d097752a0e5abdd111fbbcdb034889e68fd))
* **create-paratix:** derive package names from windows paths ([a71ceae](https://github.com/sebastian-software/paratix/commit/a71ceaea21bc192a96ffc9e571b0a3518f6f64ef))
* **create-paratix:** drop scaffolded sshd restart signal ([6ca668e](https://github.com/sebastian-software/paratix/commit/6ca668e4c5c0986479619802612455d7c7998b6d))
* **create-paratix:** finalize root bootstrap on later runs ([9ae956e](https://github.com/sebastian-software/paratix/commit/9ae956ee39d39362681808cf068df60e9efd033a))
* **create-paratix:** include node types in scaffolds ([537a97d](https://github.com/sebastian-software/paratix/commit/537a97d5738853f5cf0628d2f61360c859b4fb69))
* **create-paratix:** include node types in tsconfig ([03c8d2c](https://github.com/sebastian-software/paratix/commit/03c8d2c0801d2ad3dde78fd914385927845ab355))
* **create-paratix:** include tsx in generated projects ([b8e151e](https://github.com/sebastian-software/paratix/commit/b8e151ef133871b90c91384da084bcda4296cd12))
* **create-paratix:** keep root key login in ssh scaffold ([b6337c0](https://github.com/sebastian-software/paratix/commit/b6337c0fb62da568d08898108edb9a5667c93d1d))
* **create-paratix:** normalize padded project names ([c908cfc](https://github.com/sebastian-software/paratix/commit/c908cfc2383d592a7c0958e23d842dacc65b87d5))
* **create-paratix:** open new ssh port before hardening ([fa5ac96](https://github.com/sebastian-software/paratix/commit/fa5ac9606d6873afb28d8598e710a12a548ecc60))
* **create-paratix:** pause stdin after prompt cleanup ([b76f859](https://github.com/sebastian-software/paratix/commit/b76f8593a36f51d1ea170e3f3cc630ece228fa47))
* **create-paratix:** remove port 22 from scaffold firewall ([67ed93c](https://github.com/sebastian-software/paratix/commit/67ed93c00e6d80cd28432339461a096a9a1044e4))
* **create-paratix:** report partial scaffold success clearly ([b0c750f](https://github.com/sebastian-software/paratix/commit/b0c750f30b418d05095cd4d822f81962c699b0f8))
* **create-paratix:** reuse scaffold server name constant ([68270cf](https://github.com/sebastian-software/paratix/commit/68270cf5121c8ade198a2b6ad90640cea678301f))
* **create-paratix:** safely serialize scaffold hosts ([b2c1b13](https://github.com/sebastian-software/paratix/commit/b2c1b13f2d891842d8b9996ec70626698ab6ca40))
* **create-paratix:** suggest dry-run before apply ([26604d1](https://github.com/sebastian-software/paratix/commit/26604d12dc41095a47bfe2572bb7006ab0b98f7d))
* **create-paratix:** use dx-friendly tsconfig defaults ([d544fc3](https://github.com/sebastian-software/paratix/commit/d544fc3894eff8269b6d9eba0bbc3db62deac405))
* **create-paratix:** validate admin public keys strictly ([77b38e5](https://github.com/sebastian-software/paratix/commit/77b38e58db130aef77a269c8331fb5a849d60a67))
* guard create-paratix entry script check against undefined argv[1] ([53bbcf3](https://github.com/sebastian-software/paratix/commit/53bbcf37b1b7de033ce9d824b08908abe9153d02))
* log actual error message when dependency install fails in create-paratix ([4a401c2](https://github.com/sebastian-software/paratix/commit/4a401c298cf185eeb113f03dd93345d78801de42))
* **paratix:** clarify env override precedence ([23c303a](https://github.com/sebastian-software/paratix/commit/23c303a7da73af143df5368113c4bf0e0b004af6))
* **paratix:** expand ssh private key home paths ([f86bd2b](https://github.com/sebastian-software/paratix/commit/f86bd2b602c8dfbb461199c957b984a635ada0e5))
* set exit code 1 when dependency install fails in create-paratix ([9085419](https://github.com/sebastian-software/paratix/commit/9085419455be47bd6fbcfbb76d349a0a52622757))
* show specific message when dependency install times out ([97a4c2a](https://github.com/sebastian-software/paratix/commit/97a4c2a2dc698195c1759629b2c33ca3b743f065))
* update create-paratix template to use pkg module instead of deprecated apt ([06d9485](https://github.com/sebastian-software/paratix/commit/06d94854089d5474e66ab4da78f437cb5d978bf8))
* use Math.round for timeout message to avoid floating point display ([80a4853](https://github.com/sebastian-software/paratix/commit/80a4853d958469ff1260723bc84ab39bc9548941))
* use unicode-aware regex flag in create-paratix apt import test ([035596a](https://github.com/sebastian-software/paratix/commit/035596aa52a91bea42910bcbd66a5ebc6df6e5c3))
* validate project name in create-paratix to reject special chars and path traversal ([68babe2](https://github.com/sebastian-software/paratix/commit/68babe2efdbebf01d2016e771d56f64746205d31))
