# Changelog

## [0.28.0](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.27.1...ssh-native-v0.28.0) (2026-12-18)


### Features

* **ssh:** rotate SSH login keys in two steps ([#316](https://github.com/sebastian-software/paratix/issues/316)) ([ab4a1c7](https://github.com/sebastian-software/paratix/commit/ab4a1c7ef590dace4ddc1d48e90ce93d41904d08))

## [0.27.1](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.27.0...ssh-native-v0.27.1) (2026-12-14)


### Bug Fixes

* **deps:** update p521 to 0.14.1 for RUSTSEC-2026-0662 ([#313](https://github.com/sebastian-software/paratix/issues/313)) ([37c999c](https://github.com/sebastian-software/paratix/commit/37c999c33c5a5cc9a1ecefbb01cb808877d9eb97))

## [0.27.0](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.26.0...ssh-native-v0.27.0) (2026-12-07)


### Features

* **ssh-native:** offer hybrid SNTRUP key exchange ([#306](https://github.com/sebastian-software/paratix/issues/306)) ([005d4dc](https://github.com/sebastian-software/paratix/commit/005d4dcf15d59426c6a26dd9627e104c513254fa))


### Bug Fixes

* **deps:** apply pending Renovate dashboard updates and security fixes ([#311](https://github.com/sebastian-software/paratix/issues/311)) ([56984d6](https://github.com/sebastian-software/paratix/commit/56984d64e642594a77f594ad28d70308ead542c7)), closes [#58](https://github.com/sebastian-software/paratix/issues/58)

## [0.26.0](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.25.0...ssh-native-v0.26.0) (2026-11-11)


### Miscellaneous Chores

* **ssh-native:** Synchronize paratix workspace packages versions

## [0.25.0](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.24.0...ssh-native-v0.25.0) (2026-11-04)


### Features

* **ssh:** support OpenSSH user certificate files ([1737002](https://github.com/sebastian-software/paratix/commit/1737002a395220b22b083a06f0444f11af486b9e))
* **ssh:** trust controller host certificates from known_hosts ([718d0de](https://github.com/sebastian-software/paratix/commit/718d0de2a466853da7526c30d673133b245aa87c))


### Bug Fixes

* **deps:** update russh to 0.65.1 ([#279](https://github.com/sebastian-software/paratix/issues/279)) ([69ae29f](https://github.com/sebastian-software/paratix/commit/69ae29f6f13b8dbbfb96fcee617882f130293ba5))

## [0.24.0](https://github.com/sebastian-software/paratix/compare/ssh-native-v0.23.1...ssh-native-v0.24.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* **paratix:** SSH operations require Linux x64/arm64 (glibc >= 2.35 or musl) or macOS x64/arm64 >= 13.5; Windows is unsupported. Private-key authentication no longer falls back to a password. Configurations combining privateKey with passwordFallback or agentForward are rejected. Agent forwarding requires agent authentication. Native SSH errors include their error code and the final port failure is appended to connection errors. Contributors building the native binding need the pinned Rust toolchain.

* Private key files must be unencrypted PEM or OpenSSH text. DSA (`ssh-dss`), security-key (`sk-*`), binary, corrupt, and unrecognized key files are unsupported. Load passphrase-protected keys into an SSH agent and omit `privateKey`.

### Features

* **paratix:** switch the default SSH transport to the native binding ([#269](https://github.com/sebastian-software/paratix/issues/269)) ([b69ffef](https://github.com/sebastian-software/paratix/commit/b69ffef982fe851f3126399cfcbaa3c5d3a48a7d))
