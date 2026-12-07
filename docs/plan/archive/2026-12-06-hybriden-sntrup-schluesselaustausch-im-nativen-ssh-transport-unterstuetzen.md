# Hybriden SNTRUP-Schlüsselaustausch im nativen SSH-Transport unterstützen

**Planungsstatus:** Umgesetzt
**Quelle:** effective-flow plan
**Empfohlener Workflow:** Feature (`effective-flow build`)
**Issue:** #305

## Anforderung

Issue #305 (offen) beschreibt eine Lücke: Paratix 0.26.0 fällt auf `curve25519-sha256`
zurück, wenn ein Server hybrides SNTRUP anbietet, aber kein ML-KEM. Betroffen ist
OpenSSH 9.6p1, die Version in Ubuntu 24.04. Mit einem Client-Update sollen solche
Verbindungen ohne Änderung an der Serverkonfiguration einen hybriden, gegen
Quantenangriffe gehärteten Schlüsselaustausch nutzen.

ML-KEM bietet der Client schon heute an: In russh 0.65 steht `mlkem768x25519-sha256` an
erster Stelle von `SAFE_KEX_ORDER` (`russh-0.65.0/src/negotiation.rs:162-176`). Neu sind
nur die beiden SNTRUP-Namen. Die ML-KEM-Präferenz und die klassische Verbindung sind
damit Regressionsschutz, keine neue Funktion.

Laut Issue hat ein lokaler Versuch auf macOS arm64 mit russh 0.66.1 beide Namen
ausgehandelt, `sntrup761x25519-sha512` und `sntrup761x25519-sha512@openssh.com`. Bot
der Server zusätzlich ML-KEM an, gewann `mlkem768x25519-sha256`; bei einem rein
klassischen Profil gewann `curve25519-sha256`. Host-Key-Pinning, Public-Key-Anmeldung,
Exec und SFTP funktionierten in allen vier Fällen.

Workflow-Empfehlung **Feature**: Der Client unterstützt danach Algorithmen, die er heute
nicht aushandelt. Dafür braucht es ein Dependency-Update, neue Integrationstest-Profile
und einen kurzen Hinweis in der Nutzerdoku. Fehlerhaftes Verhalten wird nicht behoben,
deshalb ist es kein Bugfix.

## Ergebnis-Checkpoint

**Primäre Quelle:** GitHub-Issue sebastian-software/paratix#305, Basis `origin/main` @ `db5d7014`
**Ursprüngliches Ergebnis:** Der native Transport handelt gegen OpenSSH 9.6p1 hybrides
SNTRUP aus. Er bevorzugt weiter ML-KEM, wenn der Server es anbietet, verbindet weiter mit
rein klassischen Servern, bietet sonst genau die bisherigen Algorithmen an und wird mit
allen sechs Plattformpaketen ausgeliefert.
**Zuletzt bewerteter Versuch:** keiner
**Versuche ohne Fortschritt:** 0
**Bisheriger Ansatz:** russh-Update auf 0.66.1. Ein Test auf dem Leitungsformat hält das
bisherige Angebot fest. Dazu kommen KEX-Integrationsprofile auf zwei OpenSSH-Versionen.
**Fortsetzungsentscheidung:** keine

## Architekturentscheidungen

- **KEX-Reihenfolge kommt weiter aus `Preferred::default()`.** `client_config` in
  `packages/ssh-native/src/connect.rs:73-96` setzt heute nur die Host-Key- und
  Zertifikatsreihenfolge und übernimmt KEX, Cipher und MAC aus den russh-Defaults. Daran
  ändert sich nichts, solange das bisherige Angebot erhalten bleibt (nächster Punkt). Es
  gibt keine eigene KEX-Liste, weil sie bei jedem russh-Update nachgepflegt werden müsste.
- **Das Angebot des Clients wird auf dem Leitungsformat festgeschrieben.** Mit 0.66 sind
  die Algorithmen auf einzelne Features verteilt. Die Feature-Liste aus dem Issue
  (`cipher-aes-cbc`, `cipher-aes-ctr`, `cipher-aes-gcm`, `hash-sha1`, `kex-dh`,
  `kex-ecdh`, `key-ecdsa`, `key-encryption`, `key-rsa`, dazu `kex-mlkem` und
  `kex-sntrup`) ist der Ausgangspunkt, keine feste Vorgabe.
  `packages/ssh-native/test/host-certificate-offer.test.mjs:8-62` fängt heute schon das
  echte erste KEXINIT ab, wertet aber nur die Host-Key-Liste aus. Dieser Test wird auf
  alle Namenslisten erweitert: KEX, Cipher und MAC jeweils in beide Richtungen sowie
  Kompression. Er prüft damit, was tatsächlich gesendet wird, einschließlich
  `ext-info-c` und `kex-strict-c-v00` (Terrapin-Schutz). Ein Test auf Ebene von
  `Preferred` würde das nicht abdecken, weil russh die Liste beim Senden umschreibt
  (`negotiation.rs:525-545`). Die Erwartung wird unter 0.65.1 aufgezeichnet. Unter 0.66.1
  muss das Angebot genau gleich bleiben, nur die beiden SNTRUP-Namen kommen in der
  KEX-Liste dazu, Reihenfolge eingeschlossen. Die Feature-Liste wird so gewählt, dass
  dieser Test grün wird. Dass RSA und ECDSA weiter funktionieren, belegen die bestehenden
  Tests `test/connect.test.mjs:61-70` und `test/integration/auth.test.mjs:108`. Die
  Backend-Features `aws-lc-rs` (Default) und `ring` der Crate bleiben unverändert.
- **Lässt sich das Angebot nicht exakt halten, stoppt die Umsetzung.** Das gilt, wenn ein
  Algorithmus fehlt oder ein zusätzlicher dazukommt. Ein Beispiel: `hash-sha1` wird für
  den `ssh-rsa`-Host-Key gebraucht und nimmt zugleich schwächere Verfahren ins
  Default-Angebot auf. Die Umsetzung legt die Abweichung dann dem Nutzer zur Entscheidung
  vor. Sie weicht nicht auf eigene Listen aus und nimmt das zusätzliche Verfahren nicht
  stillschweigend hin (Nutzerentscheidung vom 06.12.2026).
- **Sicherheitsrelevante russh-Pfade werden zwischen 0.65.1 und 0.66.1 verglichen.**
  ADR 0008 stützt Garantien der Anbindung auf konkrete russh-Quellen: russh prüft die
  Host-CA nicht selbst (`client/kex.rs:315-332`), ein Zertifikat ersetzt den
  Raw-Key-Callback (`client/mod.rs:2060-2073`), der Default-`client::Handler` nimmt vom
  Server geöffnete Kanäle an (`client/mod.rs:2915-3080`) und `check_server_key` hat beim
  Rekey eine Lücke (`docs/adr/0008-ssh-transport-russh-napi.md:366-370, 437, 470-472`).
  Das Update ist kein reiner Versionswechsel dieser Verweise. Der `client::Handler`-Trait,
  der Host-Key- und Zertifikatspfad in `client/kex.rs` und die Zeroization-Pfade werden
  verglichen. Ein neuer Callback mit annehmendem Default muss in der Anbindung
  überschrieben werden. Das Ergebnis steht in ADR 0008.
- **Das ausgehandelte KEX-Verfahren wird serverseitig beobachtet.** Das sshd-Log liefert
  den Nachweis, nicht die API der Anbindung. Die Anbindung hat heute keinen Hook für das
  ausgehandelte Verfahren, und eine Grep-Suche in `src/`, `lib/` und `index.d.ts` findet
  nichts. Eine neue öffentliche API würde den Umfang des Issues sprengen. Jede
  KEX-Instanz läuft mit `LogLevel DEBUG1`. OpenSSH schreibt dann in `kex_choose_conf` die
  Zeile `kex: algorithm: <name>`. Erwartet wird mindestens eine solche Zeile, und alle
  müssen den erwarteten Namen tragen. Die Bereitschaftsprüfung liest nur das Banner und
  erreicht keinen KEX, schreibt also keine solche Zeile. Die Prüfung hängt trotzdem nicht
  an einer bestimmten Zahl von Verbindungen.
- **Die KEX-Profile laufen in eigenen Containern, ein sshd pro Container.**
  `KexAlgorithms` ist eine globale sshd-Option und lässt sich nicht über das vorhandene
  `Match LocalPort` in `fixture/sshd_config` steuern. Das bestehende Fixture auf
  `debian:bookworm-slim` bleibt unverändert. Ein neues KEX-Fixture übernimmt dessen
  Muster mit einem einzelnen `exec /usr/sbin/sshd -D -e` (`fixture/start.sh:21`). So
  braucht es keinen Supervisor, und `docker logs` gehört genau zu einem Profil.
  Ein Dockerfile enthält zwei benannte Stages `FROM <tag>@sha256:<Index-Digest> AS ubuntu`
  und `… AS trixie`, gebaut mit `--target`. So bleiben beide Digests für das
  Dockerfile-Update-Tooling (Renovate) sichtbar, wie beim bestehenden Fixture. Pro
  Profil läuft ein Container mit eigener Konfiguration. In jedem Profil steht der
  Algorithmus, den der Client weniger bevorzugt, in `KexAlgorithms` vorn. Ein grüner
  Test zeigt damit, dass die Reihenfolge des Clients entscheidet und nicht die des
  Servers:
  - `ubuntu:24.04` (OpenSSH 9.6p1), Profil `sntrup-openssh`:
    `curve25519-sha256,sntrup761x25519-sha512@openssh.com`, erwartet SNTRUP. Das ist
    genau der Fall aus #305.
  - Ein Image mit OpenSSH ≥ 9.9, vorgesehen `debian:trixie-slim`, mit drei Profilen:
    - `sntrup-rfc`: `curve25519-sha256,sntrup761x25519-sha512`, erwartet
      `sntrup761x25519-sha512`.
    - `hybrid-all`: `curve25519-sha256,sntrup761x25519-sha512,mlkem768x25519-sha256`,
      erwartet ML-KEM.
    - `classical`: nur `curve25519-sha256`.

    Der registrierte Name ohne Suffix und ML-KEM existieren erst ab OpenSSH 9.9, 9.6p1
    kann diese Profile also nicht abbilden.

- **Ein Fehlschlag des KEX-Ziels reißt den übrigen Lauf nicht mit.** Heute bricht ein
  Fehler in `startTarget`/`prepare` in `run.mjs` den ganzen Lauf ab, einschließlich der
  harten Nachweise. Kann das KEX-Ziel nicht starten, wird das als Grund „nicht verfügbar“
  festgehalten. Die neue Anforderung `kex` lässt die KEX-Fälle dann bei `CI=true`
  scheitern und überspringt sie lokal. Die übrigen Tests laufen weiter.
- **RustSec-Prüfung als Gate im Update.** `pnpm rust:check` prüft nur
  `licenses bans sources`, Advisories laufen wöchentlich und nicht blockierend in
  `.github/workflows/ssh-native-advisories.yml`. Dieser Ablauf bleibt. Das Update führt
  `cargo deny --locked check advisories` aber einmal ausdrücklich aus. Danach darf kein
  Befund unbehandelt bleiben: Er wird entweder durch eine Lock-Auflösung beseitigt oder
  steht mit Begründung in `deny.toml`, so wie heute RUSTSEC-2023-0071.

## Betroffene Dateien

| Datei                                                                                                                  | Beschreibung                                                                                                                                                                                             |
| ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/ssh-native/Cargo.toml`                                                                                       | russh auf 0.66.1 mit `default-features = false` und einer Feature-Liste, die den Angebotstest erfüllt; russh-sftp nur, wenn 0.66 oder die chrono-Advisory es verlangt                                    |
| `packages/ssh-native/Cargo.lock`                                                                                       | neu aufgelöst; `curve25519-dalek` ≥ 5.1.0, `pin-project-lite` auf eine nicht zurückgezogene Version                                                                                                      |
| `packages/ssh-native/deny.toml`                                                                                        | Lizenz-Allowlist nur bei Bedarf erweitern (`sntrup-kem`); begründete Advisory-Ausnahmen; Hinweis zu RUSTSEC-2023-0071 überprüfen                                                                         |
| `packages/ssh-native/src/auth.rs`                                                                                      | Testfixture `rejects_an_openssh_dsa_key_as_unsupported` (Zeilen 334-339): `Mpint::from_bytes` statt `from_positive_bytes`, Fehler mit `?` weitergeben                                                    |
| `packages/ssh-native/src/connect.rs`                                                                                   | voraussichtlich nur API-Anpassungen, falls 0.66 sie verlangt, und ggf. ablehnendes Überschreiben neuer Handler-Callbacks                                                                                 |
| `packages/ssh-native/test/host-certificate-offer.test.mjs` (oder ein neuer Nachbartest mit gemeinsamem KEXINIT-Parser) | Erfassung des ersten KEXINIT auf alle Namenslisten erweitern; Erwartung unter 0.65.1 aufzeichnen, unter 0.66.1 nur um die beiden SNTRUP-Namen erweitert                                                  |
| `packages/ssh-native/test/integration/kex-fixture/` (neu)                                                              | ein Dockerfile mit zwei benannten, per Digest gepinnten Stages (`ubuntu`, `trixie`), Startskript nach dem Muster von `fixture/start.sh`, eine sshd-Konfiguration pro KEX-Profil                          |
| `packages/ssh-native/test/integration/lib/kex-target.mjs` (neu, oder Erweiterung von `docker-target.mjs`)              | baut beide Stages nacheinander, startet einen Container pro Profil (Cleanup per `defer` vor jedem Anlegen), liest Banner und Log, räumt Container und Images ab (gleiche Labels wie `docker-target.mjs`) |
| `packages/ssh-native/test/integration/lib/net.mjs`                                                                     | `probeBanner` gibt das gelesene Banner zurück, statt es nach der Prüfung auf `SSH-` zu verwerfen (Zeilen 61-78)                                                                                          |
| `packages/ssh-native/test/integration/lib/context.mjs`                                                                 | Feld `kex` in `Descriptor`/`Target` (Zeilen 11-29); neue Anforderung `kex` mit Kennzeichen, dass sie bei `CI=true` scheitert statt überspringt; `check()` (Zeilen 94-105) wertet das Kennzeichen aus     |
| `packages/ssh-native/test/integration/kex.test.mjs` (neu)                                                              | ein Testfall pro Profil: OpenSSH-Version aus dem Banner, Host-Key-Pinning, Public-Key-Anmeldung, Exec, SFTP-Roundtrip, ausgehandeltes Verfahren aus dem Log                                              |
| `packages/ssh-native/test/integration/run.mjs`                                                                         | KEX-Ziel nur im Docker-Modus einbinden; ein Startfehler wird als Grund „nicht verfügbar“ festgehalten statt den Lauf abzubrechen; im Modus `local` mit Begründung überspringen                           |
| `docs/adr/0008-ssh-transport-russh-napi.md`                                                                            | alle Verweise auf russh 0.65.1 (u. a. Zeilen ~38, ~46, ~369, ~437, ~480, ~558) auf 0.66.1, Ergebnis des Vergleichs der Sicherheitspfade, Abschnitt „Advisory Exception“ ergänzen                         |
| `packages/ssh-native/README.md`                                                                                        | „russh 0.65“ (Zeile 4) auf 0.66                                                                                                                                                                          |
| `docs/user-guide/README.md`                                                                                            | kurzer Hinweis: hybride Post-Quanten-KEX (ML-KEM, SNTRUP) wird automatisch ausgehandelt, wenn der Server sie anbietet; Abschnitt `#supported-platforms` nur, wenn sich Plattformanforderungen ändern     |
| `docs/user-guide/migration.md`                                                                                         | nur, wenn sich Plattformanforderungen ändern (AGENTS.md)                                                                                                                                                 |
| `cspell.json`                                                                                                          | neue Begriffe (z. B. `sntrup`, `mlkem`); `trixie` steht schon drin                                                                                                                                       |

## Implementierungsdetails

### Vorgehen

1. **Angebot festhalten.** Noch unter russh 0.65.1 wird der KEXINIT-Test aus
   `test/host-certificate-offer.test.mjs` auf alle Namenslisten erweitert. Dazu gehören
   KEX, Cipher und MAC jeweils für Client→Server und Server→Client sowie die Kompression.
   Die aufgezeichneten Listen werden als Erwartung festgeschrieben, und der Test läuft
   unter 0.65.1 grün.
2. **Dependency-Update.** russh auf 0.66.1 mit `default-features = false`. Die
   Feature-Liste wird so gewählt, dass der Angebotstest grün wird. Seine Erwartung ändert
   sich dabei nur um die beiden SNTRUP-Namen in der KEX-Liste. Danach wird `Cargo.lock`
   aktualisiert. `curve25519-dalek` muss bei ≥ 5.1.0 landen (heute 5.0.0,
   AVX-512-Advisory RUSTSEC-2026-0620), `pin-project-lite` auf einer nicht
   zurückgezogenen Version (heute 0.2.17). Nur die betroffenen Pakete werden
   aktualisiert, kein pauschales `cargo update`. **Stopp:** Lässt sich keine
   Feature-Liste finden, mit der das Angebot genau gleich bleibt, geht die konkrete
   Abweichung zur Entscheidung an den Nutzer. Beispiele sind ein fehlender Algorithmus
   oder ein zusätzlicher schwächerer wie CBC, DH mit SHA-1 oder Kompression.
3. **Kompilierung und Fixture.** Den Code an die 0.66-API anpassen, wo nötig. Im
   DSA-Testfixture in `src/auth.rs` `Mpint::from_bytes` verwenden und den Fehler über
   `?` weitergeben. Der Test gibt schon `Result<(), KeyError>` zurück; falls der
   Fehlertyp abweicht, wird er passend umgewandelt.
4. **Sicherheitspfade vergleichen.** Zwischen 0.65.1 und 0.66.1 werden der
   `client::Handler`-Trait (neue Callbacks und ihre Defaults), der Host-Key- und
   Zertifikatspfad in `client/kex.rs` und die Zeroization-Pfade für Schlüsselmaterial
   verglichen. Ein neuer Callback mit annehmendem Default wird in der Anbindung
   überschrieben, und zwar ablehnend. Hat sich eine der in ADR 0008 belegten Annahmen
   geändert, stoppt die Umsetzung und der Fall geht an den Nutzer.
5. **Abhängigkeiten prüfen.** Für `sntrup-kem` 0.1.0-rc.0 (Release Candidate) werden
   festgehalten: Lizenz, Maintainer, Herkunft im Lockfile, Einbindung über russh,
   vorhandene Testvektoren und der Constant-Time-Anspruch. Dazu kommt das Verhalten bei
   fehlerhaftem Ciphertext vom Server, belegt durch Lesen des Codes:
   - Ein Ciphertext mit falscher Länge muss als Fehler enden.
   - Ein Ciphertext mit richtiger Länge, aber falschem Inhalt wird nach dem Prinzip der
     impliziten Zurückweisung ohne Fehler zu einem Pseudozufallsgeheimnis entschlüsselt.
     Die Verbindung scheitert dann erst an der Prüfung von Exchange-Hash und
     Host-Key-Signatur.
   - Festgehalten wird auch, welchen Fehlercode die Anbindung in beiden Fällen meldet.
     Eine Panik würde wegen `panic = "unwind"` (`Cargo.toml`, `profile.release`) nicht
     den Prozess beenden; offen ist, ob die Anbindung sie in einen Fehler umwandelt.

   Danach laufen `cargo deny --locked check licenses bans sources` und
   `cargo deny --locked check advisories`. Ergebnisse:
   - Ein Lizenzproblem, eine Advisory gegen `sntrup-kem`, eine mögliche Panik bei
     fehlerhafter Eingabe oder ein Lock, das sich nicht lösen lässt, stoppt die
     Umsetzung. Der Fall geht zur Entscheidung an den Nutzer, ohne Workaround.
   - Für unmaintained `chrono` (über `russh-sftp`, RUSTSEC-2026-0543) wird geprüft, ob eine
     neuere `russh-sftp`-Version es behebt. Wenn nicht, kommt eine begründete Ausnahme in
     `deny.toml`, mit dem Vermerk „bei jedem russh-sftp-Update erneut prüfen“.
   - RUSTSEC-2023-0071 (rsa/Marvin) wird erneut bewertet, wie es der Kommentar in
     `deny.toml` verlangt.

6. **KEX-Fixture.** Ein neues Fixture-Verzeichnis entsteht nach dem Muster von
   `test/integration/fixture/`: kein Schlüsselmaterial im Image, Host-Key und
   `authorized_keys` pro Lauf per `docker cp`, `sshd -t` vor dem Start, dann
   `exec /usr/sbin/sshd -D -e`. Das Dockerfile hat die Stages `ubuntu` und `trixie`. Die
   Profilkonfiguration wählt der Container beim Start aus. Jedes Profil setzt
   `KexAlgorithms` exakt in der Reihenfolge aus den Architekturentscheidungen und
   `LogLevel DEBUG1`.
7. **KEX-Ziel im Runner.** Das neue Ziel ist in `run.mjs` an den Docker-Modus gebunden.
   Es nutzt Build, Labels, Bereitschaftsprüfung über `waitForBanners` und Cleanup wie
   `docker-target.mjs`. Jedes Cleanup wird per `defer` registriert, bevor sein Container
   angelegt wird. Die beiden Stages werden nacheinander gebaut, so bleibt der
   serialisierte Abbau mit `stepGuard` (`docker-target.mjs:59-81`) unverändert. Paralleles
   Bauen kommt nur infrage, wenn eine gemessene Laufzeit das Timeout gefährdet. Die
   bestehenden Profile und Ports bleiben unberührt. Kann das KEX-Ziel nicht starten,
   wird das als Grund „nicht verfügbar“ festgehalten, statt den Lauf abzubrechen.
   Die neue Anforderung `kex` in `lib/context.mjs` trägt ein Kennzeichen, das
   `check()` auswertet:
   - Im Docker-Modus mit `CI=true` scheitert ein KEX-Fall, wenn das Ziel fehlt oder
     unvollständig beschrieben ist.
   - Im Modus `local` (auch im CI-Job `local-proofs`, der mit `CI=true` läuft) und lokal
     ohne Docker wird mit Begründung übersprungen.

   Die KEX-Fälle werden keine harten Nachweise; die Zahl von 15 harten Nachweisen in
   ADR 0008 bleibt (Nutzerentscheidung vom 06.12.2026).

8. **Tests.** `kex.test.mjs` prüft pro Profil:
   - Die OpenSSH-Version aus dem Server-Banner (`SSH-2.0-OpenSSH_<version>`). Dafür gibt
     `probeBanner` in `lib/net.mjs` das gelesene Banner künftig zurück. Erwartet wird
     genau `9.6p1` für Ubuntu 24.04 und mindestens 9.9 für das zweite Image, verglichen
     numerisch nach Haupt- und Nebenversion (10.0 > 9.9). Damit fällt ein Image-Wechsel
     auf, der die Profile stillschweigend entwertet. Paket-Revisionen spielen keine Rolle.
   - Eine Verbindung mit gepinntem Host-Key, Public-Key-Anmeldung, Exec mit Exit-Code
     und einen SFTP-Roundtrip (eine Datei schreiben und wieder lesen).
   - Das ausgehandelte Verfahren aus `docker logs`: mindestens eine Zeile
     `kex: algorithm:`, und alle tragen den erwarteten Namen.
   - Die Erwartungen: `sntrup-openssh` → `sntrup761x25519-sha512@openssh.com`,
     `sntrup-rfc` → `sntrup761x25519-sha512`, `hybrid-all` → `mlkem768x25519-sha256`,
     `classical` → `curve25519-sha256`.
9. **CI.** `test:integration` läuft in zwei Jobs, die beide die KEX-Images bauen:
   `docker-integration` in `.github/workflows/ssh-native.yml` (`ubuntu-24.04-arm`) und
   `Integration Check` in `.github/workflows/integration-check.yml` (ubuntu-24.04 amd64,
   über `pnpm agent:check:integration`). Beide Basis-Images müssen für amd64 und arm64
   verfügbar sein, was der Index-Digest sicherstellt. Unter arm64 installiert
   `ubuntu:24.04` von ports.ubuntu.com. Die Build-Dauer wird deshalb im ersten CI-Lauf
   gegen das Build-Timeout von 600 s pro Image (`lib/docker-target.mjs:25`) geprüft.
   **Grenze:** Kommt einer der beiden Jobs auf weniger als 5 Minuten an sein Job-Timeout
   (30 Minuten) heran, stoppt die Umsetzung. Ob parallel gebaut, das Timeout angehoben
   oder ein Profil gestrichen wird, entscheidet dann der Nutzer. Die Workflows selbst
   ändern sich voraussichtlich nicht. Die Tool-Pins im Kopf von `ssh-native.yml` (zig,
   cargo-zigbuild, `GLIBC_MAX`) werden laut ihrem Kommentar beim russh-Update überprüft.
10. **Doku.** ADR 0008 bekommt die neuen Quellenverweise, das Ergebnis aus Schritt 4 und
    im Abschnitt „Advisory Exception“ die Entscheidungen aus Schritt 5. In
    `packages/ssh-native/README.md` wird die russh-Version angepasst. In
    `docs/user-guide/README.md` kommt ein kurzer Satz zur automatischen Aushandlung
    hybrider KEX dazu. Ändert die Prüfung aus Schritt 9 die glibc-Untergrenze oder eine
    andere Plattformanforderung, werden `docs/user-guide/README.md#supported-platforms`
    und `docs/user-guide/migration.md` mitgezogen (AGENTS.md). Neue Wörter wandern in
    `cspell.json`.
11. **Release.** Die Umsetzung wird als Conventional Commit `feat(ssh-native): …`
    ausgeliefert, release-please übernimmt den Rest. Die verlinkten Versionen von
    paratix, create-paratix und ssh-native sowie die sechs Plattformpakete laufen über
    den bestehenden Publish-Ablauf in `publish.yml` → `ssh-native.yml`.

### Komponentenstruktur

Nicht relevant: keine UI und keine neue Laufzeitkomponente.

### Zustandsverwaltung

Nicht relevant: Das Update ändert keinen Zustand im Transport.

### API-Integration

Nicht relevant: Die öffentliche API von `@paratix/ssh-native` und `paratix` bleibt gleich.

### Styling-Ansatz

Nicht relevant: keine UI.

### Barrierefreiheit

Nicht relevant: keine UI.

### Randfälle

- Ein Server bietet SNTRUP mit `@openssh.com`-Suffix und curve25519 an (OpenSSH 9.6p1
  mit Standardkonfiguration): Der Client handelt SNTRUP aus, nicht curve25519.
- Ein Server bietet ML-KEM, SNTRUP und curve25519 an: Der Client wählt ML-KEM, auch
  wenn der Server curve25519 vorn listet.
- Ein Server bietet nur klassische KEX an: Die Verbindung kommt wie bisher mit
  `curve25519-sha256` zustande.
- Unter 0.66.1 fehlt im Angebot ein Algorithmus, oder ein zusätzlicher kommt dazu
  (z. B. durch `hash-sha1` oder ein Kompressions-Feature): Der Angebotstest fällt rot
  aus, und die Umsetzung stoppt mit der Entscheidung beim Nutzer (Vorgehen, Schritt 2).
- russh 0.66.1 hat einen neuen `client::Handler`-Callback mit annehmendem Default: Er wird
  ablehnend überschrieben (Vorgehen, Schritt 4).
- `sntrup-kem` ist ein Release Candidate: Das ist bewusst akzeptiert, wenn Schritt 5
  sauber durchläuft. Bei einem Befund stoppt die Umsetzung.
- Ein Server schickt einen SNTRUP-Ciphertext mit falscher Länge: Erwartet wird ein
  Verbindungsfehler und keine Panik. Schickt er einen mit richtiger Länge, aber falschem
  Inhalt, scheitert die Verbindung an der Prüfung von Exchange-Hash und
  Host-Key-Signatur. Beides wird in Schritt 5 durch Lesen des Codes belegt, nicht durch
  einen Test.
- Das KEX-Ziel startet nicht (Image-Build oder Container scheitert): Im Docker-Modus
  mit `CI=true` scheitern die vier KEX-Fälle, die übrigen Tests und harten Nachweise
  laufen weiter. Lokal werden die Fälle mit Begründung übersprungen.
- Das Backend `ring` statt `aws-lc-rs`: KEX mit ML-KEM und SNTRUP muss mit beiden
  Backends kompilieren. Clippy und die Tests laufen mindestens für den Default; ein
  `cargo check --no-default-features --features ring` sichert die zweite Variante ab.
- Der Modus `test:integration:local` (lokales sshd ohne Docker, auch im CI-Job
  `local-proofs`): Die KEX-Profile werden mit Begründung übersprungen, die übrigen Tests
  laufen weiter.

## Akzeptanzkriterien

- [ ] `packages/ssh-native/Cargo.toml` verlangt russh 0.66.1 mit
      `default-features = false`. Der erweiterte KEXINIT-Test bestätigt, dass das erste
      KEXINIT des Clients genau die unter 0.65.1 aufgezeichneten Namenslisten sendet: KEX,
      Cipher und MAC in beide Richtungen, Kompression und Host-Keys. Einzige Änderung sind
      `sntrup761x25519-sha512` und `sntrup761x25519-sha512@openssh.com` in der KEX-Liste.
      `Cargo.lock` löst `curve25519-dalek` auf ≥ 5.1.0 und `pin-project-lite` auf eine nicht
      zurückgezogene Version auf.
- [ ] `pnpm rust:check` läuft grün (fmt, clippy `-D warnings`, `cargo test` mit dem
      angepassten DSA-Fixture, `cargo deny check licenses bans sources`).
      `cargo check --no-default-features --features ring` kompiliert.
- [ ] `cargo deny --locked check advisories` meldet keinen unbehandelten Befund. Jede
      verbleibende Ausnahme steht mit Begründung in `deny.toml` und in ADR 0008.
- [ ] ADR 0008 enthält das Ergebnis des Vergleichs der Sicherheitspfade (Handler-Trait,
      Host-Key- und Zertifikatspfad, Zeroization) und die Prüfung von `sntrup-kem`. Es
      verweist nicht mehr auf russh-0.65.1-Quellen.
- [ ] `pnpm --filter @paratix/ssh-native test:integration` mit `CI=true` läuft
      grün, einschließlich aller harten Nachweise aus `lib/proofs.mjs`. Dazu kommen vier
      neue KEX-Fälle, die tatsächlich laufen und nicht übersprungen werden, mit je
      Versionsprüfung über das Banner, Host-Key-Pinning, Public-Key-Anmeldung, Exec und SFTP:
  - gegen OpenSSH 9.6p1 aus Ubuntu 24.04 mit `curve25519-sha256` vorn ausgehandelt
    `sntrup761x25519-sha512@openssh.com`;
  - gegen ein separates Profil (OpenSSH ≥ 9.9) mit `curve25519-sha256` vorn ausgehandelt
    `sntrup761x25519-sha512`;
  - bei Angebot von curve25519, SNTRUP und ML-KEM (in dieser Reihenfolge) ausgehandelt
    `mlkem768x25519-sha256`;
  - gegen ein rein klassisches Profil ausgehandelt `curve25519-sha256`.
- [ ] Auf dem Umsetzungs-PR laufen `ssh-native.yml` (Build und Smoke-Test aller sechs
      Plattformziele, `local-proofs`, `docker-integration`) und `Integration Check` grün,
      jeweils mit mindestens 5 Minuten Abstand zum Job-Timeout.
- [ ] `pnpm agent:check` läuft grün.
- [ ] Nach dem Merge (Release-Verantwortlicher): Der nächste Release veröffentlicht
      alle sechs nativen Plattformpakete mit russh 0.66.1. Der Publish-Lauf setzt `sha256`
      erst nach bestandenen Smoke-Tests für alle sechs Ziele.

## Validierungsplan

- Der erweiterte KEXINIT-Test läuft vor dem Update unter 0.65.1 grün und danach unter
  0.66.1 mit den beiden SNTRUP-Namen als einziger Änderung.
- `pnpm rust:check` mit `PARATIX_RUST_CHECK=always`.
- `cargo deny --locked check advisories` in `packages/ssh-native` (cargo-deny 0.20.2).
- `cargo check --no-default-features --features ring` in `packages/ssh-native`.
- Vorher `pnpm build`, danach `pnpm --filter @paratix/ssh-native test:integration`
  gegen einen erreichbaren Docker-Daemon, einmal mit `CI=true`. Im Testbericht müssen die
  vier KEX-Fälle als bestanden erscheinen, nicht als übersprungen.
- Negativprobe für die Anforderung `kex`: ein Lauf mit `CI=true` im Docker-Modus und
  absichtlich fehlendem KEX-Ziel lässt die KEX-Fälle scheitern, die übrigen Tests laufen.
- `pnpm --filter @paratix/ssh-native test:integration:local` mit `CI=true`: Die
  KEX-Fälle werden übersprungen, der Lauf bleibt grün.
- `pnpm --filter @paratix/ssh-native test:smoke` gegen das lokal gebaute Binary.
- `pnpm --filter paratix test:integration` als Regressionsschutz für den Controller,
  weil sich das Verhalten von `ssh` über die Anbindung ändern kann (AGENTS.md).
- `pnpm agent:check`.
- CI auf dem PR: `check`, `Integration Check` und `ssh-native.yml` mit Plattformmatrix,
  `local-proofs` und `docker-integration`, jeweils mit mindestens 5 Minuten Abstand zum
  Job-Timeout.

## Annahmen und offene Punkte

- Annahme (aus dem Issue, nicht am Code geprüft): Die Feature-Namen von russh 0.66.1,
  die Default-KEX-Reihenfolge (ML-KEM vor SNTRUP vor curve25519), `Mpint::from_bytes`
  sowie die Advisories zu `chrono`, `pin-project-lite` und `curve25519-dalek` stimmen so,
  wie das Issue sie nennt. Die Schritte 1, 2 und 5 prüfen das vor allem anderen.
- Annahme: OpenSSH 9.6p1 kennt nur `sntrup761x25519-sha512@openssh.com`. Den Namen
  ohne Suffix und ML-KEM gibt es erst ab OpenSSH 9.9. `debian:trixie-slim` liefert
  OpenSSH ≥ 9.9 (erwartet 10.0p1). Der Versionscheck über das Banner (Vorgehen, Schritt 8)
  macht eine falsche Annahme sofort sichtbar.
- Annahme: Mit `LogLevel DEBUG1` schreibt sshd die Zeile `kex: algorithm: <name>` ins Log
  (`kex_choose_conf`). Das wird beim Bau des Fixtures zuerst geprüft. Fehlt die Zeile,
  kommt als Ersatz der Log-Eintrag auf `DEBUG2`/`DEBUG3` infrage, aber keine neue
  öffentliche API in der Anbindung. Die DEBUG-Logs enthalten nur Schlüssel und
  Fingerprints, die pro Lauf neu erzeugt werden, den Benutzer `paratix` und
  Loopback-Adressen, keine Geheimnisse.
- Verifizierter Kontext (Basis `db5d7014`): russh 0.65.1 mit `features = ["rsa"]`;
  `Cargo.lock` mit `curve25519-dalek` 5.0.0, `pin-project-lite` 0.2.17 und `ml-kem` 0.3.3,
  ohne SNTRUP-Crate. `SAFE_KEX_ORDER` in russh 0.65 beginnt mit `mlkem768x25519-sha256`
  (geprüft an den Quellen von 0.65.0 im lokalen Cargo-Registry-Cache). Das bestehende
  Fixture basiert auf `debian:bookworm-slim` und hat kein `KexAlgorithms`-Profil. Der
  einzige Angebotstest prüft nur die Host-Key-Liste. `check()` in
  `lib/context.mjs:94-105` überspringt eine unerfüllte Anforderung auch mit `CI=true`
  stillschweigend; nur `hardProof()` (`:117-133`) scheitert dann.

## Plan-Review

**Ergebnis:** Freigegeben

### Zusammenfassung

| Bereich     | Kritisch | Wichtig | Hinweis |
| ----------- | -------: | ------: | ------: |
| Architektur |        0 |       1 |       0 |
| Sicherheit  |        0 |       2 |       1 |
| Datenschutz |        0 |       0 |       0 |
| Fehlerfälle |        0 |       1 |       1 |
| Testbarkeit |        0 |       0 |       1 |
| Umfang      |        0 |       0 |       0 |
| Wartbarkeit |        0 |       0 |       1 |

Tiefer interaktiver Plan-Review vom 06.12.2026: unabhängige Prüfung mit
`effective-delivery`, belegt am Code der Basis `db5d7014` und an den russh-Quellen.
Alle Befunde sind eingearbeitet. Eine Entscheidung hat der Nutzer getroffen.

### Befunde

- **Architektur, wichtig, eingearbeitet:** Der Plan behandelte ML-KEM als neu. russh 0.65
  bietet es aber schon an erster Stelle an. Die Erwartung wächst jetzt nur um die beiden
  SNTRUP-Namen. Die Profile `hybrid-all` und `classical` gelten als Regressionsschutz.
- **Sicherheit, wichtig, eingearbeitet:** Ein Basislinien-Test auf Ebene von `Preferred`
  hätte nicht geprüft, was tatsächlich gesendet wird (umgeschriebene KEX-Liste,
  `kex-strict-c-v00`, Kompression). Die Key-Liste wäre zudem zirkulär gewesen. Ersatz:
  Der bestehende KEXINIT-Test wird auf alle Namenslisten erweitert.
- **Sicherheit, wichtig, per Entscheidung eingearbeitet:** Es fehlte ein Weg für den Fall,
  dass sich das bisherige Angebot unter 0.66 nicht halten lässt. Der Nutzer hat
  entschieden: Die Umsetzung stoppt und legt die Abweichung zur Entscheidung vor, ohne
  eigene Listen und ohne stillschweigend akzeptierte Zusatzverfahren.
- **Fehlerfälle, wichtig, eingearbeitet:** Die Anforderung `kex` ließ sich mit dem
  heutigen `check()` nicht bauen, und ein Startfehler des KEX-Ziels hätte den ganzen Lauf
  abgebrochen. Jetzt beschrieben: ein Kennzeichen an der Anforderung, das `check()`
  auswertet, das Feld `kex` im Descriptor, Startfehler als Grund „nicht verfügbar“ und
  Cleanup per `defer` vor jedem Container.
- **Testbarkeit, Hinweis, eingearbeitet:** `probeBanner` verwirft das Banner. Es wird
  jetzt zurückgegeben, die Versionen werden numerisch verglichen. Die falsche Begründung
  zur Bereitschaftsprüfung ist korrigiert.
- **Wartbarkeit, Hinweis, eingearbeitet:** Ein Build-Argument hätte die Digests vor
  Renovate versteckt. Jetzt gibt es ein Dockerfile mit zwei benannten, gepinnten Stages.
- **Fehlerfälle, Hinweis, eingearbeitet:** Die Stages werden nacheinander gebaut. Es gilt
  eine feste Laufzeitgrenze (5 Minuten Abstand zum Job-Timeout, sonst Stopp), und die
  Build-Dauer unter arm64 wird geprüft.
- **Sicherheit, Hinweis, eingearbeitet:** Das Verhalten bei fehlerhaftem Ciphertext ist
  präzisiert: falsche Länge führt zu einem Fehler, falscher Inhalt zur impliziten
  Zurückweisung. Dazu kommen der Fehlercode, Panik unter `unwind` und der Beleg durch
  Lesen des Codes.

### Review-Verlauf (2026-12-06, effective-flow plan)

Ergebnis damals: Freigegeben

#### Zusammenfassung

| Bereich     | Kritisch | Wichtig | Hinweis |
| ----------- | -------: | ------: | ------: |
| Architektur |        0 |       0 |       0 |
| Sicherheit  |        0 |       2 |       1 |
| Datenschutz |        0 |       0 |       0 |
| Fehlerfälle |        0 |       0 |       2 |
| Testbarkeit |        0 |       2 |       1 |
| Umfang      |        0 |       0 |       0 |
| Wartbarkeit |        0 |       0 |       1 |

Lückenanalyse und internes Plan-Review vom 06.12.2026 (unabhängige Prüfung mit
`effective-delivery`). Alle Befunde wurden eingearbeitet; eine Entscheidung kam aus der
Sammelrunde.

#### Befunde

- **Testbarkeit, wichtig, eingearbeitet:** Die SNTRUP-Profile boten SNTRUP allein an und
  hätten nur die Unterstützung gezeigt, nicht die Bevorzugung gegenüber curve25519.
  Seitdem steht curve25519 in jedem Profil serverseitig vorn.
- **Testbarkeit, wichtig, per Entscheidung eingearbeitet:** `check()` überspringt auch
  mit `CI=true` still. Der Nutzer hat eine neue Anforderung `kex` gewählt, keine harten
  Nachweise.
- **Sicherheit, wichtig, eingearbeitet:** Schwächere zusätzlich angebotene Algorithmen
  wären unbemerkt geblieben. Damals kam ein Basislinien-Test dazu, im tiefen Review durch
  den KEXINIT-Test ersetzt.
- **Sicherheit, wichtig, eingearbeitet:** Vergleich der sicherheitsrelevanten
  russh-Pfade zwischen 0.65.1 und 0.66.1, plus weitere veraltete Verweise.
- **Sicherheit, Hinweis, eingearbeitet:** Prüfumfang für `sntrup-kem` erweitert.
- **Fehlerfälle, Hinweis, eingearbeitet:** Versionscheck über das Banner statt `sshd -V`.
- **Fehlerfälle, Hinweis, eingearbeitet:** Ein Container pro Profil statt mehrerer
  sshd-Instanzen.
- **Testbarkeit, Hinweis, eingearbeitet:** `Integration Check` baut die KEX-Images
  ebenfalls.
- **Wartbarkeit, Hinweis, eingearbeitet:** Bedingter Doku-Schritt für
  Plattformanforderungen.

## Offene Punkte

- Keine offenen Punkte.

## Workflow-Abschluss

**Datum:** 2026-12-06
**Workflow:** `effective-flow build` (Quality), umgesetzt auf dem Plan-PR #306

### Umsetzung

- **Anforderung:** Der native Transport bietet die hybriden SNTRUP-Verfahren
  `sntrup761x25519-sha512` und `sntrup761x25519-sha512@openssh.com` an. ML-KEM
  (`mlkem768x25519-sha256`) stand bereits unter russh 0.65.1 an erster Stelle.
- **Architekturentscheidungen:** wie geplant. russh 0.66.1 mit `default-features = false`
  und den Features `cipher-aes-ctr`, `cipher-aes-gcm`, `kex-dh`, `kex-mlkem`, `kex-sntrup`,
  `key-ecdsa`, `key-encryption` und `key-rsa`. Damit sendet der Client byte-genau das
  Angebot von 0.65.1, ergänzt nur um die beiden SNTRUP-Namen nach ML-KEM. Die KEX-Fälle
  stehen hinter der neuen Anforderung `kex` in `lib/context.mjs`: Mit `CI=true` im
  Docker-Modus schlagen sie fehl, sonst werden sie übersprungen. Harte Nachweise sind sie
  nicht.
- **Betroffene Dateien:** `packages/ssh-native/Cargo.toml`, `Cargo.lock`, `deny.toml`,
  `src/auth.rs`, `src/sftp.rs`, `src/lib.rs`, `test/host-certificate-offer.test.mjs`,
  `test/kex-harness.test.mjs`, `test/children/kex-requirement-child.mjs`,
  `test/integration/{kex.test.mjs,net.test.mjs,run.mjs}`,
  `test/integration/lib/{context,docker-target,kex-target,net}.mjs`,
  `test/integration/kex-fixture/**`, ADR 0008, `packages/ssh-native/README.md`,
  `docs/user-guide/README.md` und `cspell.json`.

### Abweichungen vom Plan

- **russh-sftp 4.0.0 statt einer Advisory-Ausnahme:** russh-sftp 3 zog `chrono` mit
  RUSTSEC-2026-0543 nach. Auf Entscheidung des Nutzers wurde russh-sftp in diesem PR
  auf 4.0.0 gehoben (`jiff` statt `chrono`). `src/sftp.rs` nutzt dafür `SftpHandle` statt
  eines String-Handles.
- **Keine Advisory-Ausnahmen mehr:** Auch RUSTSEC-2023-0071 entfällt, weil `rsa` 0.10.0
  die Korrektur enthält. `deny.toml` hat `ignore = []`, und ADR 0008 markiert die
  Advisory-Ausnahme als erledigt.
- **`probeBanner` bleibt boolesch:** Das neue `readBanner()` liefert das Banner, und
  `waitForBanner(s)` geben die Banner zurück. Bestehende Aufrufer bleiben unverändert.
- **Log-Auswertung als reine Funktion:** `parseKexAlgorithms()` liegt in
  `lib/kex-target.mjs` und hat eigene Unit-Tests.
- **Docker-Suiten nicht lokal gelaufen:** Die Umsetzungsumgebung hat keinen
  Docker-Daemon. `pnpm --filter @paratix/ssh-native test:integration` im Docker-Modus
  (einschließlich der vier KEX-Fälle und der harten Nachweise gegen echtes sshd) und
  `pnpm --filter paratix test:integration` laufen erst in der PR-CI (`docker-integration`,
  `Integration Check`).

### Testergebnisse

Alle Läufe über die Projekt-Runner-Umgebung:

- `PARATIX_RUST_CHECK=always pnpm agent:check`: grün (fmt, clippy `-D warnings`,
  `cargo test` 24/24, `cargo deny check licenses bans sources`, Lint, Format, Build und
  Tests).
- `pnpm typecheck`: grün.
- `cargo check --no-default-features --features ring`: grün.
- `cargo deny --locked --offline check advisories` gegen einen Snapshot der
  Advisory-Datenbank vom 2026-12-06: `advisories ok`.
- ssh-native-Tests: 118/118, darunter der KEXINIT-Angebotstest (5/5, alle zehn
  Namenslisten sowie `first_kex_packet_follows` und das reservierte Feld) und die
  KEX-Harness-Tests. `test/integration/net.test.mjs`: 12/12.
- paratix-Unit-Tests: 6701 bestanden, 28 übersprungen. In-Process-Nachweis H4: grün.
- Docker-Integrationssuiten: nicht lokal ausgeführt (siehe Abweichungen).

### Ausstehende Kriterien nach dem Merge

- [ ] Nach dem Merge (Release-Verantwortlicher): Der nächste Release veröffentlicht
      alle sechs nativen Plattformpakete mit russh 0.66.1. Der Publish-Lauf setzt `sha256`
      erst nach bestandenen Smoke-Tests für alle sechs Ziele. — ausstehend

Ebenfalls offen bis zur PR-CI: die Kriterien zu
`pnpm --filter @paratix/ssh-native test:integration` mit `CI=true` (vier KEX-Fälle und
harte Nachweise) und zu den grünen Läufen von `ssh-native.yml` und `Integration Check`
auf dem Umsetzungs-PR.

## Review-Befunde

**Datum:** 2026-12-06
**Reviewer:** Rust-Reviewer, Node.js-Reviewer

### Zusammenfassung

| Status                  | Anzahl |
| ----------------------- | -----: |
| Behoben                 |      6 |
| Offen / Nicht umgesetzt |      0 |

Die Advisory-Prüfung (Rust-Info F3) wurde offline gegen einen aktuellen Snapshot
nachgeholt. Der Node-Re-Check bestätigte alle Korrekturen und fand eine falsche
JSDoc-Aussage, die ebenfalls korrigiert ist. Eine offene Restfrage für die erste CI:
ob OpenSSH 10.0 (`sshd-auth`) die Zeile `kex: algorithm:` weiterhin in `docker logs`
schreibt.
