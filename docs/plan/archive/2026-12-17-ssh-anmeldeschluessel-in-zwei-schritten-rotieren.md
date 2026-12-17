# SSH-Anmeldeschlüssel in zwei Schritten rotieren

**Planungsstatus:** Umgesetzt
**Quelle:** effective-flow plan
**Empfohlener Workflow:** Feature (`effective-flow build`)
**Issue:** #315

## Anforderung

Issue #315 (offen) verlangt eine Rotation von SSH-Anmeldeschlüsseln in zwei Stufen. Der bisherige
Zugang bleibt bestehen, bis Paratix den neuen Schlüssel über seinen eigenen SSH-Transport geprüft
hat. Ein erfolgreicher Apply allein reicht nicht als Nachweis, solange der Client noch auf den
alten Schlüssel zurückfallen kann.

- **Stufe 1 – Vorbereiten und Prüfen:** Der neue öffentliche Schlüssel kommt zusätzlich in die
  verwaltete Schlüsselquelle, mit denselben Einschränkungen (`from=`, `command=` …) wie der alte
  Eintrag. Danach öffnet Paratix eine frische Verbindung mit normaler Hostprüfung, bietet nur die
  neue Identität an, prüft das Konto und führt einen lesenden Befehl aus, bei Bedarf auch einen
  lesenden sudo-Test.
- **Stufe 2 – Abschließen:** Paratix prüft den neuen Zugang erneut, entfernt nur den alten Eintrag
  und prüft danach noch einmal. Scheitert die Prüfung vor der Entfernung, bleibt der alte Zugang
  bestehen. Für einen Fehler nach der Entfernung ist der Rückweg dokumentiert.

Mit dem Nutzer am 17.12.2026 geklärte Entscheidungen:

1. **Schnittstelle: Bausteine im Playbook, kein neuer CLI-Befehl.** Das Playbook bleibt die
   verwaltete Schlüsselquelle, und die Rotation ist eine Änderung an ihm.
   - Neu sind das Modul `ssh.verifyLogin` und ein Optionsschutz in `ssh.authorizedKeys`
     (Entscheidung 3).
   - Das vorhandene `ssh.authorizedKeys` übernimmt Eintragen und Entfernen.
   - Der Pilot entsteht, indem Stufe 1 zuerst auf den Pilot-Host angewendet wird. Die Stufe wird
     pro Ziel geführt, siehe Schritt 8.
2. **Passphrase allgemein:** `SshConfig` erhält eine `passphrase` für verschlüsselte Schlüsseldateien.
   Sie gilt für jede Verbindung, nicht nur für die Prüfung. Die Passphrase kann als String oder als
   Secret-Handle der bestehenden `secret`-Facade kommen, also auch aus 1Password (`op://…`).
3. **Optionen deklarieren, Paratix schützt vor dem Schreiben:** Der Betreiber schreibt die Optionen
   des neuen Schlüssels ins Playbook.
   - `ssh.authorizedKeys(new, { options, sameOptionsAs: old })` vergleicht sie mit den Optionen der
     alten Zeile auf dem Host. Bei Abweichung verweigert es das Schreiben, in `check`, `apply` und
     im Dry-Run.
   - Ein ausdrücklicher Schalter `allowOptionChange: true` erlaubt eine bewusste Änderung.
   - Diese Festlegung stammt aus dem vertieften Plan-Review. Sie ersetzt den früheren Abgleich in
     `verifyLogin`, der erst nach dem Schreiben der neuen Zeile gegriffen hätte.

Für die erste Version genügen reguläre Paratix-Ziele mit direktem SSH-Zugang. Ein CLI-Befehl für
mehrere Ziele mit Gesamttabelle ist nicht Teil dieses Plans.

Workflow-Empfehlung **Feature**: Es entstehen ein neues Modul, eine neue Option an einem bestehenden
Modul, eine neue Konfigurationsoption, Passphrase-Unterstützung in der nativen Anbindung und neue
Doku.

## Ergebnis-Checkpoint

**Primäre Quelle:** sebastian-software/paratix #315
**Ursprüngliches Ergebnis:** Rotation eines SSH-Anmeldeschlüssels pro Ziel in zwei Stufen. Der alte
Zugang wird erst nach einer nachweislich nur mit dem neuen Schlüssel erfolgreichen Anmeldung
entfernt. Fremde Schlüssel und Optionen bleiben erhalten, und die Ausgabe enthält keine Geheimnisse.
**Zuletzt bewerteter Versuch:** keiner
**Versuche ohne Fortschritt:** 0
**Bisheriger Ansatz:** Playbook-Bausteine (`ssh.verifyLogin`, `ssh.authorizedKeys` mit
`sameOptionsAs`), Passphrase in `SshConfig` und ssh-native, Doku-Rezept
**Fortsetzungsentscheidung:** keine

## Architekturentscheidungen

- **Neues Modul `ssh.verifyLogin` statt eines Rotationsmoduls mit Stufen.** Eintragen, Ersetzen und
  Entfernen leistet `ssh.authorizedKeys` bereits idempotent und über den Blob.
  - Dazu gehört auch `state: "absent"`, das nur die Zeilen dieses Blobs entfernt und fremde Zeilen
    samt Optionen unverändert lässt.
  - Recipes und der Runner brechen beim ersten Fehler ab. Die Folge „prüfen → entfernen → prüfen“
    ergibt daher schon die geforderte Absicherung: Bei einem Fehler vor der Entfernung wird nichts
    entfernt.
- **Optionsschutz `sameOptionsAs` in `ssh.authorizedKeys`.** Der Schutz knüpft an den vorhandenen
  Options-Guard an, der `present` heute verweigert, wenn Optionen fehlen und die vorhandene Zeile
  welche trägt.
  - **Eingaben:**
    - `sameOptionsAs` ist ein öffentlicher Schlüssel, geprüft über `assertAuthorizedKeyValue`, mit
      einem anderen Blob als `key`.
    - Er ist nur mit `state: "present"` zulässig.
    - `allowOptionChange: true` ist nur zusammen mit `sameOptionsAs` zulässig.
  - **Prüfung:** Steht der Blob von `sameOptionsAs` in der Datei, vergleicht das Modul die
    deklarierten `options` mit den Optionen dieser Zeile. Das geschieht in `check`, im Dry-Run und
    unmittelbar vor dem Schreiben in `apply`.
    - Verglichen wird die Menge der geparsten Einträge (`parseAuthorizedKeyOptionEntries`),
      unabhängig von ihrer Reihenfolge.
    - Optionsnamen werden kleingeschrieben verglichen, wie sshd sie behandelt. Werte, etwa die Liste
      in `from="a,b"`, werden byte-genau verglichen.
  - **Abbruch:**
    - Bei Abweichung bricht das Modul ab und nennt die abweichenden Optionsnamen, ohne Werte von
      `command=` auszugeben. Ausnahme: `allowOptionChange: true`.
    - Ist ein Optionsblock nicht lesbar (Parser liefert `null`), bricht es mit „Optionen nicht
      lesbar“ ab. Das zählt nie als „keine Optionen“.
    - Steht der alte Blob in mehr als einer Optionsvariante in der Datei, bricht es ebenfalls ab.
      Mit `allowOptionChange: true` geht es trotzdem weiter.
  - **Kein alter Blob in der Datei,** etwa nach Stufe 2 oder bei einem Tippfehler: Der Schutz ist
    dann inaktiv, und der Modulname vermerkt „Vergleichsschlüssel nicht vorhanden“.
  - Ohne `sameOptionsAs` verhält sich `ssh.authorizedKeys` unverändert.
- **Die frische Prüfverbindung bietet genau eine Identität an.** Sie nutzt `privateKey` (und
  `passphrase`), aber weder Agent noch Passwort-Fallback, Agent-Forwarding oder Zertifikat.
  - Die native Anbindung wählt pro Verbindung genau eine Authentifizierungsart (`session.rs`).
    Werden Agent und Schlüssel übergeben, bevorzugt sie den Agent. Die Zusage „nie Agent“ hängt
    deshalb an der TS-Schicht: Die Prüfverbindung reicht kein `agent`, kein `agentForward`, kein
    `password` und kein `certificate` durch.
  - Ein Unit-Test sichert genau das ab.
- **Hostprüfung der Prüfverbindung:** Sie übernimmt Host, `strictHostKeyChecking` und die Pins der
  Server-Definition.
  - Zusätzlich pinnt sie die rohe Hostschlüssel-Bindung der Hauptsitzung (`pinnedHostKey ??
verifiedHostKey` in `ssh.ts`). Diese gibt es auch bei `strictHostKeyChecking: "no"` ohne Pins,
    wo `verifiedHostPublicKey` fehlt. Die Prüfung ist also immer an denselben Host gebunden wie die
    Hauptsitzung. Sie schreibt keinen TOFU-Eintrag.
  - Sie nutzt **nur den Port, über den die Hauptverbindung verbunden ist**, mit genau einem Versuch:
    keine Port-Schleife wie in `tryConnectOnPorts`, kein Retry, kein Reconnect. Fehlanmeldungen
    könnten sonst Sperren durch fail2ban/sshguard auslösen und den bestehenden Zugang gefährden.
- **Internes Prüf-Hilfsmittel, Zusagen auf der CLI-Seite erzwungen.** Ein internes Hilfsmittel am
  `SshConnectionImpl` öffnet die Prüfverbindung mit eigenem Hostschlüssel-Versuch und schließt sie
  in jedem Fall wieder.
  - **Eingaben:** Es nimmt nur `{ user, privateKey, passphrase, sudo: boolean, loginOnly }` an.
  - **Eigene Durchsetzung:** Es setzt selbst durch:
    - kein Agent, kein Passwort, kein Zertifikat;
    - ein Port, ein Versuch;
    - der sudo-Test nur für `user === config.user`.
  - **sudo-Passwort:** Das Passwort setzt es selbst ein. Modulcode bekommt es nie zu sehen und
    erhält keinen generischen stdin-Weg.
  - **Zugriff:** Der öffentliche Typ `SshConnection` bleibt unverändert. Das Modul erreicht das
    Hilfsmittel über einen internen Zugriffsweg, nicht über eine öffentliche Methode. Bei Fakes und
    Wrappern ohne diesen Weg scheitert es mit klarer Meldung.
- **Bundle-Grenze:** Paratix liefert zwei Bundles aus. `dist/cli.js` enthält Runner und
  `SshConnectionImpl`, `dist/index.js` enthält die Modul- und Facade-Seite der Server-Definition.
  - Modullokale Symbole und `WeakMap`s sind über diese Grenze nicht sichtbar. Betroffen sind drei
    interne Wege:
    - die heutige Handle-Registry in `deferredSecret.ts`;
    - der Zugriff auf das Prüf-Hilfsmittel und auf die internen Verbindungsinfos
      (Client-Fingerprint, Konto, Art der Identität);
    - die Kennung „Passphrase konfiguriert“, die `rsync` liest.
  - Alle drei nutzen deshalb einen `Symbol.for`-Slot auf `globalThis` mit Versionsprüfung, nach
    dem Muster von `secretSink.ts` und `secretPrewarm.ts`.
  - Fehlt der Weg (Fakes, Wrapper), bricht `rsync` nicht ab. Ein Test belegt, dass die echte
    `SshConnectionImpl` den Abbruch auslöst.
  - Ein Dist-Test in `test/postbuild/cli.dist.test.ts` belegt das Zusammenspiel, denn Unit- und
    Integrationstests importieren aus `src/` und würden den Fehler nicht finden.
- **Prüfbefehle ohne sudo-Verpackung:** `SshConnectionImpl.exec` ruft vor jedem Befehl
  `ensureSudoReady()` auf, fragt dabei unter Umständen interaktiv und verpackt Befehle für
  Nicht-Root-Konten in sudo.
  - Die Prüfverbindung führt `id -un` deshalb über den internen Pfad ohne sudo-Verpackung aus. So
    liefert er das angemeldete Konto, nicht `root`.
  - Ein sudo-Test läuft nie über `probeSudo` und fragt nie interaktiv nach.
- **Nachweis der verwendeten Identität:** Die native Anbindung meldet nach erfolgreicher Anmeldung
  den SHA256-Fingerprint des öffentlichen Schlüssels, mit dem sie sich angemeldet hat, und die Art
  der Identität (roher Schlüssel oder Zertifikat).
  - `verifyLogin` vergleicht den Fingerprint mit dem deklarierten neuen öffentlichen Schlüssel. Bei
    einer Abweichung scheitert die Prüfung, etwa wenn die Schlüsseldatei nicht zum deklarierten
    Schlüssel passt.
  - Die Anbindung liefert den Fingerprint für Schlüsseldatei-, Zertifikats- und Agent-Anmeldungen.
    Bei Agent-Anmeldungen ist es die Identität, die der Server akzeptiert hat. Bei Zertifikaten ist
    es der Fingerprint des zertifizierten öffentlichen Schlüssels, nicht des Zertifikats.
  - Paratix legt ihn nur in internen Verbindungsinfos ab und gibt ihn im Ergebnis des internen
    Prüf-Hilfsmittels zurück. Der öffentliche Typ von `getConnectionInfo()` bleibt unverändert.
- **Warnung vor Selbstaussperrung** (Nutzerentscheidung): `verifyLogin` mit `replaces` gibt eine
  Warnzeile aus, wenn drei Bedingungen zugleich gelten:
  - das Konto der Hauptverbindung ist gleich `user`;
  - die Hauptverbindung ist mit einem rohen Schlüssel angemeldet, nicht mit einem Zertifikat;
  - dessen Fingerprint ist gleich dem von `replaces`.

  Die Warnzeile besagt, dass die Hauptverbindung den zu ersetzenden Schlüssel nutzt und vor
  Stufe 2 umgestellt werden sollte.
  - Die Warnung bricht nicht ab, denn in Stufe 1 ist dieser Zustand normal.
  - Sie ist eine maskierte stderr-Zeile (`Warning: …`, über `maskRegisteredSecrets`), wie bei
    `sshd.ts`.
  - Sie erscheint höchstens einmal pro Modulinstanz und Verbindung, auch bei doppeltem `check` im
    Recipe.
  - Damit sie in Stufe 2 schützt, tragen beide `verifyLogin` in Stufe 2 ebenfalls `replaces`.

- **Modus „nur Anmeldung“ für Konten mit erzwungenem Befehl** (Nutzerentscheidung): Bei
  `command=`, `ForceCommand` oder einer eingeschränkten Shell würde sshd statt `id -un` den
  erzwungenen Befehl ausführen.
  - Mit `loginOnly: true` meldet sich `verifyLogin` nur an, prüft den Fingerprint und schließt die
    Verbindung, ohne einen Befehl auszuführen.
  - Trägt die neue Zeile `command=` und ist `loginOnly` nicht gesetzt, bricht das Modul vor der
    Anmeldung mit einem Hinweis auf `loginOnly` ab.
  - `ForceCommand` aus `sshd.match` ist nicht erkennbar. Die Doku nennt `loginOnly` für solche
    Konten.
  - `loginOnly` und `sudo: true` schließen sich aus und werden beim Aufbau abgelehnt.
- **sudo-Test nur für das Konto der Server-Definition** (Nutzerentscheidung): `sudo: true` gilt nur,
  wenn `user` gleich `SshConfig.user` ist. Sonst bricht das Modul vor der Anmeldung mit klarer
  Meldung ab, denn das Konto der Server-Definition ist erst zur Laufzeit bekannt.
  - Ist im Lauf ein sudo-Passwort bekannt, läuft `sudo -S -p '' true` mit dem Passwort über stdin.
    Bekannt heißt: konfiguriertes `sudoPassword` oder ein Passwort, das in diesem Lauf schon
    eingegeben wurde (`cachedSudoPassword`). Das Hilfsmittel erhält dafür intern einen stdin-Weg,
    den `execRaw` heute nicht hat.
  - Ohne bekanntes Passwort läuft `sudo -n true`.
  - Der Test fragt nie neu nach, und das Passwort geht nie an ein anderes Konto.
- **`rsync` mit Passphrase** (Nutzerentscheidung): Das Modul `rsync` ruft lokales OpenSSH mit
  `-i <key> -o IdentitiesOnly=yes` auf und kann keine Passphrase übergeben.
  - Ist `SshConfig.passphrase` gesetzt, bricht `rsync` vor dem Start mit klarer Meldung ab.
  - Die Meldung nennt zwei Alternativen:
    - einen unverschlüsselten Deploy-Schlüssel;
    - den Schlüssel in den Agent laden **und** `privateKey` und `passphrase` aus `SshConfig`
      entfernen. Mit `privateKey` nutzt Paratix keinen Agent.
- **Passphrase als Secret-Eingabe, über den vorhandenen `SecretHandle`:** `SshConfig.passphrase` und
  `verifyLogin({ passphrase })` nehmen einen String oder einen `SecretHandle` an. Der Handle kommt
  aus der bestehenden `secret.provider(…).deferred(reference)` (`modules/deferredSecret.ts`); es
  gibt keinen neuen Deskriptor.
  - Für `SshConfig.passphrase` löst der Runner den Handle über den vorhandenen Lauf-Cache
    (`resolveCachedSecret`) vor dem ersten Connect auf, nach der Laufzeit-Prüfung der nativen
    Anbindung (`AGENTS.md`).
  - `verifyLogin` löst seinen Handle erst bei der Anmeldung auf, und nur wenn der neue Blob
    vorhanden ist. Ein Dry-Run vor dem Eintragen fragt also nicht nach.
  - Fehler der Auflösung (generische Meldung von `withDeferredSecret`) bleiben getrennt von Fehlern
    der Anmeldung. Die Anmeldung läuft nicht im `consume`-Callback, damit deren klassifizierte
    Ursachen erhalten bleiben.
  - Das hebt für `passphrase` die heutige Regel auf, dass `SshConfig` keine Werte aus der Facade
    bekommen kann (`llm-guide.md` Anti-Pattern 16). Ein Handle ist bei der Konstruktion schon
    vorhanden und wird erst im Lauf aufgelöst. Für `sudoPassword` bleibt die Regel unverändert.
  - Die Texte, die `deferred()` heute auf Signer-Credentials beschränken, werden verallgemeinert:
    die TSDoc in `secret.ts` und die generische Fehlermeldung in `deferredSecret.ts`.
  - **Label der manuellen Abfrage:** `deferred()` fragt bei `manual` heute fest mit dem Label „SSH
    certificate signer“. Künftig ist die übergebene `reference` das Label, auch für Signer-Handles.
    So sind zwei manuelle Abfragen in einem Lauf unterscheidbar. Die geänderte Beschriftung steht im
    Migrationshinweis.
- **Lebensdauer und Schutz der Passphrase:**
  - **Erste Linie:** Die Passphrase gelangt nie in Meldungen, Modulnamen oder die Ausgabe.
  - **Zweite Linie:** Der aufgelöste Wert liegt laufgebunden im Secret-Cache und ist im Secret-Sink
    registriert, damit er maskiert wird. Eine als String übergebene Passphrase wird ebenfalls
    registriert, in `SshConfig` beim Konstruieren der Verbindung (wie `sudoPassword`) und in
    `verifyLogin` bei der ersten Nutzung.
  - Der Sink ignoriert Werte unter 8 Zeichen. Die Maskierung ist deshalb nur die zweite Linie.
  - TSDoc und Doku empfehlen `deferred()` oder `process.env` statt eines String-Literals.
  - Für jeden Verbindungsversuch, auch bei Reconnects, entsteht aus dem Wert ein `Buffer`. Er geht
    an die Anbindung und wird danach genullt, wie heute die Schlüsselpuffer.
- **Passphrase in Rust:**
  - russh hat das Feature `key-encryption` bereits aktiv, `bcrypt-pbkdf` steht im Lockfile, und
    `decode_secret_key` nimmt schon einen Passphrase-Parameter. Es ist also kein neues Crate nötig.
  - `decode_private_key` (`auth.rs`) und die Schlüsseldekodierung in `file_certificate.rs` erhalten
    die Passphrase.
  - **Zuordnung der Fehlercodes:**
    - Fehlt die Passphrase bei einer verschlüsselten Datei, bleibt es bei `ENCRYPTED_KEY`. Dessen
      Meldungstext in `error.rs` („passphrases are not supported“) wird zum Hinweis, `passphrase` zu
      setzen.
    - Ist die Datei verschlüsselt, wurde eine Passphrase übergeben und scheitert die
      Entschlüsselung, ergibt das den neuen Code (Entwurf: `KEY_DECRYPT_FAILED`). Die Meldung
      lautet „falsche Passphrase oder beschädigte Datei“. Heute landet dieser Fall im Fallback
      `UNSUPPORTED_KEY`.
    - Alle anderen Fehler behalten ihre bisherige Zuordnung.
  - Beide Codes beenden wie heute `ENCRYPTED_KEY` den ersten Versuch ohne weitere Ports und ohne
    Reconnect.
  - Eine `passphrase` zu einer unverschlüsselten Datei wird ignoriert, wie bei OpenSSH.
  - ADR 0008 erhält einen Nachtrag, denn heute schließt er Passphrasen aus.
- **Modulsemantik von `verifyLogin`:**
  - **`check`** meldet sich an, wenn der neue Blob in `authorized_keys` steht. Bei Erfolg liefert es
    `ok`, bei einem Fehler wirft es. Der Runner macht daraus über `handleCaughtStepError` einen
    Modulfehler mit Abbruch. Fehlt der neue Blob, liefert `check` `needs-apply` und meldet sich
    nicht an.
  - **`apply`** wirft dann den Fehler „neuer Schlüssel nicht eingetragen“, denn es ändert nie etwas.
  - **`_applyDryRun`** liefert `skipped` mit Begründung, damit ein Dry-Run von Stufe 1 nicht
    scheitert, solange ein vorangehendes `ssh.authorizedKeys` den Schlüssel erst eintragen würde.
  - Eine bestandene Prüfung zählt nie als `changed`. `_dryRunBlocker` wird nicht gesetzt.
  - **Ergebnis-Cache:** Recipes rufen `check` jedes Kindes zweimal auf. Das Modul merkt sich deshalb
    ein erfolgreiches Ergebnis. Der Schlüssel ist das Verbindungsobjekt
    (`WeakMap<SshConnection, …>`) plus ein Digest des gelesenen `authorized_keys`-Inhalts.
    - Wird dieselbe Instanz vor und nach `authorizedKeys(old, absent)` genutzt, hat sich der Digest
      geändert, und die Prüfung meldet sich neu an.
    - Parallele `runPlaybook`-Läufe mit verschiedenen Zielen teilen kein Ergebnis.
    - Fehlschläge werden nicht gemerkt.
- **Geltungsbereich der Prüfung:** Prüfbar sind nur Schlüssel, deren privater Teil auf dem
  Controller liegt und deren `from=` die Quelladresse des Controllers zulässt. Schlüssel, die nur
  von anderen Quellmaschinen genutzt werden, sind nicht Teil dieses Plans.

## Betroffene Dateien

| Datei                                                                                                                                                                                                  | Beschreibung                                                                                                                                                                                                                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/ssh-native/src/auth.rs`                                                                                                                                                                      | Verschlüsselte Schlüssel mit Passphrase entschlüsseln. Falsche Passphrase nach fester Regel auf neuen Code abbilden. Fingerprint und Art der angemeldeten Identität ermitteln, auch der akzeptierten Agent-Identität. Rust-Unit-Tests.                                                                                                                                                                  |
| `packages/ssh-native/src/file_certificate.rs`                                                                                                                                                          | Passphrase beim Dekodieren des privaten Schlüssels zu einem Zertifikat.                                                                                                                                                                                                                                                                                                                                 |
| `packages/ssh-native/src/session.rs`, `src/connect.rs`, `src/error.rs`, `src/js.rs`                                                                                                                    | `passphrase` in den Verbindungsoptionen annehmen (als Puffer, nach Gebrauch genullt). Fingerprint und Art der Identität im Verbindungsergebnis. Fehlercode und Meldungstexte.                                                                                                                                                                                                                           |
| `packages/ssh-native/index.d.ts`, `lib/connect.js`, `lib/validate.js`, `lib/errors.js`                                                                                                                 | Typ und Validierung für `passphrase` (nur zusammen mit `privateKey`). Neuer Fehlercode. Felder im Ergebnis.                                                                                                                                                                                                                                                                                             |
| `packages/ssh-native/README.md`                                                                                                                                                                        | Den Satz „verschlüsselte Dateien scheitern mit `ENCRYPTED_KEY`“ durch das neue Verhalten ersetzen.                                                                                                                                                                                                                                                                                                      |
| `packages/ssh-native/test/connect.test.mjs`, `test/errors.test.mjs`, `test/integration/lib/keys.mjs`, `test/integration/auth.test.mjs`, `test/integration/file-certificate.test.mjs`                   | Verschlüsselte P-384- und Ed25519-Fixtures. Tests für richtige, falsche und fehlende Passphrase sowie Zertifikat plus verschlüsselter Schlüssel.                                                                                                                                                                                                                                                        |
| `packages/paratix/src/types.ts`                                                                                                                                                                        | `SshConfig.passphrase` mit TSDoc (Empfehlung `deferred()` oder `process.env`). Den Hinweis bei `privateKey` („load encrypted keys into an agent“) anpassen.                                                                                                                                                                                                                                             |
| `packages/paratix/src/serverDefinitionValidation.ts`                                                                                                                                                   | `passphrase` nur zusammen mit `privateKey` zulassen. Eingabeform (String oder echter `SecretHandle`) prüfen.                                                                                                                                                                                                                                                                                            |
| `packages/paratix/src/ssh.ts`, `src/transportNative.ts`, `src/transport.ts`                                                                                                                            | Passphrase pro Versuch als Puffer an die Anbindung und genullt aufräumen. String-Passphrase im Sink registrieren. Neuer Code in den Codes, die den ersten Versuch beenden. Internes Prüf-Hilfsmittel mit eigener Durchsetzung (ein Port, ein Versuch, ohne sudo-Verpackung, sudo-Passwort nur intern). Interne Verbindungsinfos und die Kennung „Passphrase konfiguriert“ über einen `globalThis`-Slot. |
| `packages/paratix/src/modules/deferredSecret.ts`, `src/secretPrewarm.ts`, `src/secretSink.ts`                                                                                                          | Handle-Registry über einen `globalThis`-Slot über beide Bundles teilen. `SecretHandle` aus `SshConfig.passphrase` vor dem Connect, aus `verifyLogin` bei der Anmeldung auflösen und registrieren. Generische Fehlermeldung verallgemeinern.                                                                                                                                                             |
| `packages/paratix/src/modules/secret.ts`                                                                                                                                                               | TSDoc von `deferred()` verallgemeinern. `reference` als Label manueller deferred-Abfragen.                                                                                                                                                                                                                                                                                                              |
| `packages/paratix/src/runner.ts`                                                                                                                                                                       | Die Passphrase der Server-Definition nach der Binding-Prüfung und vor `connectAndRegister` auflösen.                                                                                                                                                                                                                                                                                                    |
| `packages/paratix/src/modules/rsync.ts`                                                                                                                                                                | Bei gesetzter `SshConfig.passphrase` vor dem Start mit klarer Meldung abbrechen.                                                                                                                                                                                                                                                                                                                        |
| `packages/paratix/src/modules/ssh.ts`                                                                                                                                                                  | Neue Fabrik `ssh.verifyLogin`. `ssh.authorizedKeys` erhält `sameOptionsAs` und `allowOptionChange` mit Validierung beim Aufbau und TSDoc.                                                                                                                                                                                                                                                               |
| `packages/paratix/src/modules/sshVerifyLogin.ts` (neu)                                                                                                                                                 | Ablauf der Prüfung: Blob- und `command=`-Erkennung, isolierte Verbindung, Fingerprint- und Kontovergleich, optionaler sudo-Test, Warnung vor Selbstaussperrung, Ergebnis-Cache, Fehlermeldungen.                                                                                                                                                                                                        |
| `packages/paratix/src/modules/sshAuthorizedKeysContent.ts`, `sshAuthorizedKeyOptions.ts`, `sshAuthorizedKeysHelpers.ts`                                                                                | Optionsvergleich für `sameOptionsAs` im Planer, in `check`, `apply` und Dry-Run. Lesender Zugriff auf die Optionen eines Blobs für `verifyLogin`.                                                                                                                                                                                                                                                       |
| `packages/paratix/src/modules/index.ts`, `src/index.ts`                                                                                                                                                | Neue Typen exportieren.                                                                                                                                                                                                                                                                                                                                                                                 |
| `packages/paratix/test/modules/ssh/09-ssh-verify-login.test.ts` (neu), `test/modules/ssh/10-ssh-authorizedkeys-same-options.test.ts` (neu)                                                             | Unit-Tests von `verifyLogin` und `sameOptionsAs` mit Transport-Fakes.                                                                                                                                                                                                                                                                                                                                   |
| `packages/paratix/test/ssh.test.ts`, `test/serverDefinitionValidation.test.ts`, `test/transportNative.test.ts`, `test/secretSink.test.ts`, `test/modules/rsync.test.ts`, Secret-Tests für `deferred()` | Passphrase-Durchreichung auch beim Reconnect, Validierung, Nullen der Puffer, Maskierung, `rsync`-Verhalten, Label der manuellen Abfrage.                                                                                                                                                                                                                                                               |
| `packages/paratix/test/postbuild/cli.dist.test.ts`                                                                                                                                                     | Dist-Test: Ein Playbook mit `deferred()`-Passphrase und `ssh.verifyLogin` läuft über `dist/cli.js`. Der Handle löst ohne Interaktion auf, über einen `op`-Stub auf `PATH` oder `manual` mit Eingabe über stdin.                                                                                                                                                                                         |
| `packages/paratix/test/integration/keyRotation.integration.test.ts` (neu), `test/integration/harness.ts`, `test/integration/certificateHarness.ts` (`createIntegrationAgent`)                          | Docker-Ende-zu-Ende-Test der Rotation von einer Agent-Identität auf einen passwortgeschützten ECDSA-P-384-Schlüssel.                                                                                                                                                                                                                                                                                    |
| `docs/user-guide/key-rotation.md` (neu)                                                                                                                                                                | Anleitung: beide Stufen, Stufe pro Ziel, Pilot, Rückweg, Prüfung verwalteter Quellen (Bootstrap, Images/Snapshots, Restore).                                                                                                                                                                                                                                                                            |
| `docs/user-guide/README.md`, `migration.md`, `troubleshooting.md`                                                                                                                                      | Unterstützte Authentifizierung mit Passphrase. Migrationshinweis, auch zum geänderten Label manueller deferred-Abfragen. Neuer Fehlercode.                                                                                                                                                                                                                                                              |
| `packages/paratix/llm-guide.md`, `docs/module.md`                                                                                                                                                      | Referenz für `ssh.verifyLogin`, `sameOptionsAs` und `SshConfig.passphrase`. Anti-Pattern 16 und die Stellen zu verschlüsselten Schlüsseln (Abschnitt um L185, L813, L1336) anpassen.                                                                                                                                                                                                                    |
| `docs/adr/0008-ssh-transport-russh-napi.md`                                                                                                                                                            | Nachtrag: Unterstützung verschlüsselter Schlüssel mit Passphrase.                                                                                                                                                                                                                                                                                                                                       |
| `cspell.json`                                                                                                                                                                                          | Neue Begriffe, falls cspell sie meldet.                                                                                                                                                                                                                                                                                                                                                                 |

## Implementierungsdetails

### Vorgehen

Die Schritte bilden drei getrennt prüfbare Arbeitspakete:

- native Passphrase (1–2);
- `SshConfig.passphrase` mit Secret-Handle (3–4);
- `sameOptionsAs`, `verifyLogin` und Doku (5–8).

Sie können in dieser Reihenfolge als getrennte Commits oder PRs geliefert werden.

1. **Native Passphrase (ssh-native).**
   - `ConnectOptions` erhält ein optionales `passphrase` (Puffer), das nur zusammen mit
     `privateKey` gültig ist.
   - `decode_private_key` und der Zertifikatspfad entschlüsseln damit OpenSSH-Schlüssel. Das
     Ergebnis geht durch das vorhandene `ensure_signable`.
   - Die Fehlercodes folgen der Zuordnung unter „Passphrase in Rust“. Fehlermeldungen enthalten
     weder Passphrase noch Schlüsselmaterial.
   - Rust-Unit-Tests und Node-Tests ergänzen. `pnpm rust:check` bleibt grün, inklusive
     `cargo deny`.
2. **Fingerprint und Art der Client-Identität.** Nach erfolgreicher Anmeldung gibt die Anbindung
   den SHA256-Fingerprint des verwendeten öffentlichen Schlüssels zurück, im selben Format wie
   `computeFingerprint` in `knownHosts.ts`, dazu die Art der Identität (Schlüssel oder Zertifikat).
   - Das gilt für Schlüsseldatei, Zertifikat und Agent. Beim Agent nennt `agent_auth` die
     akzeptierte Identität.
   - Paratix legt beides nur in internen Verbindungsinfos ab.
3. **`SshConfig.passphrase` in Paratix.**
   - Typ und Validierung: nur mit `privateKey`, Eingabe als String oder `SecretHandle`.
   - Den Handle nach der Binding-Prüfung und vor dem ersten Connect auflösen.
   - Pro Versuch als Puffer über `connectViaPrivateKey` und `transportNative.ts` übergeben, im
     `finally` nullen.
   - Reconnects nutzen den laufgebundenen Wert. `ENCRYPTED_KEY` und der neue Code beenden den
     ersten Versuch auch beim Reconnect.
4. **Secret-Handle für die Passphrase.**
   - Wiederverwendung von `secret.provider(…).deferred(reference)`.
   - Die Registry geht auf einen `globalThis`-Slot über, damit Handles über die Bundle-Grenze
     erkannt werden.
   - Die Auflösung nutzt `resolveCachedSecret` mit dem Lauf-Cache. Bei Manual fragt sie mit der
     `reference` als Label, bei 1Password liest sie über `op read`.
   - Fremde, kopierte oder serialisierte Handles werden wie heute abgelehnt.
   - In `llm-guide.md` Anti-Pattern 16 für `passphrase` anpassen. Für `sudoPassword` bleibt es gültig.
5. **Optionsschutz `sameOptionsAs` in `ssh.authorizedKeys`.** Validierung beim Aufbau, Vergleich und
   Abbruch wie unter „Optionsschutz“ beschrieben.
   - Der Vergleich läuft im Planer, bevor eine Zeile geschrieben wird, und so auch in `check` und
     im Dry-Run.
   - Fehlermeldungen nennen Konto, abweichende Optionsnamen und beide Fingerprints, aber keine Werte
     von `command=`.
6. **Isolierte Prüfverbindung.** Das interne Hilfsmittel am `SshConnectionImpl` öffnet mit eigener
   Konfiguration eine neue Verbindung:
   - Konto, `privateKey`, `passphrase`;
   - kein Agent, kein Forwarding, kein Passwort-Fallback, kein Zertifikat;
   - Host, Host-Prüfmodus und Pins aus der eigenen Konfiguration plus die rohe Hostschlüssel-Bindung
     der Hauptsitzung als Pin;
   - nur der verbundene Port der Hauptverbindung, genau ein Versuch.

   Sie führt `id -un` ohne sudo-Verpackung und ohne `ensureSudoReady` aus, oder bei `loginOnly`
   keinen Befehl. Bei `sudo` setzt sie das im Lauf bekannte Passwort selbst ein. Sie liefert
   Fingerprint und Art der Identität und wird in `finally` geschlossen. Die Hauptverbindung bleibt
   unberührt.

7. **Modul `ssh.verifyLogin`.** Signaturentwurf:
   `ssh.verifyLogin(user, { publicKey, privateKey, passphrase?, replaces?, sudo?, loginOnly? })`.
   - **Beim Aufbau** wird validiert:
     - `user` wie bei `ssh.authorizedKeys`;
     - `publicKey` und `replaces` über `assertAuthorizedKeyValue`;
     - `privateKey` wie `SshConfig.privateKey`, also auch mit `~` (`expandHomePath`);
     - `replaces` hat einen anderen Blob als `publicKey`;
     - `loginOnly` und `sudo: true` sind nicht zugleich gesetzt.

     Unbekannte Einstellungen werden abgelehnt.

   - **Lesen:** Über die Hauptverbindung liest das Modul die `authorized_keys` des Kontos, nur
     lesend und mit den vorhandenen Konto- und Symlink-Prüfungen. Fehlt der neue Blob, gilt die
     Modulsemantik (`needs-apply`, keine Anmeldung).
   - **Vor der Anmeldung** wird geprüft:
     - Trägt die neue Zeile `command=` ohne `loginOnly`, bricht das Modul ab.
     - Ist `sudo: true` gesetzt und `user` nicht das Konto der Server-Definition, bricht es ab.
     - Die Bedingungen der Selbstaussperrungs-Warnung werden geprüft, gegebenenfalls erscheint die
       Warnzeile.
   - **Anmeldung:** über die isolierte Prüfverbindung, als `user` und nur mit der neuen Identität.
     - Der Client-Fingerprint muss dem Fingerprint von `publicKey` entsprechen.
     - Der lesende Befehl `id -un` muss `user` liefern. Mit `loginOnly: true` entfällt er.
   - **`sudo: true`:** Auf der Prüfverbindung läuft `sudo -S -p '' true` mit dem im Lauf bekannten
     sudo-Passwort (konfiguriert oder bereits eingegeben) über stdin, ohne bekanntes Passwort
     `sudo -n true`. Es gibt nie eine Rückfrage.
   - **Modulname:** enthält Konto, den neuen Fingerprint und, falls angegeben, den Fingerprint von
     `replaces`, z. B. `ssh.verifyLogin: deploy SHA256:… (ersetzt SHA256:…)`. Den Host zeigt der
     Lauf-Kopf, denn jeder Lauf gilt genau einem Ziel.
   - **Fehlermeldung:** nennt zusätzlich Host und Port sowie eine Ursache:
     - neuer Schlüssel nicht eingetragen;
     - Anmeldung abgelehnt (trägt die neue Zeile `from=`, nennt die Meldung diese Option als
       mögliche Ursache);
     - Hostschlüssel;
     - falsche Identität;
     - Konto falsch;
     - erzwungener Befehl ohne `loginOnly`;
     - sudo gescheitert.
8. **Dry-Run und Doku.**
   - **Dry-Run:** `verifyLogin` prüft auch im Dry-Run, denn die Prüfung ist rein lesend.
     - Fehlt der neue Blob, liefert `check` `needs-apply` und `_applyDryRun` `skipped` mit der
       Begründung „neuer Schlüssel noch nicht eingetragen“.
     - Ein vergessener Eintrag zeigt sich daher im Dry-Run als `skipped`, im echten Lauf als
       Fehler.
     - `sameOptionsAs` meldet eine Optionsabweichung schon im Dry-Run als Fehler.
   - **Anleitung:** `docs/user-guide/key-rotation.md` (Englisch, wie der übrige User Guide)
     beschreibt:
     - **Stufe 1 in fester Reihenfolge:**
       1. `authorizedKeys(new, { options, sameOptionsAs: old })`;
       2. `verifyLogin(new, { replaces: old })`;
       3. die bestehende Deklaration `authorizedKeys(old)`.

       Steht `new` vor `old`, sieht der Optionsschutz die alte Zeile, wie sie auf dem Host steht,
       bevor eine abweichend deklarierte alte Zeile sie umschreiben könnte.

     - **Stufe 2:**
       1. `authorizedKeys(new, …)` unverändert, also weiter mit `sameOptionsAs` und gegebenenfalls
          `allowOptionChange`;
       2. `verifyLogin(replaces: old)`;
       3. alter Schlüssel `absent`;
       4. `verifyLogin(replaces: old)`.

       Nach Abschluss aller Ziele dürfen `sameOptionsAs` und die Deklaration des alten Schlüssels
       entfallen.

     - **Stufe pro Ziel,** z. B. über getrennte Server-Definitionen oder eine Stufenvariable pro
       Host. Die Anleitung warnt ausdrücklich: Ein Ziel in Stufe 2 darf nicht mehr mit dem Stand
       von Stufe 1 angewendet werden, sonst setzt der Lauf den alten Schlüssel wieder ein. Das gilt
       auch für alte Checkouts und neue Gäste.
     - **Ablauf:** das Vorgehen mit Pilot und weiteren Zielen.
     - **Umstellung der Server-Definition:** auf den neuen Schlüssel (mit `passphrase`, z. B. aus
       1Password) vor Stufe 2, **wenn der rotierte Schlüssel der Verwaltungsschlüssel von Paratix
       ist**. Ein Schlüssel mit `command=` darf nie Schlüssel der Server-Definition werden.
     - **Rückweg** nach einem Fehler nach der Entfernung: Konsole oder Out-of-band-Zugang, alten
       Schlüssel wieder `present`.
     - **Checkliste für verwaltete Quellen:** Bootstrap-Schlüssel, z. B. von `create-paratix`,
       Images/Snapshots und Restore-Abläufe.
     - **Hinweise:**
       - fail2ban/sshguard: Die Prüfung macht pro Ausführung höchstens eine Anmeldung;
       - `loginOnly` für Konten mit `command=`, `ForceCommand` oder eingeschränkter Shell;
       - die Warnung vor Selbstaussperrung und ihre Bedingungen;
       - `rsync` bricht mit `passphrase` ab, mit den genauen Alternativen;
       - prüfbar sind nur Schlüssel mit privatem Teil auf dem Controller, deren `from=` den
         Controller zulässt.
   - **Weitere Doku:** Ergänzungen in `llm-guide.md` (inklusive Anti-Pattern 16), `docs/module.md`,
     im User Guide (`README`, `migration`, `troubleshooting`), in der ssh-native-README und ein
     Nachtrag in ADR 0008.

### API-Integration

Neue öffentliche API:

- das Modul `ssh.verifyLogin` mit seinem Optionstyp (inklusive `loginOnly`);
- die Optionen `sameOptionsAs` und `allowOptionChange` an `ssh.authorizedKeys`;
- das Feld `SshConfig.passphrase`, das einen String oder einen `SecretHandle` annimmt;
- in `@paratix/ssh-native` `ConnectOptions.passphrase`, ein neuer Fehlercode sowie Fingerprint und
  Art der Identität im Verbindungsergebnis.

Die Erweiterungen sind abwärtskompatibel. Es ändern sich nur diese Verhaltensweisen:

- Mit Passphrase gelingt die Anmeldung, statt mit `ENCRYPTED_KEY` zu scheitern.
- Eine falsche Passphrase meldet den neuen Code statt `UNSUPPORTED_KEY`.
- `rsync` bricht bei gesetzter `passphrase` ab; ohne `passphrase` ändert sich nichts.
- Manuelle Abfragen von `deferred()`-Handles zeigen die `reference` statt „SSH certificate signer“.

### Randfälle

- **Neuer Schlüssel nicht eingetragen:** `verifyLogin` meldet sich nicht an und scheitert mit „neuer
  Schlüssel nicht eingetragen“, im Dry-Run `skipped`.
- **Neuer Schlüssel eingetragen, aber abgelehnt, während der alte im Agent geladen und autorisiert
  ist:** Die Prüfung scheitert mit „Anmeldung abgelehnt“, denn die Prüfverbindung nutzt nie den
  Agent.
- **Schlüsseldatei passt nicht zum deklarierten `publicKey`:** Die Anmeldung kann gelingen, wenn die
  Datei ebenfalls autorisiert ist. Die Prüfung scheitert trotzdem am Fingerprint-Vergleich.
- **Falsche oder fehlende Passphrase:** eigener Fehlercode, kein Retry, keine Passphrase in der
  Meldung. Eine beschädigte verschlüsselte Datei mit Passphrase ergibt denselben Code.
- **Hostschlüssel der Prüfverbindung weicht von der Hauptverbindung ab:** Abbruch mit
  Hostschlüssel-Fehler, ohne TOFU-Schreibvorgang.
- **Gehärteter Host mit fail2ban/sshguard:** Pro Ausführung entsteht höchstens ein Anmeldeversuch
  auf einem Port. Das Ergebnis-Caching verhindert die doppelte Anmeldung durch Recipes.
- **Nicht-Root-Konto:** `id -un` liefert das Konto selbst, und es gibt keine sudo-Rückfrage.
- **Deklarierte Optionen des neuen Schlüssels weichen von der alten Zeile ab** (fehlendes `from=`,
  anderes `command=`): `authorizedKeys(new, { sameOptionsAs })` verweigert das Schreiben, auch im
  Dry-Run. Nur mit `allowOptionChange: true` gilt das als gewollt.
- **Alter Schlüssel steht mehrfach** (mit unterschiedlichen Optionen): Der Schutz läuft vor
  `authorizedKeys(old)`, sieht also alle Zeilen. Gibt es mehr als eine Optionsvariante, bricht er
  ab. Mit `allowOptionChange: true` geht es trotzdem weiter.
- **Alte Zeile im Playbook mit anderen Optionen deklariert als auf dem Host:** Der Schutz läuft vor
  `authorizedKeys(old)` und vergleicht mit der Zeile auf dem Host. So geht deren Einschränkung nicht
  unbemerkt verloren.
- **`sameOptionsAs` nennt einen Schlüssel, der nicht in der Datei steht:** Der Schutz ist inaktiv,
  und der Modulname vermerkt das.
- **Stufe 2 erneut ausgeführt:** Der alte Blob fehlt bereits. Beide `ssh.authorizedKeys` melden
  `ok`, beide `verifyLogin` melden sich an und melden `ok`. Es entstehen keine Duplikate.
- **Ziel in Stufe 2 wird mit dem Playbook-Stand von Stufe 1 angewendet:** Der alte Schlüssel würde
  wieder eingetragen. Das verhindert die Stufenführung pro Ziel in Schritt 8. Paratix erkennt es
  nicht selbst.
- **Mehrere Ziele:** ein Lauf pro Ziel. Ein Fehler bricht nur den Lauf dieses Ziels vor der
  Entfernung ab. Andere Ziele bleiben unberührt.
- **Hauptverbindung nutzt den alten Schlüssel und Stufe 2 entfernt ihn:** Die laufende Sitzung
  bleibt angemeldet. Ein späterer Reconnect im selben oder im nächsten Lauf scheitert. `verifyLogin`
  mit `replaces` warnt vorher, sofern Konto und rohe Identität übereinstimmen.
- **Hauptverbindung als anderes Konto oder per Zertifikat desselben Schlüssels:** keine Warnung,
  denn das Entfernen der Zeile beim rotierten Konto sperrt diese Anmeldung nicht aus.
- **Konto mit `command=` in der neuen Zeile, ohne `loginOnly`:** Abbruch vor der Anmeldung mit
  Hinweis. Mit `loginOnly` wird nur angemeldet, und der erzwungene Befehl startet nicht.
- **Konto mit `ForceCommand` aus `sshd.match`, ohne `loginOnly`:** Paratix erkennt das nicht.
  `id -un` liefert dann eine unerwartete Ausgabe, und die Prüfung scheitert an der Kontoprüfung.
  Der erzwungene Befehl ist dabei aber schon gelaufen. Die Doku nennt `loginOnly` für diesen Fall.
- **`from=` der neuen Zeile schließt den Controller aus:** Die Anmeldung wird abgelehnt, und die
  Meldung nennt `from=` als mögliche Ursache. Solche Schlüssel liegen außerhalb des Umfangs.
- **`sudo: true` für ein anderes Konto als `SshConfig.user`:** Abbruch vor der Anmeldung.
- **`rsync` mit `SshConfig.passphrase`:** Abbruch vor dem Start mit Hinweis auf die Alternativen.
- **`authorized_keys` liegt nicht am Standardort** (z. B. `AuthorizedKeysFile` angepasst): Schutz
  und Lesen nutzen dieselbe Dateiauflösung wie `ssh.authorizedKeys`. Für davon abweichende
  sshd-Konfigurationen gilt dieselbe Einschränkung wie dort.
- **Zertifikat plus verschlüsselter Schlüssel:** Die Passphrase gilt auch für den Zertifikatspfad.
- **`passphrase` bei unverschlüsselter Datei:** wird ignoriert, die Anmeldung gelingt.
- **Kurze Passphrase (unter 8 Zeichen):** Der Sink maskiert sie nicht. Sie gelangt trotzdem nie in
  Meldungen, denn das ist die erste Schutzlinie.

## Akzeptanzkriterien

- [ ] Eine verschlüsselte OpenSSH-Schlüsseldatei (Ed25519 und ECDSA P-384) meldet sich mit
      `SshConfig.passphrase` an, auch mit Zertifikat und auch beim Reconnect.
  - Ohne Passphrase scheitert sie mit `ENCRYPTED_KEY`, dessen Meldung auf `passphrase` hinweist.
  - Mit falscher Passphrase scheitert sie mit dem neuen Code.
  - Beides jeweils ohne weitere Ports und ohne Wiederholung.
- [ ] `passphrase` akzeptiert einen String und einen `SecretHandle` aus `deferred()` für `manual`
      und `1password`.
  - Die Auflösung geschieht vor dem ersten Connect und nach der Laufzeit-Prüfung der Anbindung.
  - `passphrase` ohne `privateKey` wird bei der Validierung abgelehnt.
  - Die manuelle Abfrage zeigt die `reference` als Label.
- [ ] Ein Dist-Test über `dist/cli.js` belegt: Ein Playbook mit `SshConfig.passphrase` als
      `deferred()`-Handle und mit `ssh.verifyLogin` läuft über die Bundle-Grenze.
- [ ] `ssh.authorizedKeys(new, { options, sameOptionsAs: old })` verweigert das Schreiben in
      `check`, `apply` und Dry-Run, wenn die deklarierten Optionen von der Zeile des alten Blobs auf dem
      Host abweichen.
  - Der Vergleich ist unabhängig von der Reihenfolge und ignoriert die Schreibweise der Namen.
  - Ein nicht lesbarer Optionsblock und mehrere Optionsvarianten führen ebenfalls zum Abbruch.
  - `allowOptionChange: true` hebt den Abbruch auf.
  - Ohne alten Blob ist der Schutz inaktiv, ohne `sameOptionsAs` bleibt das Verhalten unverändert.
- [ ] `ssh.verifyLogin` meldet sich in einer frischen Verbindung ausschließlich mit der angegebenen
      Schlüsseldatei an.
  - Ein Unit-Test belegt, dass die Transport-Optionen weder `agent`, `agentForward`, `password` noch
    `certificate` enthalten.
  - Ein Integrationstest belegt: Ist der Blob von `publicKey` eingetragen, zeigt `privateKey` aber
    auf eine nicht autorisierte Datei, scheitert die Prüfung mit „Anmeldung abgelehnt“. Das gilt,
    obwohl der alte, autorisierte Schlüssel im Agent geladen ist.
- [ ] Die Prüfverbindung nutzt die Hostprüfung der Server-Definition plus die rohe
      Hostschlüssel-Bindung der Hauptsitzung, nur den verbundenen Port und genau einen Versuch.
  - Ein abweichender Hostschlüssel lässt die Prüfung scheitern, auch bei
    `strictHostKeyChecking: "no"` ohne Pins.
  - Eine abgelehnte Anmeldung erzeugt pro Ausführung genau einen Anmeldeversuch, auch innerhalb
    eines Recipes.
  - Dieselbe `verifyLogin`-Instanz meldet sich nach `authorizedKeys(old, absent)` neu an.
- [ ] `ssh.verifyLogin` scheitert:
  - wenn der neue Blob fehlt („nicht eingetragen“, ohne Anmeldung);
  - wenn der Client-Fingerprint nicht zu `publicKey` passt;
  - wenn `id -un` nicht das erwartete Konto liefert;
  - wenn `sudo: true` gesetzt ist und der sudo-Test scheitert.

  Für ein Nicht-Root-Konto liefert `id -un` den Kontonamen ohne sudo-Rückfrage.

- [ ] Trägt die neue Zeile `command=`, bricht `ssh.verifyLogin` ohne `loginOnly` vor der Anmeldung
      ab. Mit `loginOnly: true` meldet es sich an, prüft den Fingerprint und führt keinen Befehl aus.
      `loginOnly` zusammen mit `sudo: true` wird beim Aufbau abgelehnt.
- [ ] `sudo: true` für ein anderes Konto als `SshConfig.user` bricht vor der Anmeldung ab. Für
      `SshConfig.user` läuft der Test mit dem im Lauf bekannten sudo-Passwort (konfiguriert oder
      bereits eingegeben) über stdin, sonst mit `sudo -n`, jeweils ohne Rückfrage. Das Passwort ist für
      Modulcode nicht erreichbar.
- [ ] `ssh.verifyLogin` gibt eine maskierte Warnzeile auf stderr aus, höchstens einmal pro Instanz
      und Verbindung, und läuft weiter. Bedingungen: Die Hauptverbindung meldet sich als `user` mit
      einem rohen Schlüssel an (auch per Agent), dessen Fingerprint gleich dem von `replaces` ist.
  - Bei anderem Konto, bei Zertifikatsanmeldung und nach der Umstellung der Hauptverbindung auf den
    neuen Schlüssel erscheint sie nicht.
- [ ] Bei gesetzter `SshConfig.passphrase` bricht `rsync` vor dem Start lokaler Prozesse ab. Die
      Meldung nennt als Alternativen einen unverschlüsselten Deploy-Schlüssel oder den Agent ohne
      `privateKey`/`passphrase` in `SshConfig`.
- [ ] Ein Recipe der Form `verifyLogin` → `authorizedKeys(old, absent)` → `verifyLogin` entfernt den
      alten Eintrag nicht, wenn die erste Prüfung scheitert. Fremde Schlüssel und ihre Optionen bleiben
      in beiden Stufen byte-gleich erhalten.
- [ ] Beide Stufen sind pro Ziel wiederholbar. Ein zweiter Lauf meldet für alle Module `ok` und
      erzeugt keine doppelten Einträge. Ein Dry-Run von Stufe 1 vor dem Eintragen meldet `verifyLogin`
      als `skipped`, nicht als Fehler.
- [ ] Der Modulname zeigt Konto, den neuen Fingerprint und bei `replaces` den alten Fingerprint.
      Fehlermeldungen nennen zusätzlich Host und Port. Ein Test mit Passphrasen ab 8 Zeichen, als
      String und als Handle, prüft: Ausgabe und Fehlermeldungen enthalten weder Passphrase noch
      privates Schlüsselmaterial.
- [ ] Ein Docker-Integrationstest deckt den Wechsel von einer Agent-Identität zu einem
      passwortgeschützten lokalen ECDSA-P-384-Schlüssel ab:
  - Stufe 1;
  - Abbruch bei abweichend deklarierten Optionen, bevor eine Zeile geschrieben wird;
  - Umstellung der Server-Definition auf den neuen Schlüssel mit `passphrase`;
  - Stufe 2;
  - Wiederholung beider Stufen;
  - Negativfall mit eingetragenem, aber nicht passendem privatem Schlüssel bei geladenem altem
    Agent-Schlüssel.
- [ ] `docs/user-guide/key-rotation.md` beschreibt:
  - beide Stufen in der festen Reihenfolge;
  - die Stufenführung pro Ziel mit Warnung vor Reaktivierung;
  - Pilot und weitere Ziele;
  - den Rückweg nach der Entfernung;
  - die Prüfung verwalteter Quellen für Bootstrap, Snapshots und Restore;
  - die Grenzen der Prüfung (privater Schlüssel auf dem Controller, `from=`).

  Außerdem sind angepasst: `llm-guide.md` (inklusive Anti-Pattern 16), `docs/module.md`, die
  User-Guide-Seiten `README`, `migration` und `troubleshooting`, die ssh-native-README und ADR 0008.

- [ ] Nach `pnpm build` laufen gegen einen erreichbaren Docker-Daemon grün:
  - `pnpm agent:check`, mit Rust-Check, weil `packages/ssh-native/src` geändert ist;
  - `pnpm --filter paratix test:dist`;
  - `pnpm --filter paratix test:integration`;
  - `pnpm --filter @paratix/ssh-native test:integration`.

## Validierungsplan

- **Rust-Unit-Tests** in `auth.rs`:
  - verschlüsselte Schlüssel richtig, falsch und ohne Passphrase;
  - beschädigte verschlüsselte Datei mit Passphrase, die den neuen Code ergibt;
  - Fingerprint und Art der Identität für Schlüsseldatei, Agent und Zertifikat (zertifizierter
    öffentlicher Schlüssel).
- **ssh-native:** Node-Tests (`test/connect.test.mjs`, `test/errors.test.mjs`) und
  Docker-Integration (`test/integration/auth.test.mjs`, `file-certificate.test.mjs`) mit neuen
  verschlüsselten Fixtures in `lib/keys.mjs`, inklusive Meldungstext von `ENCRYPTED_KEY`.
- **Paratix-Unit-Tests** mit Transport-Fakes:
  - **`sameOptionsAs`:**
    - gleiche und abweichende Optionen, Reihenfolge, Schreibweise der Namen;
    - nicht lesbarer Block, mehrere Varianten;
    - `allowOptionChange`, fehlender alter Blob, Dry-Run;
    - Validierung beim Aufbau, unverändertes Verhalten ohne Option.
  - **Validierung** von `verifyLogin` und `passphrase`, inklusive Ablehnung fremder `SecretHandle`.
  - **Prüflogik:**
    - Fingerprint-Vergleich und Konto-Prüfung;
    - sudo-Test ohne Rückfrage, auch mit zuvor interaktiv eingegebenem Passwort;
    - sudo-Ablehnung für fremde Konten;
    - `loginOnly` ohne `exec`, Abbruch bei `command=` ohne `loginOnly`.
  - **Warnung zur Selbstaussperrung:**
    - mit allen drei Bedingungen;
    - ohne Warnung bei anderem Konto und bei Zertifikat;
    - höchstens einmal pro Instanz und Verbindung.
  - **Transport und Cache:**
    - Transport-Optionen der Prüfverbindung ohne Agent, Forwarding, Passwort und Zertifikat;
    - Hilfsmittel weist sudo für fremde Konten selbst zurück;
    - ein Port, ein Versuch;
    - Ergebnis-Cache bei doppeltem `check` im Recipe, keine Wiederverwendung derselben Instanz
      nach `absent`;
    - Pinning ohne `verifiedHostPublicKey` (`strictHostKeyChecking: "no"`).
  - **Modulsemantik:** `check`, `apply` und `_applyDryRun` mit `skipped`.
  - **Secrets:**
    - Nullen der Puffer auch beim Reconnect;
    - Maskierung für Handle- und String-Passphrasen ab 8 Zeichen;
    - Label der manuellen deferred-Abfrage.
  - **`rsync`:** Abbruch bei gesetzter `passphrase` nur mit echter `SshConnectionImpl`, nicht mit
    Fakes ohne internen Weg.
- **Dist-Test** in `test/postbuild/cli.dist.test.ts` über die Bundle-Grenze, nach `pnpm build`.
- **Paratix-Integrationstest** `keyRotation.integration.test.ts` gegen Docker-sshd:
  - Ausgangslage: Agent mit altem Ed25519-Schlüssel (über `createIntegrationAgent`), autorisiert
    mit einer `from=`-Option, die in jeder Docker-Umgebung trifft (z. B. `from="!192.0.2.1,*"`),
    plus ein fremder Schlüssel;
  - Abweichungsfall: Die deklarierten Optionen des neuen Schlüssels weichen vom Host ab, und
    `authorizedKeys(new, { sameOptionsAs })` schreibt nichts;
  - Stufe 1 mit neuem verschlüsseltem P-384-Schlüssel;
  - Negativfall: Der Blob des neuen Schlüssels ist eingetragen, `privateKey` zeigt aber auf eine
    nicht autorisierte Datei, und der alte Schlüssel ist im Agent. Erwartet wird „Anmeldung
    abgelehnt“;
  - Warnung in Stufe 1, weil die Hauptverbindung per Agent den alten Schlüssel nutzt, und keine
    Warnung in Stufe 2 nach der Umstellung auf den neuen Schlüssel;
  - Server-Definition auf den neuen Schlüssel mit `passphrase` umgestellt, dann Stufe 2;
  - Wiederholung beider Stufen mit Ergebnis `ok`;
  - Prüfung, dass der fremde Schlüssel erhalten bleibt und keine Passphrase in der Ausgabe steht.
- **Befehle:** `pnpm build`, dann `pnpm agent:check`, `pnpm --filter paratix test:dist`,
  `pnpm --filter paratix test:integration` und
  `pnpm --filter @paratix/ssh-native test:integration`.

## Annahmen und offene Punkte

- Belegt: russh (`key-encryption`) und `bcrypt-pbkdf` sind vorhanden, also ist kein neues Crate
  nötig. Ein Fehler aus `check` führt über `handleCaughtStepError` zum Modulfehler mit Abbruch.
- Annahme: Ältere PEM-verschlüsselte Formate unterstützt Paratix so weit wie russh selbst. Sie sind
  kein Teil der Akzeptanzkriterien.
- Bewusst nicht im Umfang:
  - ein CLI-Befehl für mehrere Ziele mit Gesamttabelle;
  - ein Agent-Filter für einzelne Identitäten;
  - Ziele ohne direkten SSH-Zugang (Bastion/ProxyJump);
  - Schlüssel, deren privater Teil nicht auf dem Controller liegt oder deren `from=` den Controller
    ausschließt;
  - `SecretHandle` für `sudoPassword`;
  - eine automatische Erkennung der Stufe pro Ziel;
  - die Prüfung, dass der alte Schlüssel nach Stufe 2 tatsächlich abgelehnt wird.

## Plan-Review

**Ergebnis:** Freigegeben

### Zusammenfassung

| Bereich     | Kritisch | Wichtig | Hinweis |
| ----------- | -------: | ------: | ------: |
| Architektur |        0 |       0 |       1 |
| Sicherheit  |        0 |       1 |       1 |
| Datenschutz |        0 |       0 |       1 |
| Fehlerfälle |        0 |       1 |       2 |
| Testbarkeit |        0 |       1 |       0 |
| Umfang      |        0 |       1 |       0 |
| Wartbarkeit |        0 |       0 |       1 |

### Befunde

Vertieftes interaktives Plan-Review vom 17.12.2026. Alle Befunde sind eingearbeitet. Ein Befund
wurde vom Nutzer entschieden.

- **Sicherheit, Wichtig – entschieden und eingearbeitet:**
  - **Problem:** Der Optionsabgleich in `verifyLogin` griff erst, nachdem `authorizedKeys(new)`
    eine schwächer deklarierte Zeile geschrieben hatte.
  - **Anpassung:** Optionsschutz `sameOptionsAs` in `ssh.authorizedKeys`, wirksam vor dem
    Schreiben und im Dry-Run. Der Abgleich in `verifyLogin` entfällt.
- **Testbarkeit, Wichtig – eingearbeitet:**
  - **Problem:** Der Negativfall „neuer Schlüssel nicht eingetragen“ bewies die Agent-Isolation
    nicht, weil dabei gar keine Anmeldung stattfindet.
  - **Anpassung:** Randfall getrennt. Neuer Negativfall: Der Blob ist eingetragen, die Datei passt
    nicht, und der alte Schlüssel ist im Agent.
- **Fehlerfälle, Wichtig – eingearbeitet:**
  - **Problem:** Manuelle `deferred()`-Abfragen trugen fest das Label „SSH certificate signer“.
  - **Anpassung:** Die `reference` ist das Label. Der Migrationshinweis nennt die Änderung.
- **Umfang, Wichtig – eingearbeitet:**
  - **Problem:** Prüfbar sind nur Schlüssel mit privatem Teil auf dem Controller und
    passendem `from=`.
  - **Anpassung:** Grenze in Architektur, Randfällen, Doku und „nicht im Umfang“ festgehalten. Die
    Fehlermeldung nennt `from=` als mögliche Ursache.
- **Sicherheit, Hinweis – eingearbeitet:**
  - **Problem:** Zusagen zu Agent, sudo-Konto und Versuchen hätten nur im Modul gegolten.
  - **Anpassung:** Das Hilfsmittel auf der CLI-Seite setzt sie selbst durch und gibt das
    sudo-Passwort nicht heraus.
- **Fehlerfälle, Hinweis – eingearbeitet:**
  - **Problem:** Die Selbstaussperrungs-Warnung hätte bei anderem Konto oder Zertifikat fehlalarmiert.
  - **Anpassung:** Konto und Art der Identität fließen in die Bedingung ein.
- **Fehlerfälle, Hinweis – eingearbeitet:**
  - **Problem:** In Schritt 7 und einem Akzeptanzkriterium stand noch nur `sudoPassword`.
  - **Anpassung:** Dort steht jetzt das im Lauf bekannte Passwort.
- **Datenschutz, Hinweis – eingearbeitet:**
  - **Problem:** Der Sink maskiert keine Werte unter 8 Zeichen.
  - **Anpassung:** Maskierung ist die zweite Schutzlinie. Tests nutzen Werte ab 8 Zeichen, und die
    Doku empfiehlt `deferred()` oder `process.env`.
- **Wartbarkeit, Hinweis – eingearbeitet:**
  - **Problem:** Im Doku-Rezept fehlten drei Punkte: Stufe 2 mit unverändertem Schutz, der
    Umstieg nur für Verwaltungsschlüssel und der genaue `rsync`-Hinweis.
  - **Anpassung:** Alle drei ergänzt.
- **Architektur, Hinweis – eingearbeitet:**
  - **Problem:** Für `KEY_DECRYPT_FAILED` fehlte eine Unterscheidungsregel.
  - **Anpassung:** verschlüsselt, mit Passphrase und Entschlüsselung gescheitert ergibt den neuen
    Code. Alles andere bleibt bei der bisherigen Zuordnung.

### Review-Verlauf (2026-12-17, plan)

Ergebnis damals: Überarbeitung nötig

#### Zusammenfassung

| Bereich     | Kritisch | Wichtig | Hinweis |
| ----------- | -------: | ------: | ------: |
| Architektur |        1 |       1 |       2 |
| Sicherheit  |        0 |       3 |       1 |
| Datenschutz |        0 |       0 |       1 |
| Fehlerfälle |        0 |       2 |       2 |
| Testbarkeit |        0 |       0 |       3 |
| Umfang      |        0 |       0 |       0 |
| Wartbarkeit |        0 |       0 |       2 |

#### Befunde

Internes Review (Phase 6) und Nach-Review nach der Sammelrunde. Alle Befunde außer einem waren
eingearbeitet. Dieser eine betraf die schwächere neue Zeile vor dem Abgleich und war offen.

- **Architektur, Kritisch:**
  - **Problem:** Die Bundle-Grenze machte modullokale Registry und Zugriffswege unsichtbar.
  - **Anpassung:** `globalThis`-Slot und Dist-Test.
- **Architektur, Wichtig:**
  - **Problem:** `rsync` konnte nicht erkennen, ob eine Passphrase gesetzt ist.
  - **Anpassung:** Kennung über den internen Weg.
- **Sicherheit, Wichtig:**
  - **Problem:** In Stufe 1 hätte der Abgleich deklarierte mit deklarierten Optionen verglichen.
  - **Anpassung:** feste Reihenfolge.
- **Sicherheit, Wichtig:**
  - **Problem:** Ohne Pins gab es keine Hostbindung.
  - **Anpassung:** Pin auf die rohe Bindung der Hauptsitzung.
- **Sicherheit, Wichtig – damals offen:**
  - **Problem:** Eine schwächere neue Zeile wurde vor dem Abgleich geschrieben.
- **Fehlerfälle, Wichtig:**
  - **Problem:** Der Ergebnis-Cache war nur an die Instanz gebunden.
  - **Anpassung:** Schlüssel aus Verbindung und Digest.
- **Fehlerfälle, Wichtig:**
  - **Problem:** Die Quelle des sudo-Passworts war unklar.
  - **Anpassung:** das im Lauf bekannte Passwort, mit stdin-Weg.
- **Hinweise:**
  - Fingerprint nur intern;
  - Fingerprint bei Zertifikaten;
  - Schreibweise und nicht lesbare Optionen;
  - Maskierung von String-Passphrasen;
  - Auflösung der `verifyLogin`-Passphrase;
  - Ausgabekanal der Warnung;
  - `from=` im Test;
  - nicht interaktiver Dist-Test;
  - `test:dist` im Validierungsplan;
  - Meldungstext von `ENCRYPTED_KEY`;
  - Texte zu `deferred()`.

## Offene Punkte

- Keine offenen Punkte.

## Workflow-Abschluss

**Datum:** 2026-12-17
**Workflow:** `effective-flow apply` → `effective-flow build` (Quality)

### Anforderung

Issue #315: SSH-Anmeldeschlüssel in zwei Schritten rotieren. Verschlüsselte Schlüsseldateien
melden sich mit `ssh.passphrase` an (String oder `deferred()`-Handle, etwa aus 1Password).
`ssh.verifyLogin` prüft die Anmeldung mit dem neuen Schlüssel über eine isolierte Verbindung.
`ssh.authorizedKeys` schützt mit `sameOptionsAs` die Optionen der alten Zeile.

### Architekturentscheidungen

- `@paratix/ssh-native`: `ConnectOptions.passphrase` (Buffer, nach Gebrauch genullt), neuer
  Fehlercode `KEY_DECRYPT_FAILED`, `AuthInfo.publicKeyFingerprint`. Das Dekodieren und
  Entschlüsseln des Schlüssels läuft als Preflight vor TCP auf dem Blocking-Pool von tokio und ist
  per `AbortSignal` abbrechbar; `readyTimeout` umfasst nur noch den Netzwerkteil.
- Verschlüsseltes Legacy-PEM außer RSA mit AES-128-CBC wird vor jedem Passphrase-Versuch mit
  `UNSUPPORTED_KEY` (`encrypted-pem`) abgelehnt.
- Paratix: Die Passphrase wird nach der Laufzeit-Prüfung der nativen Anbindung aufgelöst und
  lauf-bezogen maskiert. Die gemeinsamen `globalThis`-Slots
  `paratix.deferredSecret.registry` und `paratix.ssh.internalAccess` (je Version 1) verbinden
  die Bundles `dist/cli.js` und `dist/index.js`.
- `ssh.verifyLogin` führt auf der isolierten Verbindung erst dann Befehle aus und sendet das
  sudo-Passwort erst dann, wenn der erwartete Fingerprint und das erwartete Konto bestätigt sind.
- Abweichungen vom Plan (im Review als akzeptabel bewertet): Der Hinweis auf den inaktiven
  Schutz steht im Ergebnisdetail statt im Modulnamen; bei abweichenden Optionen meldet `check`
  `needs-apply`, Dry-Run und `apply` scheitern vor dem Schreiben; `allowOptionChange` überspringt
  den ganzen Vergleich; `verifyLogin` wirft in `apply`.

### Betroffene Dateien

68 Dateien (Rust und JS in `packages/ssh-native`, Quellen und Tests in `packages/paratix`,
Dokumentation in `docs/user-guide/` mit der neuen `key-rotation.md`, `docs/module.md`,
`packages/paratix/llm-guide.md`, Nachtrag zu ADR 0008, `cspell.json`). Neue Quellen unter
anderem `sshInternalAccess.ts`, `sshIsolatedLogin.ts`, `modules/sshVerifyLogin.ts`,
`modules/sshVerifyLoginSpec.ts`, `modules/rsyncPassphraseGuard.ts`,
`modules/sshAuthorizedKeysDryRun.ts`, `modules/sshAuthorizedKeysReadOnly.ts` und
`packages/ssh-native/src/auth_tests.rs`.

### Testergebnisse

- Vollständiger Lauf von `pnpm agent:check` in Phase 5 (vor den Review-Korrekturen): Format,
  Lint, Typecheck, Build, `rust:check` und die Tests von `ssh-native` und `create-paratix` grün.
  In `paratix test:unit` scheiterten nur vier Tests, die auf `main` (7423624f) in derselben
  Runner-Umgebung genauso scheitern (Container ohne `setresuid` und ohne C.UTF-8-Locale):
  drei in `08-ssh-authorizedkeys-local-shell`, einer in `archiveTarListing.shell.smoke`.
- Spätere Korrekturen gezielt geprüft: `format:check`, `lint`, `typecheck`, `rust:check`
  (39 Rust-Tests), `pnpm build`, `ssh-native`-Tests 133/133, betroffene `paratix`-Tests
  (2926 bestanden, nur die drei bekannten Fehler aus `08-…`), `paratix test:dist` 26/26.
- Docker-Integrationssuiten lokal nicht ausführbar (`SKIPPED (environment: docker-daemon)`);
  sie laufen im CI-Job „Integration Check“ des Pull Requests.

### Ausstehende Kriterien nach dem Merge

- Keine.

## Review-Befunde

**Datum:** 2026-12-17
**Reviewer:** Rust-Reviewer, Node.js-Reviewer

### Zusammenfassung

| Status                  | Anzahl |
| ----------------------- | -----: |
| Behoben                 |     12 |
| Offen / Nicht umgesetzt |      0 |

Drei weitere Hinweise aus der Nachprüfung wurden als unterhalb der Schwelle geschlossen
(optionale Härtung ohne konkreten Schaden): Maskierung von Fehlern, die nach dem Ende des Laufs
ausgegeben werden; Preflight ohne `readyTimeout`-Grenze (dokumentiert); fehlender Test für einen
Abbruch während des Preflights.
