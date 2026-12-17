# Paratix — Modulkatalog

> **Historical document (2026-03-12):** This planned module catalog is not a
> normative reference for the current feature set. The current module and agent
> reference is the [Paratix LLM Guide](../packages/paratix/llm-guide.md).

Alle Module, die durch das Paratix Plugin-System implementiert werden sollen.
Jedes Modul implementiert die Plugin-Schnittstelle (`check` / `apply`) und ist
idempotent, sofern nicht anders vermerkt.

> Abgeleitet aus [initialbeschreibung.md](./initialbeschreibung.md). For a current comparison with
> other automation tools, see [Choosing an automation tool](./user-guide/comparison.md).

---

## package — Paketverwaltung

| Modul               | Beschreibung                                                                                                                                                                                                                                               | Check-Strategie                                        | Aufwand |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | ------- |
| `package.installed` | Stellt sicher, dass eines oder mehrere Pakete installiert sind. Akzeptiert Paketnamen als Argumente.                                                                                                                                                       | Delegiert an den erkannten Paketmanager                | einfach |
| `package.absent`    | Stellt sicher, dass Pakete nicht installiert sind. Entfernt sie bei Bedarf. Optional `{ purge: true }`: unter apt per `apt-get purge` inkl. Konfigurationsdateien bzw. `rc`-Resten (entfernt auch abhängige Pakete), unter apk/dnf/yum normales Entfernen. | Delegiert an den erkannten Paketmanager                | einfach |
| `package.update`    | Aktualisiert Paketlisten einmal pro angegebenem Datum.                                                                                                                                                                                                     | State-Flag: `/var/lib/paratix/flags/package-update-*`  | einfach |
| `package.upgrade`   | Führt ein Paket-Upgrade einmal pro angegebenem Datum aus. Nutzt State-Flags, da die Operation teuer ist und nicht effizient geprüft werden kann.                                                                                                           | State-Flag: `/var/lib/paratix/flags/package-upgrade-*` | einfach |

## apt — Debian/Ubuntu-Konfiguration

| Modul             | Beschreibung                                                                                                                                                                                                                                                                                           | Check-Strategie                                                                   | Aufwand |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- | ------- |
| `apt.distUpgrade` | Führt ein `apt-get dist-upgrade` durch. Nutzt State-Flag mit Datum.                                                                                                                                                                                                                                    | State-Flag: `/var/lib/paratix/flags/apt-dist-upgrade-<datum>`                     | einfach |
| `apt.key`         | Fügt einen GPG-Schlüssel für APT hinzu. Lädt den Key nur via HTTPS, prüft den heruntergeladenen Schlüssel gegen einen expliziten OpenPGP-Fingerprint und speichert ihn unter `/etc/apt/keyrings/<name>.gpg` (moderne Methode, kein `apt-key`). Wird von `apt.repository` via `signed-by` referenziert. | Prüfung ob `/etc/apt/keyrings/<name>.gpg` existiert und denselben Fingerprint hat | einfach |
| `apt.repository`  | Fügt ein APT-Repository hinzu oder entfernt es. Verwaltet Dateien in `/etc/apt/sources.list.d/`. Unterstützt `signed-by` Parameter für Verknüpfung mit einem via `apt.key` installierten GPG-Schlüssel (wird automatisch aus dem Key-Namen abgeleitet, falls nicht explizit angegeben).                | Prüfung ob Datei in `/etc/apt/sources.list.d/` existiert und korrekt ist          | einfach |
| `apt.debconf`     | Setzt vorkonfigurierte Antworten für interaktive Paketinstallationen (z. B. Postfix-Konfigurationstyp).                                                                                                                                                                                                | `debconf-show <paket>` parsen                                                     | mittel  |

---

## file — Dateiverwaltung

| Modul             | Beschreibung                                                                                                                                                                                                                                                                                                                              | Check-Strategie                                                | Aufwand |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- | ------- |
| `file.copy`       | Kopiert eine lokale Datei auf den Server. Vergleicht per SHA-256-Hash, ob die Datei bereits identisch ist.                                                                                                                                                                                                                                | SHA-256-Vergleich lokal vs. remote                             | einfach |
| `file.template`   | Rendert ein Template mit dem aktuellen Env und kopiert das Ergebnis auf den Server. Templates laufen standardmäßig im Strict Mode: Env-Zugriffe brauchen explizite Modifier wie `{{key\|raw}}` oder `{{key\|shell}}`.                                                                                                                     | SHA-256 des gerenderten Templates vs. Remote-Datei             | einfach |
| `file.line`       | Stellt sicher, dass eine bestimmte Zeile in einer Datei vorhanden ist. Ohne `match`-Parameter: fuegt die Zeile am Ende hinzu, falls nicht vorhanden. Mit `match`-Parameter (Regex): ersetzt die erste Zeile die auf das Muster passt. Beispiel: `file.line("/etc/ssh/sshd_config", "PermitRootLogin no", { match: "^PermitRootLogin" })`. | `grep -qF` nach Zeile oder `grep` nach `match`-Pattern         | mittel  |
| `file.block`      | Fuegt einen Textblock mit Marker-Zeilen in eine Datei ein oder aktualisiert ihn. Marker-Format: `# BEGIN paratix: <block-name>` / `# END paratix: <block-name>`. Der Kommentar-Prefix (`#`, `//`, `;`) ist konfigurierbar (Default: `#`). Ermoeglicht wiederholtes Aktualisieren desselben Blocks.                                        | `grep` nach Marker-Zeilen, Inhalt zwischen Markern vergleichen | mittel  |
| `file.replace`    | Ersetzt alle Vorkommen eines regulaeren Ausdrucks in einer Datei.                                                                                                                                                                                                                                                                         | `grep` nach Pattern, pruefen ob Ersetzung noetig               | mittel  |
| `file.assemble`   | Setzt eine Konfigurationsdatei aus mehreren Fragmentdateien zusammen. Nützlich fuer modulare Konfigurationen (z.B. sudoers.d-Stil).                                                                                                                                                                                                       | SHA-256 der konkatenierten Fragmente vs. Zieldatei             | mittel  |
| `file.properties` | Verwaltet Dateieigenschaften eines bereits existierenden Pfads: Berechtigungen (`mode`), Besitzer (`owner`), Gruppe (`group`). Aendert weder den Datei-Typ noch erstellt oder loescht es Pfade. Fuer Verzeichnisse `file.directory`, fuer Loeschen `file.absent`, fuer Typ-Pruefungen `when.fileExists` / `when.symlinkExists` verwenden. | `stat`-Befehl, Vergleich aller gesetzten Properties            | mittel  |
| `file.directory`  | Stellt sicher, dass ein Verzeichnis existiert, optional mit bestimmten Berechtigungen und Besitzer.                                                                                                                                                                                                                                       | `test -d` + `stat`                                             | einfach |
| `file.absent`     | Stellt sicher, dass eine Datei oder ein Verzeichnis nicht existiert.                                                                                                                                                                                                                                                                      | `test -e`                                                      | einfach |
| `file.stat`       | Ruft Datei-Metadaten ab (Groesse, Berechtigungen, Timestamps, etc.) und schreibt sie als Meta-Eintraege in den Env. Aendert nichts am Server.                                                                                                                                                                                             | Immer `ok` (reines Lesen)                                      | einfach |

---

## service — Dienstverwaltung

| Modul              | Beschreibung                                                                                                                                                      | Check-Strategie                             | Aufwand |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------- | ------- |
| `service.running`  | Stellt sicher, dass ein Dienst laeuft. Startet ihn bei Bedarf.                                                                                                    | `systemctl is-active <dienst>`              | einfach |
| `service.stopped`  | Stellt sicher, dass ein Dienst gestoppt ist.                                                                                                                      | `systemctl is-active <dienst>`              | einfach |
| `service.enabled`  | Stellt sicher, dass ein Dienst beim Systemstart aktiviert ist.                                                                                                    | `systemctl is-enabled <dienst>`             | einfach |
| `service.disabled` | Stellt sicher, dass ein Dienst beim Systemstart deaktiviert ist.                                                                                                  | `systemctl is-enabled <dienst>`             | einfach |
| `service.restart`  | Startet einen Dienst neu. Wird primaer als **Signal** in Recipes verwendet und nur ausgefuehrt, wenn innerhalb der Recipe ein Modul `changed` zurueckgegeben hat. | Signal-basiert (kein eigenstaendiger Check) | einfach |
| `service.reload`   | Laedt die Konfiguration eines Dienstes neu (ohne Neustart). Wird wie `service.restart` als Signal verwendet.                                                      | Signal-basiert (kein eigenstaendiger Check) | einfach |
| `service.facts`    | Sammelt Statusinformationen aller Dienste und schreibt sie als Meta-Eintraege in den Env. Aendert nichts am Server.                                               | Immer `ok` (reines Lesen)                   | einfach |

---

## systemd — Systemd-spezifisch

| Modul          | Beschreibung                                                                                                                  | Check-Strategie                  | Aufwand |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ------- |
| `systemd.unit` | Deployt eine eigene Systemd-Unit-Datei auf den Server und fuehrt `systemctl daemon-reload` aus, falls sie sich geaendert hat. | SHA-256-Vergleich der Unit-Datei | einfach |

---

## user — Benutzerverwaltung

| Modul          | Beschreibung                                                                                                                                               | Check-Strategie                        | Aufwand |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------- | ------- |
| `user.present` | Stellt sicher, dass ein Benutzerkonto existiert. Kann UID, Shell, Home-Verzeichnis, Gruppen und Passwort-Hash konfigurieren. Schreibt `user.home` in Meta. | `id <user>` + Vergleich der Properties | einfach |
| `user.absent`  | Stellt sicher, dass ein Benutzerkonto nicht existiert. Kann optional das Home-Verzeichnis loeschen.                                                        | `id <user>`                            | einfach |

---

## group — Gruppenverwaltung

| Modul           | Beschreibung                                                             | Check-Strategie       | Aufwand |
| --------------- | ------------------------------------------------------------------------ | --------------------- | ------- |
| `group.present` | Stellt sicher, dass eine Systemgruppe existiert. Kann GID konfigurieren. | `getent group <name>` | einfach |
| `group.absent`  | Stellt sicher, dass eine Systemgruppe nicht existiert.                   | `getent group <name>` | einfach |

---

## sshd — SSH-Server-Konfiguration

| Modul         | Beschreibung                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Check-Strategie                                                         | Aufwand   |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- | --------- |
| `sshd.port`   | Ändert den SSH-Port in der `sshd_config`. Validiert auch im Dry-Run, dass der Zielport in der statischen `ssh.ports`-Liste der Serverdefinition eingetragen ist. Schreibt `sshd.port` in Meta, wodurch Paratix die SSH-Verbindung auf den neuen Port umstellt.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `sshd_config` auslesen und Port vergleichen                             | einfach   |
| `sshd.config` | Setzt einzelne Konfigurationsoptionen in `sshd_config` (z.B. `PermitRootLogin`, `PasswordAuthentication`). Akzeptiert Key-Value-Paare.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `sshd_config` parsen, Werte vergleichen                                 | einfach   |
| `sshd.match`  | Verwaltet einen deklarativen `Match`-Block (Kriterien `user`/`group`, nur Klartextnamen) als Drop-in `/etc/ssh/sshd_config.d/<name>.conf`. Erlaubt nur eine feste Direktivenliste (z.B. `DisableForwarding`, `PermitTTY`, `ForceCommand`) und verlangt im Hauptfile ein `Include /etc/ssh/sshd_config.d/*.conf` vor dem ersten `Match`. Prueft den gestagten Include-Baum mit `sshd -t` und die Wirkung mit `sshd -T -C` fuer einen `verifyUser`, lehnt Kriterien ab, die auf den Verbindungsbenutzer passen (`allowConnectionUser`), laedt nur per Reload neu und stellt bei Fehlern den vorherigen Zustand wieder her. Fremde Dateien ohne Paratix-Marker bleiben unangetastet. `/var/lib/paratix/sshd-match-pending-<name>` vermerkt eine Aenderung ohne bestaetigten Reload; der Zustand bleibt needs-apply, bis ein spaeteres `apply` sshd neu laedt. | Drop-in-Datei samt Marker vergleichen, Wirkung per `sshd -T -C` pruefen | aufwendig |

---

## ssh — SSH-Client-Konfiguration

| Modul                | Beschreibung                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Check-Strategie                                                                          | Aufwand |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------- |
| `ssh.knownHosts`     | Fuegt einen Host zur `known_hosts`-Datei hinzu oder entfernt ihn.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | `ssh-keygen -F <host>`                                                                   | einfach |
| `ssh.authorizedKeys` | Verwaltet SSH-Public-Keys in der `authorized_keys`-Datei eines Benutzers. Kann Keys hinzufuegen oder entfernen. Optional mit strukturierten Key-Optionen (`options`, z.B. `restrict`, `command`, `from`). Identitaet ist der Key-Blob (Algorithmus plus Base64), nicht die ganze Zeile: `present` ersetzt die Zeile und entfernt Duplikate, `absent` entfernt jede Zeile des Keys. Ohne `options` schlaegt `present` fehl, wenn eine bestehende Zeile desselben Keys Optionen traegt; `options: {}` entfernt sie bewusst. Schreibt in `~/.ssh` als Zielbenutzer (benoetigt `setpriv` oder `runuser` aus util-linux; das Home-Verzeichnis muss existieren). Mit `sameOptionsAs` (und `allowOptionChange`) muss die bestehende Zeile eines anderen Keys, z.B. des abzuloesenden, exakt die deklarierten Optionen tragen, bevor der neue Key geschrieben wird (Schluesselrotation). | `authorized_keys` ohne Symlink-Folgen lesen, Zeilen parsen und nach Key-Blob vergleichen | mittel  |
| `ssh.verifyLogin`    | Beweist read-only, dass ein neuer Key allein anmeldet, bevor der alte entfernt wird: liest `authorized_keys`, meldet sich ueber eine eigene Pruefverbindung nur mit dem neuen Private Key an (kein Agent, einmaliger Versuch), vergleicht den akzeptierten Fingerprint und fuehrt `id -un` aus (`loginOnly` ueberspringt das). Siehe [Schluesselrotation](./user-guide/key-rotation.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `authorized_keys` lesen, Anmeldung mit dem neuen Key pruefen                             | mittel  |

---

## ufw — Firewall (Uncomplicated Firewall)

| Modul         | Beschreibung                                                              | Check-Strategie     | Aufwand |
| ------------- | ------------------------------------------------------------------------- | ------------------- | ------- |
| `ufw.rule`    | Fuegt eine Firewall-Regel hinzu (allow/deny fuer Ports oder Port-Listen). | `ufw status` parsen | einfach |
| `ufw.enabled` | Stellt sicher, dass UFW aktiviert ist.                                    | `ufw status`        | einfach |

---

## cron — Cronjob-Verwaltung

| Modul      | Beschreibung                                                                                                                                                    | Check-Strategie                         | Aufwand |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- | ------- |
| `cron.job` | Verwaltet Eintraege in der Crontab eines Benutzers. Kann Jobs hinzufuegen, aendern oder entfernen. Identifiziert Jobs ueber einen eindeutigen Kommentar-Marker. | `crontab -l` parsen, nach Marker suchen | einfach |

---

## hostname — Hostnamen-Verwaltung

| Modul          | Beschreibung                               | Check-Strategie                     | Aufwand |
| -------------- | ------------------------------------------ | ----------------------------------- | ------- |
| `hostname.set` | Setzt den Hostnamen des Servers dauerhaft. | `hostname` abfragen und vergleichen | einfach |

---

## git — Git-Deployments

| Modul       | Beschreibung                                                                                                                               | Check-Strategie                                                  | Aufwand |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------- | ------- |
| `git.clone` | Klont ein Git-Repository oder aktualisiert es auf einen bestimmten Branch, Tag oder Commit. Nützlich fuer Code-Deployments auf den Server. | `git rev-parse HEAD` im Zielverzeichnis vs. gewuenschte Referenz | mittel  |

> **Hinweis:** Authentifizierung fuer private Repositories (SSH-Agent-Forwarding,
> Deploy-Keys) ist aktuell nicht im Scope. `git.clone` funktioniert mit
> oeffentlichen Repositories und Repositories, die ueber bereits auf dem Server
> konfigurierte SSH-Keys erreichbar sind.

---

## download — Datei-Downloads

| Modul            | Beschreibung                                                                                                                                                                                                                                                            | Check-Strategie                                          | Aufwand |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ------- |
| `download.url`   | Lädt eine Datei von einer HTTPS-URL auf den Server herunter. Nutzt `curl` (Default) mit Fallback auf `wget` falls curl nicht installiert ist. Verlangt `sha256` oder explizit `allowUnverifiedDownload: true`; `http://` ist nur mit `allowInsecureHttp: true` erlaubt. | Checksum der existierenden Datei vs. erwartete Checksum  | mittel  |
| `download.large` | Wie `download.url`, aber für große Dateien. Nutzt zusätzlich ein State-Flag, da der Download teuer ist; der gleiche HTTPS- und Integritätsvertrag gilt auch für große Dateien.                                                                                          | State-Flag: `/var/lib/paratix/flags/download-<url-hash>` | mittel  |

Downloads brauchen immer eine explizite Integritätsentscheidung: entweder
`sha256` für die Prüfung der heruntergeladenen und bereits vorhandenen Datei
oder `allowUnverifiedDownload: true`, wenn ein ungeprüfter Download bewusst
akzeptiert wird. HTTPS ist der Standard; `http://`-URLs und HTTP-Redirects
laufen nur mit `allowInsecureHttp: true`.

---

## archive — Archiv-Verwaltung

| Modul             | Beschreibung                                                                                      | Check-Strategie                                        | Aufwand |
| ----------------- | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------ | ------- |
| `archive.extract` | Entpackt ein Archiv (tar, zip, gz) auf dem Server. Optional mit vorherigem Upload vom Controller. | Pruefung ob Zielverzeichnis existiert und Inhalt passt | mittel  |

Tar-Symlinks und -Hardlinks werden nur entpackt, wenn ihr Ziel – bei Symlinks vom eigenen
Verzeichnis aus, bei Hardlinks vom Archiv-Stamm aus und auch über die Symlinks des Archivs hinweg
aufgelöst – innerhalb von `destination` bleibt; absolute Ziele, ein Link anstelle des
Zielverzeichnisses selbst, Einträge unterhalb eines Archiv-Symlinks, Hardlinks auf oder durch einen
Archiv-Symlink, ein mehrfach vorkommender Pfad mit einem Symlink unter seinen Vorkommen und
abweichenden Typen oder Zielen sowie Zip-Symlinks werden abgelehnt. Ein Eintrag, dessen Pfad oder
(bei Hardlinks) Ziel ein Pfadsegment `..` enthält, wird in Tar- und Zip-Archiven abgelehnt, auch
wenn der normalisierte Pfad innerhalb von `destination` bliebe; `.`-Segmente und ein führendes `./`
bleiben erlaubt, ebenso `..` in Symlink-Zielen. Die Archivliste wird als striktes UTF-8 gelesen,
nie mit Ersatzzeichen. `tar` listet das Archiv unter einer UTF-8-C-Locale
(`C.UTF-8` oder `C.utf8`), wenn der Host eine hat, sonst unter `LC_ALL=C` (bsdtar immer unter
`LC_ALL=C`); bei GNU tar und bsdtar werden die Escape-Sequenzen der Liste (`\NNN`, `\\` und die
Ein-Buchstaben-Escapes für Steuerzeichen) in die gespeicherten Bytes zurückübersetzt, sodass
Nicht-ASCII-Namen unabhängig von der Locale der SSH-Sitzung akzeptiert werden. Ein Eintrag, dessen
zurückübersetzter Name kein gültiges UTF-8 ist oder der eine andere Escape-Sequenz enthält, wird
abgelehnt, weil er sich nicht dem entpackten Namen zuordnen lässt. Ein Eintrag, dessen Pfad oder
Link-Ziel einen Backslash oder U+FFFD enthält, wird in jeder Liste abgelehnt – auch nach dem
Zurückübersetzen –, weil ein anderes `tar` (etwa BusyBox) und `unzip` Escape-Sequenzen und echte
Backslashes gleich ausgeben. Ist die Archivliste geprüft, liest `archive.extract` noch vor dem
Anlegen oder Prüfen des Zielverzeichnisses in einem Befehl alle Containment-Einträge dieses
Zielverzeichnisses und legt seinen eigenen Eintrag `in-progress` an (siehe unten) – lässt er sich
nicht anlegen, endet der Durchlauf, bevor das Zielverzeichnis berührt wird. Ist das
Containment-Verzeichnis ein Symlink oder kein Verzeichnis, ist ein Containment-Eintrag oder die alte
Flag-Datei ein Symlink oder keine reguläre Datei oder lässt sich ein Containment-Eintrag oder die
alte Flag-Datei nicht lesen, verweigert der Durchlauf, bevor das Zielverzeichnis berührt wird; ein
Containment-Eintrag ohne verwertbare Liste betroffener Links verweigert dagegen nicht (siehe unten).
Noch bevor etwas entpackt wird, lehnt es dann einen Eintrag ab, dessen Pfad oder übergeordnete
Verzeichnisse auf dem Host vorhandene Symlinks sind (ein Archiv-Symlink darf den Link an seinem
eigenen Pfad ersetzen), eine Datei, einen Hardlink oder Symlink dort, wo der Host ein echtes
Verzeichnis hat, sowie ein Verzeichnis – auch ein implizites Elternverzeichnis – dort, wo der Host
kein Verzeichnis hat. Weiterhin vor jeder Kopie löst es die bereits unter `destination` vorhandenen
Symlinks gemeinsam mit denen des Archivs auf: Ein Archiv-Symlink ersetzt einen vorhandenen Symlink
am selben Pfad, vorhandene absolute Ziele innerhalb von `destination` sind erlaubt; jede andere
Typ-Kombination am Pfad eines Eintrags, ein Eintrag unterhalb eines vorhandenen Symlinks, ein Link,
der außerhalb von `destination` auflöst, oder ein Link, dessen Ziel durch einen Pfad führt, der sich
von einem vorhandenen Symlink (des Archivs oder bereits auf dem Host) nur in Groß- und
Kleinschreibung (U+1E9E, das große ẞ, zählt wie `ß` als `ss`), Unicode-Normalisierung (NFC, NFD oder
Kompatibilitätsformen) oder ignorierbaren Zeichen wie U+200D, U+200C, U+FEFF oder U+00AD
unterscheidet, verhindert das Entpacken, weil ein Dateisystem, das Groß- und Kleinschreibung nicht
unterscheidet oder Namen normalisiert, diesem Symlink folgen kann. Die Link-Regeln des Archivs
selbst (außer der Regel für den Stamm) vergleichen die Pfade der Einträge unter derselben Faltung:
Der Symlink `x/L -> y` verhindert den Eintrag `x/l/f`, der Symlink `a/b/S -> ../../x` einen Hardlink
`h` auf `a/b/s` und der Symlink `Foo -> bar` eine Datei `foo`; mehrfache Einträge ohne Symlink, etwa
die regulären Dateien `Makefile` und `makefile`, bleiben erlaubt. Dieser Vergleich ist rein
lexikalisch, verweigert also auf Hosts mit Unterscheidung von Groß- und Kleinschreibung dieselben
Archive, und er fasst womöglich mehr Schreibweisen zusammen als ein bestimmtes Dateisystem – das
verweigert nur mehr, nie weniger. Ein vorhandener Link, der nach außen zeigt, muss dann entfernt
oder nach innen umgelenkt werden.

Geprüft werden nur die Links, auf die das Archiv wirken kann: die Symlinks des Archivs selbst und
jeder vorhandene Symlink, dessen Auflösung durch einen Pfad führt, den das Archiv schreibt (den Pfad
eines Eintrags oder eines seiner Elternverzeichnisse, verglichen unter derselben Faltung von Groß-
und Kleinschreibung und Normalisierung), direkt oder über einen weiteren solchen Link. Ein
vorhandener Symlink, dessen Pfad sich von einem Symlink des Archivs nur in Groß- und
Kleinschreibung, Unicode-Normalisierung oder ignorierbaren Zeichen unterscheidet (etwa wenn der Host
das `a/s` des Archivs als `A/S` auflistet), wird vor und nach dem Zusammenführen wie dieser Link des
Archivs geprüft: Zeigt er nach außen, verhindert er das Entpacken, nach dem Zusammenführen lässt er
den Durchlauf fehlschlagen, und der Containment-Eintrag des Durchlaufs hält ihn fest. Da dieser
Vergleich lexikalisch ist, prüft er auf Hosts mit Unterscheidung von Groß- und Kleinschreibung
womöglich auch einen unbeteiligten Link – das verweigert nur mehr, nie weniger. Jeder andere
vorhandene Symlink – auch einer, der aus `destination` hinauszeigt, eine Schleife bildet oder einen
ungewöhnlichen Namen trägt, etwa das `bin/python3 -> /usr/bin/python3` einer virtuellen
Python-Umgebung – bleibt unbeachtet (außer von der unten beschriebenen Prüfung des ganzen
Zielverzeichnisses) und unverändert. Ein Archiv ohne Symlinks (darunter jedes Zip-Archiv) kann nicht
ändern, wie ein Pfad auflöst; für es führt diese Prüfung keinen Befehl aus, und die Prüfung nach dem
Zusammenführen läuft nur, solange Containment-Einträge des Zielverzeichnisses Links festhalten oder
keine verwertbare Liste enthalten (siehe unten). Für ein Archiv mit Symlinks listet ein Befehl alle
Symlinks unter `destination` mit Pfaden relativ dazu auf, bis zu einer Obergrenze von 64 MiB
erfasster Ausgabe; ein Zielverzeichnis mit mehr Symlinks lässt die Prüfung mit der Meldung
fehlschlagen, es enthalte zu viele Symlinks für die Prüfung. Die Liste überträgt jeden Namen
außerhalb von druckbarem ASCII hexadezimal kodiert und dekodiert ihn Byte für Byte: Ein gültiger
UTF-8-Name behält seine genaue Schreibweise (auch ein wörtliches U+FFFD), ein geprüfter Link, dessen
Pfad oder Ziel kein gültiges UTF-8 ist oder der über einen solchen Link auflöst, lässt sich dagegen
nicht prüfen und verhindert das Entpacken, bis er umbenannt oder entfernt ist; eine fehlerhaft
aufgebaute Liste oder ein doppelter Link-Pfad lässt die Prüfung fehlschlagen. Mit GNU `find` auf dem
Host wird ein Verzeichnis unter `destination`, das sich nicht lesen oder durchsuchen lässt,
gemeldet, statt die Liste scheitern zu lassen: Ein geprüfter Link, der hinein auflöst, oder ein
Eintrag des Archivs darin oder darunter verhindert das Entpacken, weil er sich nicht prüfen lässt;
die Links in einem solchen Verzeichnis selbst werden nicht geprüft (eine bekannte Grenze). Ohne GNU
`find` (busybox, die BSDs) lässt jedes nicht lesbare Verzeichnis unter `destination` die Prüfung
fehlschlagen. Lässt sich ein Symlink unter `destination` während der Prüfung nicht lesen, schlägt
sie ebenfalls fehl, mit einer Meldung, die den Link nennt, wenn sich sein Name übertragen lässt.

Der Host bricht das Zusammenführen per GNU `timeout` nach 100 Sekunden ab (10 Sekunden später
erzwungen), also vor dem Befehls-Timeout von 120 Sekunden; fehlt `timeout`, scheitert das
Zusammenführen, bevor etwas kopiert wird. Hat das Zusammenführen begonnen, läuft für ein Archiv mit
Symlinks – und, solange Containment-Einträge Links festhalten oder keine verwertbare Liste enthalten
(siehe unten), für jedes Archiv – immer eine Prüfung derselben Links (der Symlinks des Archivs und
jedes Symlinks, dessen Auflösung durch einen Pfad führt, den das Archiv schreibt), auch nach einem
fehlgeschlagenen oder abgebrochenen Zusammenführen, das bereits Einträge kopiert haben kann: Sie
löst die Links wie die Prüfung vor dem Zusammenführen auf, ohne den Host auflösen zu lassen, und
wertet Namensvarianten ebenfalls als Verstoß. Danach fragt sie den Kernel in einem gebündelten
Befehl (`test -e` und `test -ef`, begrenzt durch das Symlink-Limit des Kernels; nie `realpath` oder
`readlink -f`), ob jeder geprüfte Link, den sie als innen liegend einstuft, tatsächlich den
aufgelösten Pfad erreicht. Ein Link, der ein vorhandenes Objekt erreicht, muss genau diesen Pfad
erreichen. Ein Link, der nichts erreicht, gilt deshalb allein noch nicht als unbedenklich, denn wer
durch ihn schreibt, legt den fehlenden Namen dort an, wohin der Kernel den Rest seines Ziels
auflöst: Die Prüfung geht den Zielpfad des Links von seiner vollen Länge zurück bis zum Verzeichnis
des Links und vergleicht den ersten Punkt, der auf dem Host oder im Modell existiert, mit der
Stelle, an die das Modell denselben Punkt legt; beide müssen existieren und dasselbe Objekt sein.
Löst der Kernel einen Link zu einem anderen Objekt auf, weicht der nächste vorhandene Punkt ab oder
existiert er nur auf einer Seite (etwa bei einem Ziel, das mit `..` aus einem fehlenden Verzeichnis
heraussteigt, auch wenn sich durch den Link noch nichts schreiben lässt), oder existiert kein Punkt
seines Zielpfads, gilt das als Verstoß. Löst ein geprüfter Link über einen anderen Symlink auf,
der selbst nicht geprüft wird, gleicht derselbe Befehl auch dessen Ziel ab; eine Abweichung dort
gilt als Verstoß des geprüften Links, die Meldung nennt den gefolgten Link, und festgehalten wird
nur der geprüfte Link. Lässt sich dieser Abgleich nicht vollständig durchführen,
schlägt der Durchlauf fehl – auch dann, wenn der Eintrag eines geprüften Links für den Abgleich
größer als 64 KiB würde (ein Ziel mit sehr vielen Segmenten). Ein Baum ohne Verstoß kostet zwei
Befehle, wenn ein geprüfter Symlink als innen liegend eingestuft wird, sonst einen und für ein
Archiv ohne Symlinks keinen (solange Containment-Einträge Links festhalten oder keine verwertbare
Liste enthalten: eine Liste und höchstens einen Abgleich), unabhängig von der Zahl der Einträge; ein
Verstoß kostet keinen weiteren, die erneute Prüfung festgehaltener Links oder des ganzen
Zielverzeichnisses für ein Archiv mit Symlinks ebenfalls nicht. Diese Prüfung meldet nur: Sie
entfernt, verschiebt oder ändert nichts. Jeder verstoßende Link – einer, der außerhalb auflöst,
einer, der sich innerhalb des Symlink-Limits nicht auflösen lässt, etwa bei einer Schleife, eine
Namensvariante, eine Abweichung des Kernels oder ein Link, der sich wegen eines nicht lesbaren
Verzeichnisses oder eines Namens ohne gültiges UTF-8 nicht prüfen lässt – lässt den Durchlauf
fehlschlagen. Die Meldung nennt die ersten 10 betroffenen Links mit Pfad, gespeichertem Ziel und
Grund, fasst den Rest als `(and N more)` zusammen und hält fest, dass nichts entfernt oder geändert
wurde. Die betroffenen Links müssen von Hand entfernt oder nach innen umgelenkt werden.

Jeder Durchlauf hält sein Ergebnis in seinem eigenen Containment-Eintrag fest, einer Datei
`run-<hex>` mit 32 Hex-Ziffern im Containment-Verzeichnis des Zielverzeichnisses,
`/var/lib/paratix/flags/archive-containment-<sha256>.d/` (`<sha256>` ist der SHA-256-Hash des
normalisierten Zielpfads). Er legt diesen Eintrag als `in-progress` an, sobald er die Entpack-Sperre
des Zielverzeichnisses hält (siehe unten) und bevor er das Zielverzeichnis berührt, ohne dabei einen
vorhandenen Namen zu ersetzen, und er schreibt nur seinen eigenen Eintrag neu, nie den eines anderen
Durchlaufs. Der `in-progress`-Eintrag hält den SHA-256-Digest des
Containment-Bereichs des Archivs fest (seiner Symlinks und jedes Pfads, den es schreibt, zusammen
mit einer Algorithmus-Kennung und der Unicode-Version der Node.js-Laufzeit); seine Größe ist deshalb
unabhängig von der Zahl der Einträge fest. Bricht ein Durchlauf mit einem Fehler ab, nachdem das
Zusammenführen begonnen hat und bevor die Prüfung danach bestanden ist, schreibt er seinen Eintrag
als `stopped` mit demselben Digest neu. Schlägt ein Durchlauf fehl, nachdem das Zusammenführen
begonnen hat, hält sein Eintrag die Links fest, die die Prüfung danach ermittelt hat, relativ zu
`destination` (höchstens 256); ein Fehlschlag, bevor das Zusammenführen begonnen hat, hat nichts
veröffentlicht und hält eine leere Liste fest, während die Links, die andere Einträge festhalten, in
diesen Einträgen bleiben. Ein späterer Durchlauf mit beliebiger Quelle für dieses Zielverzeichnis
liest alle Einträge, bevor er das Zielverzeichnis berührt, und prüft die Links, die sie alle
festhalten, in seiner eigenen Prüfung nach dem Zusammenführen erneut, mit derselben lexikalischen
Auflösung und demselben Abgleich durch den Kernel: Jeder muss verschwunden sein oder nun innerhalb
von `destination` auflösen, sonst schlägt der Durchlauf mit seinem Namen fehl, und sein eigener
Eintrag hält ihn fest. Der Eintrag eines früheren Durchlaufs, der nicht zu Ende kam (er wurde
unterbrochen, brach nach Beginn des Zusammenführens mit einem Fehler ab oder konnte sein Ergebnis
nicht festhalten), hält nur den Bereichs-Digest dieses Durchlaufs fest. Stimmt der Digest mit dem des aktuellen Durchlaufs überein,
hat der frühere Durchlauf ein Archiv mit gleichwertigem Containment-Bereich entpackt (dieselben
Symlink-Pfade und geschriebenen Pfade, nach Namensvariante verglichen; Inhalte und Symlink-Ziele
gehen nicht in den Digest ein) und kann nur Links veröffentlicht haben, die der aktuelle Durchlauf
ohnehin prüft: seine eigenen Symlinks und jeden Link, dessen Auflösung durch
einen Pfad führt, den er schreibt. Die normale Prüfung des aktuellen Durchlaufs nach dem
Zusammenführen deckt diesen Eintrag dann ab, ohne das ganze Zielverzeichnis zu prüfen, und ein
Symlink außerhalb dieses Bereichs beeinflusst sie nicht, auch wenn er aus `destination` hinauszeigt.
Enthält ein Eintrag keine verwertbare Liste – weil sein Digest abweicht (der Containment-Bereich des
Archivs hat sich geändert, oder der Digest wurde von einer paratix-Version mit anderer Ableitung des
Bereichs oder unter einer anderen Unicode-Version gebildet), er ein `in-progress`-Eintrag einer
älteren paratix-Version ist, seine Prüfung die Links nicht ermitteln konnte (etwa bei einer
gescheiterten Liste oder einem Eintrag des Archivs in einem nicht lesbaren Verzeichnis), es für das
Festhalten zu viele waren (mehr als 256 Links oder 64 KiB) oder er beschädigt ist (etwa leer,
abgeschnitten oder fehlerhaft aufgebaut) –, und ebenso, wenn die einzelne Flag-Datei
`archive-containment-<sha256>.failed` älterer paratix-Versionen besteht oder es mehr als 16 Einträge
gibt, läuft der Durchlauf trotzdem normal. Seine Prüfung nach dem Zusammenführen prüft dann das
ganze Zielverzeichnis: Jeder Symlink unter `destination`, nicht nur die, auf die das Archiv wirken
kann, muss mit derselben lexikalischen Auflösung und demselben Abgleich durch den Kernel innerhalb
davon auflösen, bevor `owner` angewendet und die Marker-Dateien geschrieben werden. Findet die
Prüfung Links, die nach außen zeigen oder sich nicht auflösen lassen, schlägt der Durchlauf fehl und
nennt sie wie oben, entfernt nichts, und sein eigener Eintrag hält genau diese Links fest; die
gelesenen Einträge bleiben ebenfalls stehen, sodass der nächste Durchlauf diese Links und wieder das
ganze Zielverzeichnis prüft. Lässt sich die Prüfung nicht vollständig durchführen (eine gescheiterte
Liste, ein nicht lesbares Verzeichnis oder zu viele Symlinks), schlägt der Durchlauf mit dem Grund
fehl, sein Eintrag enthält keine verwertbare Liste, und der nächste Durchlauf prüft wieder das ganze
Zielverzeichnis. Diese Prüfung nutzt die Liste und den Abgleich der Prüfung nach dem Zusammenführen
mit: Solange ein Eintrag keine verwertbare Liste enthält, kostet sie für ein Archiv ohne Symlinks
höchstens eine Liste und einen Abgleich zusätzlich, für ein Archiv mit Symlinks keinen weiteren
Befehl. Das Lesen der Einträge und das Anlegen des eigenen kosten einen Befehl, das Entfernen nach
einem Erfolg einen weiteren, unabhängig von der Zahl der Einträge. Ein Verzeichnis
`.paratix-stage.*`, das ein abgebrochener Durchlauf in `destination` hinterlassen hat, prüft die
normale Prüfung nach dem Zusammenführen nicht, weil die Link-Regeln des Archivs oben seine Links
darin halten, und es wird nicht entfernt. Nach einem unterbrochenen Durchlauf entfernt eine
erfolgreiche Wiederholung mit einem Archiv gleichwertigen Containment-Bereichs (übereinstimmender
Digest) den Eintrag, ohne dass etwas von Hand zu tun ist.
Nach dem Aktualisieren von paratix werden die alte Flag-Datei und die
Einträge älterer paratix-Versionen wie Einträge ohne verwertbare Liste gelesen, und das ganze
Zielverzeichnis wird geprüft, bevor sie entfernt werden; eine ältere paratix-Version liest einen
Eintrag dieser Version ebenso als Eintrag ohne verwertbare Liste. Ein Zielverzeichnis, das
absichtlich einen nach außen zeigenden Symlink enthält, besteht diese Prüfung nicht, solange ein
Eintrag keine verwertbare Liste enthält, etwa ein Interpreter-Link eines virtualenv nach `/usr/bin`
im Arbeitsverzeichnis eines Runners, wenn sich der Containment-Bereich des Archivs nach einem
unterbrochenen Durchlauf geändert hat.
Bleiben Verstöße bestehen, sind die betroffenen Links zu entfernen oder umzulenken und
der Durchlauf zu wiederholen. Sind die betroffenen Links gewollt und liegen außerhalb des Bereichs,
auf den das Archiv wirken kann, kann das Löschen des Containment-Zustands die Wiederholung
ermöglichen. Dieser Schritt von Hand ist nur für Einträge ohne verwertbaren Digest oder nach einer
Änderung des Containment-Bereichs des Archivs nötig.
Die Fehlermeldung nennt diesen Schritt nur bei einer vollständig lesbaren
Prüfung des ganzen Zielverzeichnisses, wenn die normale Prüfung des aktuellen Archivs
ohne festgehaltene Links einschließlich des Abgleichs durch den Kernel bestehen würde. Dann sind
zuerst alle `archive.extract`-Durchläufe für dieses Zielverzeichnis anzuhalten oder ihr Ende
abzuwarten; solange seine Entpack-Sperre `/var/lib/paratix/flags/archive-extract-lock-<sha256>`
besteht, läuft ein Durchlauf oder wurde unterbrochen (siehe unten). Neue Durchläufe sind zu
verhindern, bis sowohl die eigene Prüfung als auch das Löschen des Zustands abgeschlossen sind. Ein laufender Durchlauf kann noch weitere Inhalte veröffentlichen;
sein Eintrag darf deshalb nicht über `run-*` gelöscht werden, solange er noch aktiv ist. Erst dann
ist das Zielverzeichnis selbst zu prüfen und sind seine `run-*`-Einträge und die alte Flag-Datei mit
`rm -f -- '/var/lib/paratix/flags/archive-containment-<sha256>.d'/run-* '/var/lib/paratix/flags/archive-containment-<sha256>.failed'`
zu löschen. Danach ist der Durchlauf zu wiederholen. Vor der Verwendung ist `<sha256>` durch den
SHA-256-Hash des normalisierten Zielpfads zu ersetzen; die Fehlermeldung nennt den genauen Befehl.
Verstöße im Bereich des aktuellen Archivs lassen sich durch das Löschen des Zustands nicht beheben.
Bei einem Fehlschlag wird weder die Marker-Datei geschrieben noch `owner` angewendet.

Nur ein Durchlauf, der einschließlich der erneuten Prüfung festgehaltener Links oder des ganzen
Zielverzeichnisses, `owner` und Marker-Dateien vollständig gelingt, entfernt Einträge, und zwar in
einem Befehl am Ende, solange er die Entpack-Sperre noch hält: jeden Eintrag, den er gelesen hat und
dessen Inhalt sich seitdem nicht geändert hat (er übernimmt jeden per atomarem Umbenennen und
vergleicht dessen SHA-256 mit dem gelesenen), die alte Flag-Datei eingeschlossen, und danach seinen
eigenen. Ein Eintrag, der inzwischen neu geschrieben wurde, bleibt stehen, und der nächste Durchlauf
liest ihn. Eine Ablehnung beim Anlegen oder Prüfen des Zielverzeichnisses, durch die Prüfungen vor
dem Entpacken, durch die Prüfung vor dem Zusammenführen, beim Zusammenführen, durch die Prüfung
danach oder weil der Durchlauf seine Entpack-Sperre verloren hat, lässt den Eintrag des Durchlaufs
stehen. Solange ein Eintrag oder die alte Flag-Datei besteht, und solange das Containment-Verzeichnis
ein Symlink, kein Verzeichnis oder nicht lesbar ist, meldet `check` für jedes Archiv mit diesem
Zielverzeichnis `needs-apply`. Stürzt ein Durchlauf beim Entfernen der Einträge ab, bleibt ein
Eintrag `run-…-claim-<n>` zurück, der ein gewöhnlicher Eintrag ist und `check` bei `needs-apply`
hält.

Durchläufe für dasselbe Zielverzeichnis werden durch eine Entpack-Sperre je Zielverzeichnis
nacheinander ausgeführt, das Verzeichnis `/var/lib/paratix/flags/archive-extract-lock-<sha256>`
(derselbe `<sha256>` wie beim Containment-Verzeichnis). Ein Durchlauf nimmt sie nach dem Hochladen,
dem Auflisten des Archivs und der Prüfung der Archiveinträge, unmittelbar bevor er seinen
Containment-Eintrag anlegt, und gibt sie frei, nachdem er die Einträge entfernt oder seinen
Fehlschlag festgehalten hat, auf jedem Weg, den der steuernde Prozess übersteht; die Freigabe
entfernt die Sperre nur, solange ihre Halterdatei noch das Token dieses Durchlaufs trägt. `check`
nimmt keine Sperre, und Durchläufe für verschiedene Zielverzeichnisse laufen weiterhin parallel. Die
Sperre enthält eine Halterdatei `holder`: Ihre erste Zeile ist ein zufälliges Token, der einzige
Wert, den paratix vergleicht, und die Zeilen danach nennen den Halter für den Betrieb:
`controller <hostname> pid <pid>` (der steuernde Rechner und seine Prozess-ID),
`started <ISO-8601-Zeit>` und `entry run-<32 Hex-Ziffern>` (der Containment-Eintrag des
Durchlaufs). Nehmen und Freigeben der Sperre kosten jeden Durchlauf einige Befehle zusätzlich.

Findet ein Durchlauf die Sperre belegt vor, versucht er sofort, eine verwaiste Sperre zu übernehmen
(siehe unten), und wartet dann bis zu 300 Sekunden; er fragt auf dem Host in Runden von höchstens
60 Sekunden ab und versucht nach jeder Runde erneut, eine verwaiste Sperre zu übernehmen. Wird die
Sperre rechtzeitig frei, nimmt er sie und läuft weiter. Andernfalls schlägt er mit einer Meldung
fehl, die das Zielverzeichnis, den Pfad der Sperre, die Halterzeilen, das Alter der Halterdatei und
den Zeitpunkt nennt, ab dem die Sperre übernommen werden kann; der Durchlauf ist zu wiederholen,
sobald der andere beendet ist.

Solange ein Durchlauf die Sperre hält, frischt er die Halterdatei etwa alle 60 Sekunden auf. Jedes
Auffrischen und eine Wache, die im selben Befehl unmittelbar vor dem Zusammenführen und unmittelbar
vor dem Entfernen der Einträge läuft, gelingen nur, solange das Sperrverzeichnis besteht, die erste
Zeile der Halterdatei das Token des Durchlaufs ist und die Halterdatei nicht älter als 300 Sekunden
ist. Ging die Sperre trotzdem verloren, schlägt der Durchlauf sichtbar fehl und nennt die Sperre:
Ein abgelehntes Zusammenführen beginnt nicht und veröffentlicht nichts, ein abgelehntes Entfernen
entfernt keinen Eintrag. Sein eigener Eintrag hält dann eine leere Liste fest, sodass `check`
`needs-apply` meldet, bis ein späterer Durchlauf die Einträge prüft und entfernt.

Ein abgebrochener oder vom Netz getrennter Durchlauf kann seine Sperre nicht freigeben. Ein
wartender oder späterer Durchlauf übernimmt eine Sperre, deren Halterdatei älter als 540 Sekunden
ist (ein Sperrverzeichnis ohne Halterdatei nach dem Alter des Verzeichnisses); das liegt über den
300 Sekunden der Wache plus der Grenze von 110 Sekunden für das Zusammenführen auf dem Host, sodass
ein Zusammenführen, das die Wache zugelassen hat, beendet ist, bevor seine Sperre übernommen werden
kann. Ein Durchlauf, der kurz nach einem unterbrochenen startet, kann deshalb noch mit der
Warte-Meldung fehlschlagen, die nennt, ab wann die Sperre übernommen werden kann. Unter der Sperre
gehört ein `in-progress`-Eintrag zu einem Durchlauf, der ohne Abschluss endete; der Durchlauf, der
die Sperre übernommen hat, prüft deshalb wie oben beschrieben das ganze Zielverzeichnis, bei
übereinstimmendem Bereichs-Digest nur den Bereich seines Archivs, und entfernt die Einträge nach
einem Erfolg, danach meldet `check` wieder `ok`. Wer eine belegte Sperre untersuchen will, liest die Halterzeilen in ihrer Datei `holder`. Von Hand ist die Sperre mit
`rm -f -- '/var/lib/paratix/flags/archive-extract-lock-<sha256>/holder' && rmdir -- '/var/lib/paratix/flags/archive-extract-lock-<sha256>'`
nur dann zu entfernen, wenn nirgends – auf keinem steuernden Rechner – ein `archive.extract`-Durchlauf
für dieses Zielverzeichnis läuft; sonst verliert der laufende Durchlauf seine Sperre an den nächsten.
Die Warte-Meldung nennt den genauen Befehl.

Bekannte Grenzen bleiben. Ein Vorwärtssprung der Uhr des Zielhosts, der größer ist als der Abstand
zwischen dem Alter für die Wache und dem für die Übernahme, oder ein Zusammenführen, das über sein
`timeout` hinaus in nicht unterbrechbarer Ein-/Ausgabe hängt, kann die Sperre eines laufenden
Durchlaufs verwaist erscheinen lassen: Ein anderer Durchlauf kann sie dann übernehmen und nach einer
sauberen Prüfung des ganzen Zielverzeichnisses den `in-progress`-Eintrag des laufenden Durchlaufs
entfernen; entpacken beide dasselbe Archiv, stimmen ihre Digests überein, und er entfernt ihn schon
nach seiner normalen Prüfung nach dem Zusammenführen. Die Wachen halten den laufenden Durchlauf bei
seinem nächsten bewachten Schritt an; wird er aber abgebrochen, prüft niemand die Links, die sein Zusammenführen nach dieser Prüfung
veröffentlicht hat. Verschachtelte Zielverzeichnisse wie `/srv/a` und `/srv/a/b` haben verschiedene
Sperren und werden nicht gegeneinander abgestimmt. Ältere und neuere paratix-Versionen gleichzeitig
für ein Zielverzeichnis laufen zu lassen, wird nicht unterstützt: Ältere Versionen nehmen keine
Entpack-Sperre und verwenden weiterhin die einzelne Flag-Datei.

---

## script — Skript-Ausfuehrung

| Modul         | Beschreibung                                                                                                                                                      | Check-Strategie                                              | Aufwand |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ | ------- |
| `script.once` | Kopiert ein lokales Skript auf den Server und fuehrt es einmalig aus. Nutzt State-Flag mit Skriptname und Version, sodass es bei Versionsaenderung erneut laeuft. | State-Flag: `/var/lib/paratix/flags/script-<name>-<version>` | einfach |

---

## command — Befehlsausfuehrung

| Modul           | Beschreibung                                                                                                                                                                                             | Check-Strategie                                            | Aufwand |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | ------- |
| `command.shell` | Fuehrt einen Befehl auf dem Server via `/bin/sh -c` aus. Ermoeglicht Pipes, Redirects und Shell-Variablen. Gibt immer `changed` zurueck, es sei denn ein benutzerdefinierter Check-Befehl ist angegeben. | Kein Check (always changed) oder benutzerdefinierter Check | trivial |

---

## net — Netzwerk-Konfiguration

| Modul           | Beschreibung                                                                                                                                                                                                                                                                                          | Check-Strategie                                                                        | Aufwand |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- | ------- |
| `net.hosts`     | Verwaltet Eintraege in `/etc/hosts`. Fuegt eine IP-Hostname-Zuordnung hinzu oder entfernt sie. Akzeptiert eine IP-Adresse, eine Liste von Hostnamen und ein optionales `state`-Flag (`"present"` oder `"absent"`, Standard: `"present"`).                                                             | `/etc/hosts` lesen, nach erwarteter Zeile suchen                                       | einfach |
| `net.interface` | Konfiguriert eine Netzwerkschnittstelle via Netplan (wenn `/etc/netplan/` vorhanden) oder systemd-networkd. Erkennt automatisch, welche Methode aktiv ist, und schreibt die Konfigurationsdatei in den passenden Pfad. Wendet die Konfiguration danach direkt an.                                     | Konfigurationsdatei lesen und mit Sollzustand vergleichen                              | mittel  |
| `net.resolv`    | Verwaltet `/etc/resolv.conf` (Nameserver und Suchdomaenen). Entfernt vorhandene Symlinks (z.B. von systemd-resolved) und schreibt die Datei direkt.                                                                                                                                                   | `/etc/resolv.conf` lesen und mit Sollinhalt vergleichen                                | einfach |
| `net.route`     | Verwaltet persistente statische Routen. Erfordert `options.device`, wendet die Route sofort via `ip route replace` an und persistiert sie als systemd-networkd Drop-in am Paratix-Interface unter `/etc/systemd/network/60-paratix-<device>.network.d/`. Unterstützt `state: "absent"` zum Entfernen. | `ip route show <destination>` ausführen, Gateway/Device prüfen und Drop-in vergleichen | einfach |
| `net.waitFor`   | Wartet darauf, dass eine Bedingung erfuellt ist: Port offen, Datei vorhanden, oder String in Datei. Nützlich nach Service-Starts oder Deployments. Polling-Intervall: 2s (konfigurierbar). Default-Timeout: 60s (konfigurierbar).                                                                     | Polling mit Timeout                                                                    | mittel  |
| `net.request`   | Fuehrt einen HTTP-Request vom Server aus und prueft die Antwort (Statuscode, Body). Nützlich fuer Health-Checks.                                                                                                                                                                                      | HTTP-Statuscode und optionaler Body-Check                                              | mittel  |

**`net.hosts` — Beispiel:**

```typescript
// Eintrag hinzufuegen
net.hosts("10.0.0.5", ["internal.example.com", "internal"])

// Eintrag entfernen
net.hosts("10.0.0.5", ["internal.example.com"], { state: "absent" })
```

**`net.interface` — Beispiel:**

```typescript
// Statische IP (Netplan oder networkd, automatisch erkannt)
net.interface("eth0", {
  addresses: ["10.0.0.10/24"],
  gateway: "10.0.0.1",
  nameservers: ["1.1.1.1", "8.8.8.8"],
})

// DHCP
net.interface("eth1", { dhcp: true })
```

**`net.resolv` — Beispiel:**

```typescript
net.resolv({
  nameservers: ["1.1.1.1", "8.8.8.8"],
  search: ["example.com"],
})
```

**`net.route` — Beispiel:**

```typescript
// Route hinzufuegen
net.route("10.0.0.0/24", "192.168.1.1", { device: "eth0" })

// Route entfernen
net.route("10.0.0.0/24", "192.168.1.1", { device: "eth0", state: "absent" })
```

**`net.waitFor` — Beispiel:**

```typescript
// Warten bis Port 5432 (PostgreSQL) erreichbar ist
net.waitFor({ port: 5432 })

// Warten bis eine Datei existiert (z.B. nach einem Service-Start)
net.waitFor({ file: "/var/run/myapp.pid" })

// Warten bis eine Datei einen bestimmten String enthaelt
net.waitFor({ file: "/var/log/myapp.log", contains: "Server started" })

// Timeout und Polling-Intervall anpassen (Werte in Millisekunden)
net.waitFor({ port: 8080, timeout: 120_000, interval: 5000 })
```

**`net.request` — Beispiel:**

```typescript
// Health-Check: HTTP 200 erwarten
net.request("http://localhost/health")

// Bestimmten Statuscode und Body-String pruefen
net.request("http://localhost/api/status", { status: 200, body: '"ok"' })

// POST-Request mit Header
net.request("http://localhost/api/ping", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
})
```

> **Hinweis:** `net.interface` schreibt bei Netplan nach
> `/etc/netplan/60-paratix-<name>.yaml` und fuehrt `netplan apply` aus.
> Bei systemd-networkd wird `/etc/systemd/network/60-paratix-<name>.network`
> geschrieben und `networkctl reload` ausgefuehrt. `net.route` schreibt
> `[Route]`-Drop-ins in
> `/etc/systemd/network/60-paratix-<device>.network.d/50-paratix-route-<destination>-<route-hash>.conf`.
> Der Hash enthält Destination, Gateway und Device, damit mehrere Routen zur
> gleichen Destination nicht kollidieren.
> Alte Paratix-Standalone-Dateien unter
> `/etc/systemd/network/50-paratix-route-<destination>.network` werden beim
> Entfernen nur gelöscht, wenn der Inhalt exakt dem früheren Paratix-Inhalt
> entspricht.

---

## system — Systemoperationen

| Modul           | Beschreibung                                                                                                                                                                                                                                                        | Check-Strategie                                       | Aufwand   |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- | --------- |
| `system.reboot` | Startet den Server neu und wartet auf Reconnect. Paratix pollt alle konfigurierten SSH-Ports, bis der Server wieder erreichbar ist.                                                                                                                                 | Signal-basiert oder bedingt (z.B. nach Kernel-Update) | mittel    |
| `system.facts`  | Sammelt System-Informationen und schreibt sie als Meta-Eintraege in den Env. Aendert nichts am Server. Nachfolgende Module und Templates koennen auf die Werte zugreifen (z.B. `{{system.os}}` in Templates, `env["system.os"]` in Modulen). Siehe Meta-Keys unten. | Immer `ok` (reines Lesen)                             | aufwendig |

### system.facts — Meta-Keys

`system.facts` fuehrt mehrere Befehle auf dem Server aus und schreibt die
Ergebnisse als flache Key-Value-Paare in den Env:

```typescript
// Beispiel-Output im Env nach system.facts():
{
  "system.os":           "debian",        // oder "ubuntu"
  "system.os.version":   "12",            // Major-Version
  "system.os.codename":  "bookworm",      // Codename der Distribution
  "system.arch":         "x86_64",        // Architektur
  "system.hostname":     "vps-primary",
  "system.kernel":       "6.1.0-18-amd64",
  "system.ram.total":    "4096",          // in MB
  "system.cpu.cores":    "4",
  "system.ip.public":    "1.2.3.4",       // primaere oeffentliche IPv4
  "system.ip.private":   "10.0.0.5",      // primaere private IPv4 (falls vorhanden)
  "system.disk.root":    "49152",         // Groesse von / in MB
}
```

**Umsetzung:** Jeder Key wird durch einen einzelnen SSH-Befehl ermittelt:

| Key                  | Befehl                                          |
| -------------------- | ----------------------------------------------- |
| `system.os`          | `lsb_release -si` oder `/etc/os-release` parsen |
| `system.os.version`  | `lsb_release -sr` oder `/etc/os-release` parsen |
| `system.os.codename` | `lsb_release -sc` oder `/etc/os-release` parsen |
| `system.arch`        | `uname -m`                                      |
| `system.hostname`    | `hostname`                                      |
| `system.kernel`      | `uname -r`                                      |
| `system.ram.total`   | `free -m` parsen                                |
| `system.cpu.cores`   | `nproc`                                         |
| `system.ip.public`   | `ip -4 route get 1.1.1.1` parsen                |
| `system.ip.private`  | `ip -4 addr` parsen (erster RFC-1918-Bereich)   |
| `system.disk.root`   | `df -m /` parsen                                |

**Fehlerverhalten:** Wenn ein einzelner Befehl fehlschlaegt (z.B. `lsb_release`
nicht installiert), gibt `system.facts` `failed` zurueck. Alle Befehle muessen
erfolgreich sein, da nachfolgende Module und `when()`-Bedingungen sich auf
vollstaendige System-Informationen verlassen.

**Nutzung in Templates:**

```
# ./files/nginx.tmpl.conf
# Konfiguriert für {{system.hostname|raw}} ({{system.os|raw}} {{system.os.version|raw}})
worker_processes {{system.cpu.cores|raw}};
```

**Nutzung in Playbooks (bedingte Logik via `when()`):**

```typescript
import { server, when } from "paratix"
import { system, apt } from "paratix/modules"

export default server({
  // ...
  run: [
    system.facts(),

    // Bedingt: nur auf Ubuntu
    when((env) => env["system.os"] === "ubuntu", apt.repository("ppa:nginx/stable")),
  ],
})
```

> **Hinweis:** Bedingte Logik, die auf Env-Werten basiert, muss `when()`
> verwenden, da das `run`-Array zur Importzeit ausgewertet wird und der Env
> erst zur Laufzeit zur Verfuegung steht. Siehe `when()` in der
> [Initialbeschreibung](./initialbeschreibung.md).

> **Hinweis:** `system.facts` muss nicht am Anfang jedes Playbooks stehen.
> Es ist ein normales Modul — wer die Werte nicht braucht, laesst es weg.
> Module wie `package.installed` rufen `system.facts` **nicht** implizit auf;
> sie erwarten, dass `system.os` im Env steht (entweder durch `system.facts`
> oder durch manuelle Env-Konfiguration).

---

## package — Generischer Paketmanager

| Modul               | Beschreibung                                                                                                                                                                                                                                   | Check-Strategie                         | Aufwand |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- | ------- |
| `package.installed` | Abstrahiert ueber `apt`, `dnf` und andere Paketmanager. Erkennt automatisch das Betriebssystem und waehlt den passenden Paketmanager. Erfordert `system.facts` oder manuelle OS-Angabe im Env.                                                 | Delegiert an den erkannten Paketmanager | mittel  |
| `package.absent`    | Gegenstueck zu `package.installed`. Entfernt Pakete unabhaengig vom Paketmanager. Mit `purge: true` unter apt per `apt-get purge` inkl. Konfigurationsdateien bzw. `rc`-Resten (auch abhaengige Pakete), unter apk/dnf/yum normales Entfernen. | Delegiert an den erkannten Paketmanager | mittel  |

---

## quadlet — Podman-Quadlet-Container

Verwaltet Podman-Quadlet-Definitionen unter `/etc/containers/systemd/` und
unterstuetzt ausserdem gezielte Image-Updates fuer genau einen Quadlet-Service.

| Modul                 | Beschreibung                                                                                                                                                                                             | Check-Strategie                                                       | Aufwand |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- | ------- |
| `quadlet.container`   | Schreibt eine deklarative `.container`-Datei fuer einen Podman-Service und fuehrt bei Aenderungen `systemctl daemon-reload` aus.                                                                         | Remote-Datei mit gerendertem Soll-Inhalt vergleichen                  | mittel  |
| `quadlet.updateImage` | Zieht genau ein Container-Image via `podman pull`, ermittelt danach bevorzugt den neuen Registry-Digest und startet den zugehoerigen systemd-Service nur dann neu, wenn ein neueres Image geladen wurde. | Signal-artig: Pull ausfuehren, Ausgabe auf Download-Indikator pruefen | einfach |

**Beispiel im Playbook:**

```typescript
const managerQuadlet = {
  authFile: "/run/containers/auth.json",
  image: "ghcr.io/acme/convex-manager:latest",
  name: "convex-manager",
  publishPorts: ["127.0.0.1:3210:3210"],
  restart: "always",
}

recipe("convex-manager", [
  quadlet.container(managerQuadlet),
  service.enabled("convex-manager"),
  service.running("convex-manager"),
])

recipe("convex-manager image update", [quadlet.updateImage(managerQuadlet)])
```

**Hinweis:** `quadlet.updateImage(...)` akzeptiert dieselben `name`- und
`image`-Felder wie `quadlet.container(...)`. Damit kann dieselbe
Konfigurationsquelle fuer Deployment und spaetere Image-Refreshes verwendet
werden, ohne `command.shell("podman pull ...")` in Projekt-Code einzubauen.
Bei einem tatsaechlich aktualisierten Image erscheint hinter `changed` zudem
bevorzugt der neue Registry-Digest in Klammern, mit lokaler Image-ID als
Fallback wenn kein `RepoDigest` vorhanden ist.

**Conflict Guard:** Beide Module pruefen vor der eigentlichen Arbeit, ob ein
Container mit dem verwalteten Namen bereits existiert und _nicht_ zu dieser Unit
gehoert. Podman kann einen fremden Container nicht ersetzen; ohne diese Pruefung
scheiterte der Rollout erst spaeter mit `systemctl restart failed (exit code 1)`
oder blieb bei unveraendertem Image sogar unbemerkt.

Der verwaltete Containername ist `containerName ?? systemd-<name>` — dieselbe
Konvention, die Quadlet selbst verwendet. Wird `containerName` bei
`quadlet.container(...)` gesetzt, gehoert derselbe Wert auch in
`quadlet.updateImage(...)`.

Gemeldet wird ein Konflikt nur bei **positiver** Evidenz: ein Compose-Projekt-Label
(`com.docker.compose.project` oder `io.podman.compose.project`, also der typische
Rest einer Compose-zu-Quadlet-Migration) oder ein `PODMAN_SYSTEMD_UNIT`, das eine
andere Unit nennt. Fehlt jede Kennzeichnung, laeuft der Apply unveraendert weiter —
ein Fehlalarm waere teurer als eine Erkennungsluecke. Der eigene Container der Unit
gilt nie als Konflikt: `PODMAN_SYSTEMD_UNIT` enthaelt den vollen Unit-Namen (`%n`),
beide Seiten werden vor dem Vergleich normalisiert.

`quadlet.container` traegt `_dryRunBlocker: true`, der Konflikt erscheint also
bereits in einem normalen `--dry-run` ohne `--diff`.

---

## compose — Container-Compose-Verwaltung (Docker & Podman)

Verwaltet Container-Stacks ueber `docker compose` oder `podman compose`.
Das Modul erkennt automatisch, welche Runtime verfuegbar ist, oder akzeptiert
eine explizite Angabe (`runtime: "docker" | "podman"`). Alle Operationen
arbeiten relativ zu einem `projectDirectory`, in dem die `compose.yml` (bzw.
`docker-compose.yml`) liegt.

| Modul             | Beschreibung                                                                                                                                                                                                                                                | Check-Strategie                                                                      | Aufwand |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ | ------- |
| `compose.up`      | Stellt sicher, dass alle Services eines Compose-Projekts laufen. Fuehrt `compose up -d` aus, falls Container fehlen oder nicht laufen. Akzeptiert ein `projectDirectory` (Pfad auf dem Server zur `compose.yml`) und optional eine Liste von Service-Namen. | `compose ps --format json` parsen — alle erwarteten Container muessen `running` sein | mittel  |
| `compose.pull`    | Zieht die neuesten Images fuer alle Services eines Compose-Projekts. Gibt `changed` zurueck, wenn mindestens ein Image aktualisiert wurde.                                                                                                                  | `compose pull` ausfuehren und Ausgabe auf `Pulling`/`Downloaded` pruefen             | mittel  |
| `compose.down`    | Stoppt und entfernt alle Container eines Compose-Projekts. Optional mit `--volumes` zum Entfernen persistenter Volumes.                                                                                                                                     | `compose ps --format json` parsen — keine Container duerfen existieren               | einfach |
| `compose.config`  | Deployt eine `compose.yml`-Datei auf den Server (via `file.copy` oder `file.template` als Komposition) und validiert sie mit `compose config`. Kombiniert Datei-Deployment mit Syntax-Pruefung.                                                             | SHA-256-Vergleich der Compose-Datei                                                  | mittel  |
| `compose.restart` | Signal-Modul: Fuehrt `compose down && compose up -d` aus. Wird nur als Signal in Recipes verwendet und nur getriggert, wenn innerhalb der Recipe ein Modul `changed` zurueckgegeben hat.                                                                    | Signal-basiert (kein eigenstaendiger Check)                                          | einfach |

**Runtime-Erkennung:**

```typescript
// Automatisch (prueft erst docker, dann podman)
compose.up({ projectDirectory: "/opt/traefik" })

// Explizit
compose.up({ projectDirectory: "/opt/traefik", runtime: "podman" })
```

**Beispiel im Playbook:**

```typescript
recipe(
  "traefik",
  [
    file.directory("/opt/traefik"),
    file.template("/opt/traefik/compose.yml", "./files/traefik-compose.tmpl.yml"),
    compose.pull({ projectDirectory: "/opt/traefik" }),
    compose.up({ projectDirectory: "/opt/traefik" }),
  ],
  {
    signals: [compose.restart({ projectDirectory: "/opt/traefik" })],
  }
)
```

> **Hinweis:** `compose.restart` ist ein Signal-Modul analog zu `service.restart`.
> Es fuehrt `compose down && compose up -d` aus und wird nur getriggert, wenn
> innerhalb der Recipe ein Modul `changed` zurueckgegeben hat.

---

## sysctl — Kernel-Parameter

| Modul        | Beschreibung                                                                                                                                                                                                                                                                                                       | Check-Strategie                                          | Aufwand |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------- | ------- |
| `sysctl.set` | Setzt einen einzelnen Kernel-Parameter zur Laufzeit und persistiert ihn pro Key in `/etc/sysctl.d/`. Signatur: `sysctl.set(key, value, options?)`. Der Parameter wird sofort via `sysctl -w` angewendet und in eine eigene Datei `99-paratix-<sanitized-key>-<hash>.conf` geschrieben, damit er Reboots ueberlebt. | `sysctl -n <key>` abfragen und mit Soll-Wert vergleichen | einfach |

**Beispiel:**

```typescript
run(server, [
  sysctl.set("net.ipv6.conf.all.forwarding", "1"),
  sysctl.set("net.ipv4.ip_forward", "1"),
  sysctl.set("kernel.core_pattern", "/dev/null"), // Core-Dumps deaktivieren
])
```

**Persistenz:** Pro Aufruf wird genau eine Datei
`/etc/sysctl.d/99-paratix-<sanitized-key>-<hash>.conf` mit dem Inhalt
`<key> = <value>` geschrieben (z.B.
`/etc/sysctl.d/99-paratix-net-ipv4-ip_forward-<hash>.conf`). Mehrere Keys
liegen damit in getrennten Dateien; `sysctl -w` setzt den Live-Wert sofort,
ein separater Reload-Schritt ist nicht noetig.

---

## mount — Dateisystem-Mounts

| Modul           | Beschreibung                                                                                                                                                                                                                                                                                   | Check-Strategie                                                                                                                                                                     | Aufwand |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `mount.present` | Stellt sicher, dass ein Dateisystem gemountet ist. Unterstuetzt Block-Devices, tmpfs, NFS und andere Dateisysteme sowie Bind-Mounts (`bind`/`rbind`). Kann den Mount in `/etc/fstab` persistieren, sodass er Reboots ueberlebt. Erstellt den Mountpoint automatisch, falls er nicht existiert. | Obersten Mount per `findmnt --mountpoint <mountpoint>` pruefen + fstab-Eintrag vergleichen; bei Bind-Mounts zusaetzlich die Quelle per `readlink -f` + `findmnt --target` aufloesen | mittel  |
| `mount.absent`  | Stellt sicher, dass ein Mountpoint nicht gemountet ist. Entfernt optional den fstab-Eintrag und den Mountpoint-Ordner.                                                                                                                                                                         | `findmnt <mountpoint>` pruefen                                                                                                                                                      | einfach |

**Parameter fuer `mount.present`:**

```typescript
mount.present({
  path: "/tmp", // Mountpoint
  src: "tmpfs", // Device oder "tmpfs", "none", NFS-Pfad, Bind-Quellverzeichnis, ...
  fstype: "tmpfs", // Dateisystemtyp
  opts: "noexec,nosuid,nodev,size=512m", // Mount-Optionen
  persist: true, // In /etc/fstab eintragen (Standard: true)
})
```

**Beispiele:**

```typescript
// tmpfs mit Sicherheitsoptionen (Hardening)
mount.present({
  path: "/tmp",
  src: "tmpfs",
  fstype: "tmpfs",
  opts: "noexec,nosuid,nodev,size=512m",
})

// Shared Memory absichern
mount.present({
  path: "/run/shm",
  src: "tmpfs",
  fstype: "tmpfs",
  opts: "noexec,nosuid,nodev",
})

// Block-Device mounten
mount.present({
  path: "/mnt/data",
  src: "/dev/sdb1",
  fstype: "ext4",
  opts: "defaults,noatime",
})
```

**fstab-Management:** Das Modul identifiziert fstab-Eintraege ueber den
Mountpoint (`path`). Existiert bereits ein Eintrag fuer denselben Mountpoint
mit abweichenden Optionen, wird er aktualisiert. Bei `mount.absent` mit
`persist: true` wird der fstab-Eintrag entfernt.

**Bind-Mounts:** Enthaelt `opts` das Token `bind` oder `rbind`, haengt
`mount.present` ein vorhandenes Verzeichnis an `path` ein. Beispiel: ein
Daten-Volume, dessen Unterverzeichnisse per Bind an ihre Zielorte kommen.

```typescript
// Daten-Volume
mount.present({
  path: "/srv/data",
  src: "/dev/mapper/data",
  fstype: "ext4",
  opts: "defaults,noatime",
})

// Unterverzeichnisse per Bind einhaengen
mount.present({
  path: "/var/lib/docker",
  src: "/srv/data/docker",
  fstype: "none",
  opts: "bind",
})

mount.present({
  path: "/opt/app",
  src: "/srv/data/app",
  fstype: "none",
  opts: "bind,nosuid,nodev",
})
```

- **Identitaet:** Ein Bind gilt als korrekt, wenn der oberste Mount an `path`
  dieselbe `MAJ:MIN` und dasselbe FSROOT hat wie die aufgeloeste Quelle.
  `fstype` und die von `findmnt` gemeldete SOURCE werden ignoriert. Korrekt
  gebundene Ziele werden nie ausgehaengt, auch nicht, wenn sie gerade in
  Benutzung sind.
- **VFS-Flags:** Durchgesetzt werden nur die VFS-Flags, die explizit in `opts`
  stehen: `ro`/`rw`, `nosuid`/`suid`, `nodev`/`dev`, `noexec`/`exec`,
  `noatime`/`relatime`/`strictatime`, `nodiratime` und `nosymfollow`. Nicht
  genannte Flags erbt der Bind vom Quell-Mount (z. B. `nosuid,nodev` eines
  gehaerteten Daten-Mounts); sie werden nicht geprueft. Wer etwa `suid`
  erzwingen will, schreibt es explizit in `opts`.
- **Konvergenz:** Weichen nur explizite Flags ab, korrigiert
  `mount -o remount,bind,<flags> -- <src> <path>` sie ohne Unmount. Der
  Remount nennt dabei den vollstaendigen VFS-Flag-Zustand (Live-Flags, von den
  expliziten Flags ueberschrieben), damit nicht genannte Flags wie ein geerbtes
  `nosuid` auch mit util-linux vor 2.39 erhalten bleiben. Weicht die
  Identitaet ab, folgen `umount` + `mount`.
- **`rbind`:** Wird wie `bind` geprueft, aber nur am obersten Mount;
  Submounts werden nicht verifiziert.
- **Quelle:** `src` muss ein absoluter, normalisierter Verzeichnispfad sein und
  darf nicht unterhalb von `path` liegen; sonst schlaegt schon das Erzeugen des
  Moduls fehl. Fehlt die Quelle oder ist sie eine regulaere Datei, meldet
  `check` Handlungsbedarf und `apply` schlaegt fehl, bevor irgendetwas
  ausgehaengt wird.
- **Self-Bind** (`src` gleich `path`): Erlaubt, aber der Check ist
  eingeschraenkt. Die Quelle loest sich auf den Mount an `path` selbst auf,
  daher bestaetigt der Check nur, dass ein Bind dieses Pfads mit den
  expliziten Flags gemountet ist.
- **fstab:** Die Zeile wird exakt wie angegeben geschrieben, z. B.
  `/srv/data/docker /var/lib/docker none bind 0 0`.
- **Reihenfolge beim Boot:** systemd ergaenzt fuer die Quelle eines Bind-Mounts
  bereits `RequiresMountsFor=`, `x-systemd.requires-mounts-for` ist daher
  optional. Liegt die Quelle auf einem `_netdev`-Mount, gehoert `_netdev` (und
  optional `nofail`) auch in die `opts` des Binds, z. B.
  `opts: "bind,_netdev,nofail"`.

---

## rsync — Datei-Synchronisation

| Modul        | Beschreibung                                                                                                                                                                                                                | Check-Strategie                                                           | Aufwand |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- | ------- |
| `rsync.sync` | Synchronisiert Dateien vom Controller (lokal) auf den Server via rsync ueber SSH. Unterstuetzt Include/Exclude-Patterns, Delete-Modus und Berechtigungen. Ideal fuer Application-Deployments mit komplexen Dateistrukturen. | rsync im `--dry-run`-Modus ausfuehren und pruefen ob Aenderungen anstehen | mittel  |

**Parameter:**

```typescript
rsync.sync({
  src: "./dist/", // Lokaler Quellpfad (auf dem Controller)
  dest: "/opt/myapp/", // Zielpfad auf dem Server
  exclude: [".git", "node_modules"], // Ausgeschlossene Patterns
  include: ["dist/**", "package.json"], // Eingeschlossene Patterns (vor exclude ausgewertet)
  delete: true, // Dateien im Ziel loeschen, die in der Quelle fehlen
  owner: "deploy", // Besitzer der Dateien auf dem Server (optional)
  group: "deploy", // Gruppe (optional)
  chmod: "D755,F644", // Berechtigungen (optional, rsync-Syntax)
})
```

**Beispiel — Monorepo-Deployment:**

```typescript
rsync.sync({
  src: "./",
  dest: "/opt/convex-manager/",
  include: ["packages/backend/dist/***", "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml"],
  exclude: ["*"], // Alles andere ausschliessen
  delete: true,
})
```

**Umsetzung:** Das Modul ruft `rsync` lokal auf dem Controller auf und nutzt
die bestehende SSH-Verbindungskonfiguration (Port, Key) fuer den Transfer.
Die SSH-Optionen werden automatisch aus der Serverdefinition abgeleitet.

---

## secret – gemeinsame Secret-Auflösung

`secret` bietet eine lokale Facade für manuelle Eingabe und 1Password. Der verwendende
Playbook- oder Recipe-Code behält dieselben Bindings; nur die Provider-Konfiguration wechselt.
`secret` sowie die Typen `SecretResolver`, `SecretProvider`, `SecretInput`, `SecretTotpInput`
und `ManualSecretProviderOptions` sind über `paratix/modules` und `paratix` verfügbar.

| Aufruf                                | Vertrag                                                                                                                                                                            |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secret.provider("1password")`        | Erstellt eine unveränderliche Facade ohne I/O; keine Optionen.                                                                                                                     |
| `secret.provider("manual", options?)` | Erstellt eine unveränderliche Facade; `options.labels` ordnet Environment-Namen Anzeigetexte zu.                                                                                   |
| `secrets.resolve(bindings)`           | Nimmt eine nicht leere `Readonly<Record<string, SecretInput>>` entgegen und erstellt ein lokales Modul. `check` liefert immer `needs-apply`; `apply` gibt Environment-Meta zurück. |
| `secret.totp(reference)`              | Erstellt ohne I/O einen unveränderlichen Deskriptor `{ kind: "totp", reference }` für einen aktuellen Code beim tatsächlichen Zugriff.                                             |

`SecretProvider` ist `"manual" | "1password"`; `SecretInput` ist ein String oder ein
`SecretTotpInput`. `SecretResolver` beschreibt die providerunabhängige `resolve`-Methode.
`ManualSecretProviderOptions` enthält `labels?: Readonly<Record<string, string>>`.

```typescript
import type { Module } from "paratix"
import { secret } from "paratix/modules"
import type { SecretResolver } from "paratix/modules"

const manualSecrets = secret.provider("manual", {
  labels: { DB_PASSWORD: "Datenbankpasswort", MFA_CODE: "Aktueller Anmeldecode" },
})
const vaultSecrets = secret.provider("1password")

function loginSecrets(secrets: SecretResolver): Module {
  return secrets.resolve({
    DB_PASSWORD: "op://prod/database/password",
    MFA_CODE: secret.totp("op://prod/login/one-time-password"),
  })
}

const manualModule = loginSecrets(manualSecrets)
const vaultModule = loginSecrets(vaultSecrets)
```

Eines der konfigurierten Module kommt vor seine Consumer in `run`. Die Schlüssel sind
Environment-Namen. Die Referenzen bezeichnen Quellen und sind keine bereits aufgelösten
Secret-Werte. Die Facade reicht sie unverändert an den gewählten Provider weiter; sie wählt
keinen Provider anhand des Schemas. Manual behandelt auch `op://`-Strings als opake Identität,
liest und zeigt sie nicht an. Der Prompt verwendet das Label oder den Environment-Namen.
Für rein manuelle Bindings funktionieren auch `secrets.resolve({ DB_PASSWORD: "" })` und
`secrets.resolve({ MFA_CODE: secret.totp("") })`. Manual fragt den aktuellen Code ab, keinen Seed.
Options-, Binding-Maps und Deskriptorfelder werden kopiert. Ungültige Namen, Eingaben,
Provider/Optionen und leere Binding-Maps scheitern synchron vor Secret-I/O.

**Frühe Secrets, späte Codes:** `runPlaybook` lädt gewöhnliche Secrets und markierte
1Password-Seeds vor SSH, auch bei `--dry-run`, in Recipes, Signals und später nicht ausgeführten
`when(...)`-Zweigen. Prewarm füllt nur den laufgebundenen Cache; Meta entsteht erst an der
Modulposition. Ein früher Fehler verhindert die SSH-Verbindung. Identische reguläre
Manual-Bindings teilen eine Abfrage pro Facade, Name, unveränderter Referenz und Lauf.
Andere Referenzen, Facades oder Läufe bleiben getrennt. Frühe 1Password-Feldwerte teilen
über beide APIs dieselbe exakte Referenz als Cache-Schlüssel.

Factory, `resolve`, Prewarm, Modul-Apply und Meta-Merge fragen keinen markierten Code ab.
Erst `await resolveEnvironment(env, "MFA_CODE")` oder ein verwendeter Template-Placeholder
startet die Auflösung. Ungenutzte Keys und übersprungene Consumer fragen keinen Code ab.
Nach jedem abgeschlossenen Zugriff löst eine unabhängige Nutzung erneut auf. Getrennte Zugriffe
in `check` und `apply` können zwei Prompts erzeugen; auch ein Dry-run-Check kann einen Code
benötigen. Eine erneute Berechnung kann im selben TOTP-Zeitfenster dieselben Ziffern liefern.
Manual kennt die Restlaufzeit des eingegebenen Codes nicht. Consumer lesen unmittelbar vor
Nutzung und halten das konkrete Ergebnis lokal, wenn ein Vorgang es mehrfach braucht.

| Explizit markierte 1Password-Referenz                          | Zeitpunkt und Wert                                                                                                                                                                                                                   |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Feld ohne Attribut oder mit `?attribute=value` / `?attr=value` | Gespeicherte `otpauth://totp/...`-Seed-URI früh lesen, trimmen und ohne Codeerzeugung prüfen; Code beim Zugriff lokal berechnen. Freie Feldnamen und Feld-IDs sind möglich.                                                          |
| Feld mit `?attribute=otp` / `?attr=otp`                        | Exakt diese Referenz erst beim unabhängigen Zugriff über `op read` lesen; Run-Cache umgehen, auch bei vorheriger unmarkierter Nutzung derselben Referenz. Späte CLI-Aufrufe können erneut Authentifizierung oder Biometrie auslösen. |

Der Controller benötigt eine installierte, authentifizierte `op`-CLI. Konkurrierende
Attributselektoren und andere Attribute als `value` oder `otp` werden bei markierten Referenzen
vor I/O abgewiesen. Die Referenz wird nicht umgeschrieben. Der gemeinsam gecachte Feldwert
verliert nur den letzten CLI-Zeilenumbruch; Seed-Trim und Prüfung folgen danach. Gewöhnliche
und markierte Seed-Nutzung beeinflussen so nicht gegenseitig ihre Normalisierung.
Unmarkierte Strings behalten den bisherigen Suffix- und Memoisierungsvertrag von `op.resolve`.

**Meta und Templates:** Markierte Einträge tragen `resolution: "per-access"`. Gleichzeitige
Zugriffe auf denselben gemergten Environment-Resolver teilen nur dessen laufenden Promise.
Erfolg und Fehler geben ihn frei; getrennte Apply-Aufrufe und Läufe erhalten eigene Resolver.
Meta-Merges und Environment→Meta→Environment-Roundtrips erhalten die Policy, ohne Werte
aufzulösen. Sonstige Meta-Einträge bleiben nach erfolgreicher Auflösung memoisiert. Direkte
Aufrufe verschiedener roher Meta-Resolver haben keine Zusammenfassungsgarantie.
Templates mit markierten Keys prüfen zuerst Namen und Modifier und verarbeiten gewöhnliche
Werte einschließlich fehleranfälliger Modifier vollständig. Erst danach lesen sie verschiedene
markierte Keys nacheinander; doppelte markierte Placeholder teilen einen Wert pro Render.

**Terminalgrenze:** Manual benötigt TTYs an stdin und stderr; umgeleitetes stdout ist erlaubt.
Tippen und Einfügen zeigen weder Zeichen noch Sternchen. Unicode, Backspace, Leerzeichen und
leere Eingabe bleiben erlaubt; kein Trim. `Ctrl+C`, EOF und das Runner-Abbruchsignal schließen
den Prompt. Gleichzeitige Manual-Prompts im Prozess werden abgewiesen; es gibt keine
Warteschlange. Eigene Consumer müssen unterschiedliche interaktive Keys nacheinander lesen
und vollständig abwarten. Ein abgelehntes `Promise.all` beendet bereits gestartete Prompts
nicht automatisch. Eigene Parallelität muss Abbruch und vollständiges Abwarten selbst sichern.
Ein später Codefehler stoppt den Consumer; frühere Verbindungen und Änderungen bleiben bestehen.

`--filter` entfernt ausgeschlossene Secret-Module vor der Auflösung. Bei entfernten frühen
Secret-Trägern erscheint die bestehende Warnung. Reine Code-Module haben keinen Prewarm-Hook
und keine solche Warnung. Ein Zugriff auf ihren entfernten Key scheitert am fehlenden
Environment-Wert, sofern keine andere Quelle ihn bereitstellt.

**Maskierungsgrenze:** Verdeckte Eingabe gilt für jede Länge. Eigene Provider-/Resolver-Fehler
maskieren bekannte Werte auch unter acht Zeichen. Der globale Secret-Sink registriert weiterhin
erst Strings ab acht Zeichen; typische sechsstellige Codes und andere kurze Werte haben deshalb
keine allgemeine Maskierungsgarantie in späteren Modulausgaben, Diffs oder eigenen Logs.
Secret-Werte niemals selbst ausgeben.

**SSH und sudo:** Die Facade versorgt nachfolgende Module und Recipes. Initiale
SSH-Anmeldedaten und `ssh.sudoPassword` werden bereits beim Erstellen von `SshConfig`
festgelegt, vor Prewarm. Dafür eine Quelle verwenden, die schon vor dem Import der
Serverdefinition verfügbar ist. Bestehende `op.resolve`-Consumer benötigen keine Migration.

## op — 1Password Secret-Auflösung

| Modul        | Beschreibung                                                                                                                                                                                                                                                                               | Check-Strategie                          | Aufwand |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------- | ------- |
| `op.resolve` | Löst `op://`-Referenzen über die 1Password CLI (`op`) auf dem Controller auf. Akzeptiert ein `Record<string, string>` mit Env-Keys und `op://`-URIs als Werte. Die echten Werte werden als Meta-Einträge in den Env geschrieben. **Läuft lokal auf dem Controller, nicht auf dem Server.** | Immer `needs-apply` (Meta bereitstellen) | mittel  |

**Wichtig:** Dieses Modul ist ein **lokales Modul** — es nutzt kein SSH,
sondern ruft `op` auf dem Controller-Rechner auf. Es implementiert dennoch
die Plugin-Schnittstelle und gibt seine Ergebnisse über `meta` zurück.

**Parameter:**

```typescript
op.resolve({
  "db.password": "op://Employee/Database/password",
  "api.token": "op://Employee/API-Service/credential",
  "admin.otp": "op://Employee/Palamedes Admin/one-time-password",
  "backup.passphrase": "op://Infrastructure/Restic/password",
})
```

**Rueckgabe (meta):**

```typescript
import { meta } from "paratix"

{
  meta: [
    meta.env("db.password", "s3cret!"),
    meta.env("api.token", "tok_abc123..."),
    meta.env("admin.otp", () => calculateOTP("otpauth://totp/...?secret=JBSWY3DPEHPK3PXP")),
    meta.env("backup.passphrase", "correct-horse-battery-staple"),
  ]
}
```

**Vorab-Auflösung zu Lauf-Beginn:** Alle `op read`-Aufrufe eines Laufs
werden gebündelt **vor dem SSH-Connect** ausgeführt — unabhängig davon, an
welcher Position `op.resolve(...)` in `run` steht, und auch dann, wenn es
innerhalb eines `recipe(...)`, eines `when(...)`-Guards oder in `signals`
liegt. Dadurch erscheint ein biometrischer Unlock oder ein `op
signin`-Prompt sofort nach dem Kommando-Aufruf statt irgendwann mitten im
Lauf. Vor dem ersten `op read` gibt Paratix eine Statuszeile aus, die
diese Wartesituation erklärt.

Im weiteren Verlauf des Laufs verwendet `op.resolve(...)` an seiner
eigentlichen Position in `run` ausschließlich die bereits gelesenen Werte
aus einem lauf-gebundenen Cache — es ruft `op` dafür kein zweites Mal auf.
Nennen mehrere `op.resolve`-Module dieselbe Referenz, wird sie trotzdem
nur einmal pro Lauf gelesen.

Scheitert die Vorab-Auflösung — `op`-CLI fehlt, Session nicht angemeldet,
Timeout, abgebrochene Biometrie —, bricht der gesamte Lauf **vor dem
SSH-Connect** mit Exit-Code 2 ab. Das ist eine Verhaltensänderung
gegenüber bisherigen Playbooks: bislang meldete `op.resolve` einen
Fehlschlag als fehlgeschlagenes Modul an seiner Position in `run`; jetzt
verhindert ein Fehlschlag den gesamten Lauf, bevor überhaupt eine
Verbindung aufgebaut oder ein Task ausgeführt wurde.

`--dry-run` löst die Vorab-Auflösung ebenfalls aus, damit nachgelagerte
Module im Dry-Run dieselbe Umgebung sehen wie im echten Lauf. Schließt
`--filter` ein `op.resolve`-Modul aus dem Lauf aus, gibt Paratix eine
Warnung aus, weil Module, die den ausgeschlossenen Wert erwarten, ihn dann
nicht im Env finden — das Laufverhalten selbst ändert sich dadurch nicht.

Ein `op.resolve` in einem `when(...)`-Zweig wird ebenfalls immer vorab
aufgelöst — auch dann, wenn die Guard-Bedingung später `false` ergibt und
der Wert nie gebraucht wird. Das ist der bewusste Preis dafür, dass kein
Prompt mitten im Lauf auftauchen kann.

**Lazy OTP-Aufloesung:** OTP-Felder (`one-time-password`) werden als
**lazy Env-Werte** (Funktionen) in den Env geschrieben. Die zugrunde
liegende `otpauth://`-URI (der TOTP-Seed) wird bereits in der
Vorab-Auflösung einmalig per `op read` gelesen; der TOTP-**Code** selbst
wird erst berechnet, wenn ein Modul oder Template tatsaechlich auf den
Wert zugreift (via `resolveEnvironment`) – und das rein lokal, ohne weiteren
`op`-Aufruf und ohne erneute Biometrie. Das ist notwendig, weil OTPs nur
30 Sekunden gueltig sind und zwischen dem Lesen des Seeds und der
tatsaechlichen Verwendung beliebig viel Zeit vergehen kann. Der Seed
rotiert innerhalb eines Laufs nicht; eine Rotation in 1Password wird erst
mit dem naechsten `paratix apply`-Lauf sichtbar, der die Referenz erneut
liest.

Regulaere Secrets (Passwoerter, Tokens, etc.) werden bereits in der
Vorab-Auflösung als Strings aufgeloest, da sie sich nicht zeitlich
aendern.

**Umsetzung via `op read`:** Das Modul nutzt `op read <reference>`, um jede
reguläre Referenz direkt als Rohwert aufzulösen. Dadurch bleiben Anführungs-
zeichen, Backslashes und Zeilenumbrüche unverändert erhalten:

```bash
op read op://Employee/Database/password
# → s3cret!
```

Das Ergebnis wird als String in den Env geschrieben und als Secret-Wert für
die Ausgabe-Maskierung registriert.

**OTP-Felder** werden separat behandelt:

- OTP-Referenzen (Feld endet auf `one-time-password` oder `otp`) werden
  separat behandelt.
- Für jedes OTP-Feld wird einmalig via `op read <reference>` die
  `otpauth://`-URI abgerufen (enthält das TOTP-Secret).
- Das Modul liefert einen Lazy-Resolver. Nach dem Meta-Merge berechnet der erste
  erfolgreiche Environment-Zugriff den Code lokal; weitere Consumer verwenden
  das memoisierte Ergebnis ohne erneuten `op`-Aufruf. Ein aktueller Code bei jedem
  unabhängigen Zugriff erfordert die neue Facade mit `secret.totp(...)`.
  Die alte API bleibt unverändert unterstützt.

**Sicherheit:**

- Das Modul zeigt nur die Keys an, nicht die Werte. Die globale automatische
  Ausgabe-Maskierung erfasst registrierte Strings ab acht Zeichen. Kürzere Werte,
  insbesondere sechsstellige TOTP-Codes, unterliegen dieser Garantie nicht;
  Consumer dürfen Secrets nicht selbst ausgeben.
- Die `op`-CLI muss auf dem Controller installiert und authentifiziert sein
  (`op signin` oder biometrische Entsperrung).

**Beispiel im Playbook:**

```typescript
export default server({
  name: "backend",
  host: "1.2.3.4",
  ssh: { user: "bs5", ports: [2222] },

  run: [
    op.resolve({
      "convex.jwt_secret": "op://Infrastructure/Convex/jwt-secret",
      "convex.admin_pw_hash": "op://Infrastructure/Convex/admin-password-hash",
      "restic.password": "op://Infrastructure/Restic/password",
    }),

    // Ab hier stehen die Secrets im Env zur Verfuegung:
    file.template("/opt/convex-manager/.env", "./files/convex.tmpl.env"),
    // Template kann {{convex.jwt_secret|raw}} verwenden
  ],
})
```

---

# Built-in-Funktionen (keine Module)

Die folgenden Ansible-Aequivalente werden als **eingebaute Funktionen im
Runner** implementiert, nicht als Module. Sie folgen nicht dem Check→Apply-Muster,
benoetigen kein SSH und sind reine Ablaufsteuerung.

| Funktion                     | Beschreibung                                       | Ansible-Aequivalent |
| ---------------------------- | -------------------------------------------------- | ------------------- |
| `assert(condition, message)` | Prueft eine Bedingung und bricht bei Fehler ab.    | `assert`            |
| `debug(message)`             | Gibt eine Nachricht in der Konsolenausgabe aus.    | `debug`             |
| `fail(message)`              | Bricht die Ausfuehrung mit einer Fehlermeldung ab. | `fail`              |
| `pause(message?)`            | Pausiert und wartet auf Benutzerbestaetigung.      | `pause`             |

Der `set_fact`-Mechanismus wird durch das bestehende **Env-System** abgedeckt:
Module setzen `meta`-Eintraege in ihrem `ModuleResult`, die automatisch in den
Env uebernommen werden.

---

---

# Fuer spaeter: Nicht-Debian-Paketmanager

Module fuer RHEL/Fedora/CentOS-basierte Systeme. Werden erst implementiert,
wenn Paratix ueber Debian/Ubuntu hinaus erweitert wird.

| Modul              | Beschreibung                                                     | Aufwand |
| ------------------ | ---------------------------------------------------------------- | ------- |
| `dnf.installed`    | Installiert Pakete via dnf (Fedora/RHEL 8+).                     | einfach |
| `dnf.absent`       | Entfernt Pakete via dnf.                                         | einfach |
| `yum.repository`   | Verwaltet YUM-Repository-Dateien in `/etc/yum.repos.d/`.         | einfach |
| `rpm.key`          | Fuegt GPG-Schluessel zur RPM-Datenbank hinzu.                    | einfach |
| `pip.installed`    | Installiert Python-Pakete via pip.                               | einfach |
| `pip.absent`       | Entfernt Python-Pakete via pip.                                  | einfach |
| `sysvinit.service` | Verwaltet SysV-Init-Dienste (fuer aeltere Systeme ohne systemd). | einfach |
