# auth

Anmeldung für die Oberflächen von [immobilien-stack](https://github.com/TimSchirrmacher/immobilien-stack) über OpenID Connect, z. B. mit Pocket ID aus [identity-stack](https://github.com/TimSchirrmacher/identity-stack). Läuft unter `/auth/`, braucht keine Datenbank und speichert nichts.

## Ablauf

1. Eine Oberfläche findet kein gültiges Sitzungs-Cookie und leitet nach `/auth/anmelden?zurueck=<Seite>` weiter.
2. auth leitet zum Identity Provider weiter (Authorization Code Flow mit PKCE, `state` und `nonce`). Diese Werte merkt sich bis zur Rückkehr ein signiertes Cookie, das 10 Minuten gilt.
3. Nach dem Login mit Passkey kommt der Browser zu `/auth/callback` zurück. auth löst den Code direkt beim Identity Provider ein und prüft das ID-Token: Aussteller, Empfänger, Ablauf, Nonce und, falls `OIDC_ALLOWED_GROUP` gesetzt ist, die Gruppe.
4. auth setzt das Sitzungs-Cookie `__Host-immobilien_session` (HttpOnly, Secure, SameSite=Lax) und leitet zurück zur ursprünglichen Seite. Das Cookie enthält Ablaufzeit, Benutzer-ID, Namen, Dauer und die feste Grenze, signiert mit HMAC-SHA256 und `SESSION_SECRET`. Jede Oberfläche prüft es selbst mit demselben Schlüssel, ohne auth zu fragen, und verlängert es bei Nutzung.
5. Läuft die Anmeldung ab, während ein Formular offen ist, führt sie in einem neuen Tab nach `/auth/angemeldet`. Im alten Tab geht es dann weiter.

„Abmelden“ (`POST /auth/abmelden`) löscht das Sitzungs-Cookie. Beim Identity Provider bleibt man angemeldet.

Das ID-Token kommt direkt vom Token-Endpunkt über HTTPS mit geprüftem Zertifikat. Nach OpenID Connect Core 3.1.3.7 genügt das statt der Prüfung seiner Signatur. Weiterleitungen nach der Anmeldung gehen nur auf Pfade derselben Website.

## Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `OIDC_ISSUER` | – | Adresse des Identity Providers, z. B. `https://id.vmtim.uk` |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | – | Zugangsdaten des OIDC-Clients |
| `PUBLIC_URL` | – | Adresse der Anwendung, z. B. `https://immobilien.vmtim.uk`. Callback ist `PUBLIC_URL/auth/callback` |
| `SESSION_SECRET` | – | Schlüssel für die Cookies, mindestens 32 Zeichen, derselbe wie in den Oberflächen |
| `OIDC_ALLOWED_GROUP` | leer | Nur Mitglieder dieser Gruppe (Claim `groups`) dürfen sich anmelden |
| `SESSION_HOURS` | `12` | So viele Stunden gilt eine Anmeldung nach der letzten Nutzung |
| `SESSION_MAX_DAYS` | `30` | Spätestens nach so vielen Tagen ist eine neue Anmeldung nötig |
| `PORT` | `8080` | Port im Container |

Beim Start prüft auth, ob der Identity Provider erreichbar ist, und schreibt das Ergebnis ins Log.

## Neue Version bauen

Gebaut wird mit dem Skript aus [immobilien-stack](https://github.com/TimSchirrmacher/immobilien-stack#neue-version-eines-service-bauen), das Repo muss daneben liegen. Dort steht auch der gemeinsame Code (`common`).

```sh
../immobilien-stack/build.sh auth "Was sich geändert hat"
```

## Changelog

### 0.2.1 (2026-12-30)

- Gestaltung kommt vom Service frame

### 0.2.0 (2026-12-29)

- Die Anmeldung gilt SESSION_HOURS nach der letzten Nutzung, höchstens SESSION_MAX_DAYS
- Seite /auth/angemeldet für die Anmeldung in einem neuen Tab

### 0.1.3 (2026-12-22)

- Interner Umbau: gemeinsamer Code kommt aus immobilien-stack

### 0.1.2 (2026-12-17)

- Haus-Symbol als Favicon im Browser-Tab

### 0.1.1 (2026-12-15)

- Image mit Beschreibung (OCI-Labels), cosign-Signatur und Abhängigkeitsliste für den CVE-Scan der Registry (cargo auditable)

### 0.1.0 (2026-12-15)

- Erste Version: Anmeldung über OpenID Connect (Authorization Code Flow mit PKCE) mit signiertem Sitzungs-Cookie, optional nur für eine Gruppe
