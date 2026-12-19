# Multipaz Developer Tools (`tools.multipaz.org`)

A secure, fully client-side developer utility for working with ISO 18013-5 mDocs, CBOR/COSE structures, and SD-JWT tokens. All computations and parsing run directly inside the visitor's browser using the Multipaz SDK compiled to Kotlin/JS.

## Project Structure

This directory uses a split-project layout to support both modern frontend development (React) and single-archive deployments (FatJar):

- **[`web/`](web/)**: A Kotlin Multiplatform (Kotlin/JS) project that compiles the React Single Page Application (SPA).
- **[`server/`](server/)**: A Kotlin JVM Ktor server project that serves the compiled React assets statically. It outputs a production-ready FatJar embedding the entire application.
- **[`deploy/`](deploy/)**: Systemd units, environment template, and pull-based updater script for automated deployments to `tools.multipaz.org`.

---

## Getting Started

### Local Development (with Hot Reload)

To run the frontend with hot reload during development:

1. **Start the Web Dev Server**:
   ```bash
   ./gradlew :multipaz-tools:web:jsBrowserDevelopmentRun --continuous
   ```
   This will run Webpack Dev Server (typically on port `8080` or next available) and watch for source changes in `web/` to hot-reload them in the browser.

2. **Start the Backend Server**:
   ```bash
   ./gradlew :multipaz-tools:server:run
   ```
   This will run the Ktor backend server on port `8012`.

---

## Production Build & Packaging

To compile the React web application and package everything into a single runnable FatJar:

```bash
./gradlew :multipaz-tools:server:assemble
```

This task compiles the frontend, copies the static production bundles into the server's resource package, and outputs the FatJar to:
`multipaz-tools/server/build/libs/server-all.jar`

---

## Running and Deploying the FatJar

Once compiled, you can run the application anywhere with a Java 17+ runtime:

```bash
java -jar multipaz-tools/server/build/libs/server-all.jar
```

### Configuration
By default, the server binds to `0.0.0.0` on port `8012`. You can override these using the `HOST` and `PORT` environment variables:

```bash
HOST=127.0.0.1 PORT=8080 java -jar multipaz-tools/server/build/libs/server-all.jar
```

`GET /healthz` returns `200 OK` JSON (`status`, `version`, `gitSha`, `builtAt`) with `Cache-Control: no-store` for readiness probing and deployment verification.

For automated CI verification, GHCR publishing, and `systemd` deployment on `tools.multipaz.org`, see [`deploy/README.md`](deploy/README.md).

#### Built-in Verifier Trusted Issuers

The ISO 18013-5 web verifier (`/verifier`) loads read-only built-in issuer trust points from `GET /api/verifier/trusted-issuers` and composes them with any browser-local custom trust points. At startup, the server resolves the trusted issuers JSON file in the following order:

1. `VERIFIER_TRUSTED_ISSUERS_FILE` environment variable (explicit override; server startup fails fast if the file does not exist or is invalid).
2. `data/trusted_issuers.json` in the working directory (used automatically when present).
3. Bundled `/default_trusted_issuers.json` resource (includes `issuer.multipaz.org`, plus `Multipaz Wallet In-App IACA`, `OWF Multipaz TestApp Issuer`, `OWF Multipaz TestApp Issuer (PQ)`, `OWF Multipaz TestApp Issuer (PQ/T)`, and `Multipaz Tools IACA` marked as `test_only`).

> **Note:** `multipaz-tools` is a developer and wallet interoperability testing tool (not a production Relying Party). The bundled `issuer.multipaz.org` entry intentionally uses `"test_only": false` so both standard trusted-issuer and `test_only` UI states can be tested alongside `Multipaz Wallet In-App IACA`, the `OWF Multipaz TestApp Issuer` roots (EC, PQ, and PQ/T), and `Multipaz Tools IACA` (used by the opt-in client-side Web Wallet). Operators deploying in any non-testing environment must configure their own trust roots via `VERIFIER_TRUSTED_ISSUERS_FILE` or `data/trusted_issuers.json`.

The JSON file is compatible with `multipaz-wallet`'s `default_configuration.json` schema and accepts `{"public_data": {"trusted_issuers": [...]}}`, `{"trusted_issuers": [...]}`, or a top-level array `[...]`. Each entry supports:
- `display_name` (required, non-blank string)
- `display_icon_url` (optional `https://` URL)
- `privacy_policy_url` (optional `https://` URL)
- `test_only` (optional boolean, defaults to `false`)
- Either `certificate` (PEM-encoded X.509 IACA certificate with Subject Key Identifier) or `vical` (Base64, Base64Url, or hex-encoded signed COSE VICAL), mutually exclusive.

Example:

```json
{
  "trusted_issuers": [
    {
      "display_name": "issuer.multipaz.org",
      "display_icon_url": "https://www.multipaz.org/multipaz-logo-200x200.png",
      "test_only": false,
      "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
    },
    {
      "display_name": "Example VICAL",
      "test_only": true,
      "vical": "<base64-or-base64url-or-hex-signed-vical>"
    }
  ]
}
```

```bash
VERIFIER_TRUSTED_ISSUERS_FILE=/etc/multipaz-tools/default_configuration.json \
  java -jar multipaz-tools/server/build/libs/server-all.jar
```

#### App Links & Universal Links Configuration

`multipaz-tools/server` serves Android Digital Asset Links (`GET /.well-known/assetlinks.json`), iOS Associated Domains (`GET /.well-known/apple-app-site-association`), and stateless `Cache-Control: no-store` OAuth redirect fallback pages (`GET /redirect/*` and `GET /landing/*`) for `samples/testapp` and `samples/SwiftTestApp`.

At startup, the server resolves the app-links configuration JSON in the following order:

1. `APPLINKS_CONFIG_FILE` environment variable (explicit override; server startup fails fast if the file does not exist or is invalid).
2. `data/applinks.json` in the working directory (used automatically when present).
3. Bundled `/default_applinks.json` resource (registers `org.multipaz.testapp` and `org.multipaz.testapp.red` with the checked-in `samples/testapp/devkey.keystore` SHA-256 fingerprint, plus the configured iOS app identifiers).

Each Android entry specifies `"package_name"` and `"sha256_cert_fingerprints"`; the server emits one Digital Asset Links object per `(package_name, fingerprint)` pair.

#### Test Issuer / Mint (`/issuer`) & Server Admin (`/admin`)

`multipaz-tools/server` embeds a multi-protocol Test Issuer / Mint at `/issuer` (with a standalone mobile-friendly consent sheet at `/issuer/authorize`) supporting all 10 Multipaz/Utopia credential configurations across OpenID4VCI Authorization Code Flow (PAR + PKCE S256 + DPoP + client attestation), OpenID4VCI Pre-authorized Offer Flow (with optional `tx_code`), and portable Multipaz Pass (`.mpzpass`) generation, plus wire-level data element customization and JPEG2000 portrait preview decoding.

- **Persistent Issuer Keys:** On first boot, `IssuerKeyService` generates and persists a P-384 IACA root certificate and rotating P-256 Document Signer key in `ISSUER_DB_PATH` (default `data/issuer.db`, created with `0700`/`0600` POSIX permissions). The IACA root is automatically injected into `/api/verifier/trusted-issuers` with `test_only: false` so `/verifier` and `/verifier-openid4vp` trust credentials minted by `/issuer`.
- **Trusted Wallets & Server Admin (`/admin`):** OpenID4VCI requests require both a Wallet Attestation X.509 certificate and a Key Attestation X.509 certificate registered under the wallet's name, enforcing same-wallet binding at `/issuer/credential`. On first boot (when the wallet table has not yet been seeded), initial wallets are loaded in precedence order:
  1. `ISSUER_WALLETS_FILE` environment variable (explicit override; fails fast if missing or invalid).
  2. `data/trusted_wallets.json` in the working directory (used automatically when present).
  3. Bundled `/default_trusted_wallets.json` resource (seeds `Multipaz Wallet`, `Multipaz Wallet Dev`, and `Multipaz Test App`).
  Seeded wallets remain editable and removable via `/admin` (after setting `ADMIN_PASSWORD`; if unset, `/admin` fails closed), and deleted defaults are not re-added on subsequent restarts.
  > **Note:** `Multipaz Test App` embeds a publicly known test key from `samples/testapp`. Non-testing deployments should override the seed list via `ISSUER_WALLETS_FILE` or remove `Multipaz Test App` in `/admin`.
- **Local testing:**
  ```bash
  ADMIN_PASSWORD=devpass ISSUER_BASE_URL=http://localhost:8012/issuer \
    ./gradlew :multipaz-tools:server:run
  ```
- **Environment variables:**
  - `ISSUER_BASE_URL` — canonical issuer base URL (default `https://tools.multipaz.org/issuer`).
  - `ADMIN_PASSWORD` — enables `/admin` login (`HttpOnly; SameSite=Strict` cookie + CSRF header + per-IP rate limiting).
  - `ISSUER_DB_PATH` — SQLite path for issuer keys, wallets, identities, and sessions (default `data/issuer.db`).
  - `ISSUER_IACA_PKCS12` / `ISSUER_IACA_PASSPHRASE` — optional base64 PKCS#12 override for the issuer IACA root.
  - `ISSUER_WALLETS_FILE` — optional JSON seed file (`{"trusted_wallets": [...]}` or `[...]`) overriding `data/trusted_wallets.json` and bundled `/default_trusted_wallets.json` on first boot before initial seeding completes.
