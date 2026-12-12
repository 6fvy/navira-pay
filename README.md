# Navira Pay v1.0.0

Navira Pay is a self-hosted, Persian (RTL) web administration panel for managing TON (Toncenter) and TRON (TronGrid) provider credentials, checking provider connectivity, and reviewing payment records. It is published as an open-source project and is not intrinsically tied to a specific bot framework.

> **Compatibility note:** The current release reads and writes the `PaySetting` table and reads payment history from `navirapay_payments`. Those schema names are part of the current storage integration. Connecting a different host application or crediting its user balances requires an implementation of the documented payment adapter. The optional `integration/navirapay.php` file is a legacy Navira-module compatibility example, not a required component of the web panel.

## Features

- Persian RTL administration interface.
- TON / TRON provider credential management.
- AES-256-GCM encryption for provider credentials at rest.
- Provider connectivity checks.
- Payment history with network and status filters.
- Manual-payment review actions (`manual_pending`): reject directly, or approve only when a host payment adapter is installed.
- Session protection, CSRF validation, prepared SQL statements, output escaping, and security headers.

## Requirements

- PHP 8.1 or newer (PHP 8.2+ recommended).
- MySQL 5.7+ or a compatible MariaDB release.
- PHP extensions: PDO MySQL, cURL, and OpenSSL.
- A database containing the currently supported `PaySetting` and `navirapay_payments` tables.
- HTTPS in production.

## Quick start

1. Configure the web server document root to point to the project's `public/` directory. Do not expose the repository root.
2. Copy `.env.example` to `.env` and set the database credentials, admin username, admin password hash, and encryption key.
3. Generate an admin password hash:

   ```bash
   php -r "echo password_hash('REPLACE_WITH_A_STRONG_PASSWORD', PASSWORD_DEFAULT), PHP_EOL;"
   ```

4. Generate a 32-byte encryption key (Base64):

   ```bash
   php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"
   ```

5. Put the generated values in the server-side `.env` file. Never commit `.env` or share its values.
6. Grant the database user only the permissions required by this application.
7. Open the site over HTTPS and sign in with the configured administrator credentials.

See [INSTALL.md](INSTALL.md), [INSTALL_FA.md](INSTALL_FA.md), and [README_FA.md](README_FA.md) for detailed instructions.

## Manual payment approval adapter

The panel cannot safely guess how another application stores user balances. Rejection of a `manual_pending` payment is handled by the panel. Approval and balance credit require a host-specific `app/payment_adapter.php` implementing `navirapay_credit_payment(array $payment, PDO $pdo): bool`. The adapter must perform an idempotent credit using the same PDO connection and transaction. See [ADMIN_PAYMENT_ADAPTER.md](ADMIN_PAYMENT_ADAPTER.md).

Do not commit a real host adapter if it contains private application logic or credentials. The `.gitignore` excludes `app/payment_adapter.php` by default.

## Security

- Keep `.env`, API credentials, database passwords, tokens, private keys, and host-specific secrets out of Git.
- Keep the encryption key outside the repository and web root. Back it up securely.
- Expose only `public/` through the web server.
- Use HTTPS and a strong, unique administrator password.
- Never enter a wallet seed phrase or private key; provider API keys are not wallet signing keys.
- Review [SECURITY.md](SECURITY.md) before deployment.

## Validation

Run PHP syntax checks with:

```bash
find app public integration tools -name '*.php' -print0 | xargs -0 -n1 php -l
```

This check validates PHP syntax only; it is not a substitute for deployment, database, provider, or payment-flow tests.

## Project structure

```text
app/                 Application bootstrap, database, security, provider logic
public/              Web entry point and static assets (web root)
integration/         Optional legacy Navira module compatibility example
docs/                Architecture and provider notes
tools/               Administrative setup utilities
.env.example         Safe configuration template
```

## License

Released under the [MIT License](LICENSE).
