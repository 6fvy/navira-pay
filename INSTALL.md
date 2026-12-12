# Installation

1. Use PHP 8.1+ with PDO MySQL, cURL, and OpenSSL enabled.
2. Create/configure the supported MySQL or MariaDB database and ensure it contains the `PaySetting` and `navirapay_payments` tables expected by this release.
3. Configure the web server document root to the project's `public/` directory only. Do not expose the repository root, `.env`, `app/`, `integration/`, `docs/`, or `tools/`.
4. Copy `.env.example` to `.env` and set database connection values.
5. Generate an administrator password hash and a 32-byte Base64 encryption key using the commands in [README.md](README.md). Set `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, and `NAVIRAPAY_ENCRYPTION_KEY` in `.env`.
6. Set `APP_URL` to the public HTTPS URL and keep `SESSION_SECURE_COOKIE=1` in production.
7. Give the database account only the permissions required by the panel.
8. Open the configured URL and sign in.

The panel currently integrates with the documented Navira Pay database schema. A different host application's balance-credit workflow must be connected through the adapter contract in [ADMIN_PAYMENT_ADAPTER.md](ADMIN_PAYMENT_ADAPTER.md). The legacy module in `integration/` is optional.
