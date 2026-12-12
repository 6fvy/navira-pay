# Configuration

Runtime configuration is loaded from the server-side `.env` file. Never commit that file. Provider credentials are stored encrypted with AES-256-GCM in the current `PaySetting` storage table. `NAVIRAPAY_ENCRYPTION_KEY` must be a Base64-encoded 32-byte key and must remain outside Git and the web root.

The current release expects the `PaySetting` and `navirapay_payments` database tables. The optional legacy module integration may also need the same encryption key in its own PHP runtime. A host-specific balance-credit implementation belongs in `app/payment_adapter.php`, which is excluded by `.gitignore`.
