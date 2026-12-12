# Bot integration / اتصال به ربات

The web panel writes the existing `PaySetting` records. It does not create invoices, credit balances, or run the payment poller.

## Required compatibility step

Replace the bot's current `navirapay.php` with `integration/navirapay.php` from this package. The included file preserves the supplied module and adds decryption for the two encrypted provider-key settings.

The bot PHP process must load the same `NAVIRAPAY_ENCRYPTION_KEY` environment variable as the web panel. Recommended deployment:

```php
// In the bot's private server-side bootstrap/config (not committed to Git):
require_once '/etc/navirapay/secrets.php';
```

The private file can set the environment variable:

```php
putenv('NAVIRAPAY_ENCRYPTION_KEY=BASE64_32_BYTE_KEY_FROM_SECRET_MANAGER');
```

Do not put the real key in this repository. Restart PHP-FPM/worker processes after changing server environment.

## Preserved behavior

- TON key remains optional and is sent only as `X-API-Key` when present.
- TRON automatic payment remains fail-closed unless the TronGrid key is present and the existing wallet/method checks pass.
- TRON manual mode remains independently configurable and does not depend on the TronGrid key.
- Existing invoice identifiers, amount matching, duplicate-transaction constraints, and bot-side crediting logic are not changed by the panel.
