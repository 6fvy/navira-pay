# Security policy and deployment checklist

## Secrets and repository hygiene

1. Never commit `.env`, provider API keys, database passwords, bot tokens, access tokens, seed phrases, private keys, or production dumps.
2. Keep `NAVIRAPAY_ENCRYPTION_KEY` in a secret manager or a protected server-side file outside the repository and web root. Back it up securely; losing it makes stored provider credentials unreadable.
3. Keep host-specific `app/payment_adapter.php` implementations out of the public repository unless they have been reviewed and intentionally made public.
4. Rotate credentials immediately if exposure is suspected.

## Deployment

5. Set the web document root to `public/` only. Do not expose the repository root or internal directories.
6. Use HTTPS, secure cookies, a strong unique administrator password, and current PHP/database versions.
7. Use a database account with least-privilege access.
8. Enable rate limiting at the reverse proxy/WAF for login and administrative POST endpoints.
9. Keep PHP errors out of browser responses; send operational details to protected server logs.
10. Disable directory listing and keep PHP, cURL, OpenSSL, and the web server patched.
11. Never enter a wallet mnemonic or private signing key. Toncenter/TronGrid API keys are provider credentials, not wallet signing keys.

## Reporting a vulnerability

Please do not publish exploitable, unpatched security details in a public issue. Contact the project maintainers privately through the contact method listed in the repository profile, if one is configured.
