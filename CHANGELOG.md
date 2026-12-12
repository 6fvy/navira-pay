# Changelog

## v1.0.0
- Added Persian RTL responsive admin dashboard.
- Added Toncenter and TronGrid settings with encrypted API key storage.
- Added independent live connectivity tests for both providers.
- Added transaction history filters and provider health indicators.
- Added compatibility decryption to the existing Navira Pay bot module.

## اصلاحات تکمیلی

- فهرست «عنوان دکمه‌های پرداخت» در پنل مدیریت از درگاه‌های اضافیِ مشخص‌شده در تصویر پاک‌سازی شد؛ این تغییر فقط گزینه‌های ویرایش عنوان را مخفی می‌کند و منطق/نمایش درگاه‌های فعال کاربران را حذف یا غیرفعال نمی‌کند.
- حذف پسوند «ناویرا پی» از نام فیلدها و گزینه‌های تنظیمات TON و TRON و ساده‌سازی نام عملیات ساخت تاپیک.
- تبدیل مقدار خام واحدهای بلاک‌چین در تاریخچه پنل: TON از نانو‌تون (۹ رقم اعشار) و TRX از SUN (۶ رقم اعشار) به واحد قابل‌خواندن؛ مقدار `200000000` در شبکه TON برابر `0.2 TON` نمایش داده می‌شود.
- افزودن محدودیت ورود: پس از ۸ تلاش ناموفق از یک IP، ورود برای ۱۵ دقیقه مسدود می‌شود.
- افزودن ابزار CLI برای ساخت نام کاربری مدیر و رمز تصادفی همراه هش امن.

- اصلاح فهرست عنوان دکمه‌های پرداخت طبق بازخورد: گزینه «ناویرا پی» دوباره قابل ویرایش شد و گزینه «کارت به کارت» از فهرست حذف شد؛ سایر گزینه‌ها بدون تغییر ماندند.

## Admin web manual-review actions
- Added `manual_pending` to the transaction status filter and display.
- Added admin approve/reject controls for pending manual-review transactions.
- Rejection updates the payment state without crediting a balance.
- Approval requires the host application's `app/payment_adapter.php` implementation; the adapter is called inside a locked PDO transaction and must perform an idempotent balance credit using the same PDO connection.
- Approval is intentionally blocked when no adapter is configured, preventing a false successful status or an uncredited balance.
