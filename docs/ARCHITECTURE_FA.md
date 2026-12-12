# معماری نسخه v1

- `public/index.php`: کنترل‌کننده ساده صفحات پنل و عملیات POST.
- `app/bootstrap.php`: بارگذاری محیط، نشست، PDO، CSRF، رمزنگاری و توابع تنظیمات.
- `app/providers.php`: تست واقعی endpointهای خواندن Toncenter و TronGrid.
- `integration/navirapay.php`: نسخه سازگارشده ماژول اصلی برای رمزگشایی کلیدهای API ذخیره‌شده.
- `public/assets/`: طراحی رابط کاربری، واکنش‌گرا و RTL.

پنل به‌جای ساخت جدول تنظیمات جدید، همان `PaySetting` سورس فعلی را مصرف می‌کند. سوابق پرداخت از `navirapay_payments` خوانده می‌شود. هیچ ارتباطی با کیف پول مرکزی Navira یا سرویس واسطه پرداخت وجود ندارد.
