# اتصال مستقل شارژ موجودی به تصمیم ادمین

پنل مدیریت برای رد درخواست‌های `manual_pending` به ربات خاصی وابسته نیست. برای **تأیید و شارژ واقعی** باید سیستم میزبان یک Adapter بسازد؛ چون ساختار موجودی کاربران در هر پروژه متفاوت است.

## قرارداد Adapter

فایل `app/payment_adapter.php` را در سمت سرور بسازید (این فایل را به Git عمومی اضافه نکنید اگر شامل اطلاعات محرمانه یا منطق خصوصی میزبان است) و تابع زیر را پیاده‌سازی کنید:

```php
<?php
/**
 * Called while the Navira Pay PDO transaction is open and the payment row
 * is locked with SELECT ... FOR UPDATE.
 *
 * Return true only after the host application's balance credit has been
 * durably recorded using the SAME PDO connection/transaction.
 * Return false or throw to abort the whole transaction.
 * Must be idempotent by payment id / order id.
 */
function navirapay_credit_payment(array $payment, PDO $pdo): bool
{
    // 1) Validate the payment and the host user's mapping.
    // 2) Insert a unique ledger/credit record keyed by $payment['id_order'].
    // 3) Update the host user's balance using this same $pdo transaction.
    // 4) Return true only when both writes are ready to commit.
    throw new RuntimeException('Implement this adapter for your host application.');
}
```

**مهم:** تا زمانی که Adapter واقعی پیاده‌سازی نشده باشد، دکمه تأیید عمداً شارژ را انجام نمی‌دهد و وضعیت تراکنش را موفق نمی‌کند. دکمه رد مستقل است و فقط وضعیت را به `rejected` تغییر می‌دهد. Adapter نباید از اتصال PDO جداگانه یا API غیرتراکنشی استفاده کند؛ عملیات شارژ و تغییر وضعیت باید اتمیک باشند.
