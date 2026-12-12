<?php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
echo "Navira Pay - ساخت دسترسی مدیر\n";
echo "نام کاربری مدیر را وارد کنید (پیش‌فرض: navira-admin): ";
$username=trim((string)fgets(STDIN));
if ($username==='') $username='navira-admin';
if (!preg_match('/^[A-Za-z0-9_.-]{4,40}$/',$username)) { fwrite(STDERR,"نام کاربری نامعتبر است.\n"); exit(1); }
$password=bin2hex(random_bytes(16));
$hash=password_hash($password,PASSWORD_DEFAULT);
echo "\nاین اطلاعات را فقط یک بار نمایش می‌دهیم؛ در محل امن نگهداری کنید.\n";
echo "ADMIN_USERNAME=".$username."\n";
echo "ADMIN_PASSWORD_HASH='".$hash."'\n";
echo "رمز عبور اولیه (بعد از کپی در password manager پاکش کنید): ".$password."\n";
echo "\nکلید رمزنگاری را جداگانه بسازید:\nphp -r \"echo base64_encode(random_bytes(32)), PHP_EOL;\"\n";
