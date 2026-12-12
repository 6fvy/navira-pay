<?php
declare(strict_types=1);
require_once __DIR__.'/bootstrap.php';
function np_http_get(string $url,array $headers=[]): array {
    if (!function_exists('curl_init')) return ['ok'=>false,'error'=>'افزونه cURL روی PHP فعال نیست.'];
    $ch=curl_init($url); curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>7,CURLOPT_TIMEOUT=>15,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_HTTPHEADER=>array_merge(['Accept: application/json'],$headers),CURLOPT_USERAGENT=>'NaviraPayAdmin/1.0']);
    $body=curl_exec($ch); $errno=curl_errno($ch); $code=(int)curl_getinfo($ch,CURLINFO_HTTP_CODE); curl_close($ch);
    if ($errno || $body===false) return ['ok'=>false,'error'=>'خطای ارتباط شبکه یا Timeout.'];
    $json=json_decode((string)$body,true);
    if ($code===429 || $code===403) return ['ok'=>false,'error'=>'محدودیت نرخ درخواست یا دسترسی سرویس (HTTP '.$code.'). چند لحظه صبر کنید و دوباره تست کنید.','http'=>$code];
    if ($code===401) return ['ok'=>false,'error'=>'کلید API نامعتبر یا فاقد مجوز است (HTTP 401).','http'=>$code];
    if ($code<200 || $code>=300) return ['ok'=>false,'error'=>'سرویس پاسخ HTTP '.$code.' برگرداند.','http'=>$code];
    if (!is_array($json)) return ['ok'=>false,'error'=>'پاسخ سرویس JSON معتبر نیست.','http'=>$code];
    return ['ok'=>true,'http'=>$code,'data'=>$json];
}
function np_test_ton(): array {
    $wallet=trim(np_setting('navirapay_ton_wallet')); if ($wallet==='') return ['ok'=>false,'error'=>'ابتدا آدرس کیف پول TON را در تنظیمات شبکه وارد کنید.'];
    $key=np_decrypt(np_setting('navirapay_toncenter_key')); $headers=$key!==''?['X-API-Key: '.$key]:[];
    $url='https://toncenter.com/api/v3/transactions?account='.rawurlencode($wallet).'&limit=1&offset=0&sort=desc'; $r=np_http_get($url,$headers);
    if (!$r['ok']) return $r;
    if (!isset($r['data']['transactions']) || !is_array($r['data']['transactions'])) return ['ok'=>false,'error'=>'پاسخ دریافت شد اما ساختار transactions معتبر نیست.'];
    return ['ok'=>true,'message'=>'اتصال به Toncenter برقرار است؛ پاسخ تراکنش‌ها معتبر است.','count'=>count($r['data']['transactions']),'key'=>$key!==''?'کلید تنظیم شده':'بدون کلید (دسترسی عمومی)'];
}
function np_test_tron(): array {
    $wallet=trim(np_setting('navirapay_trx_wallet')); if ($wallet==='') return ['ok'=>false,'error'=>'ابتدا آدرس کیف پول TRON را در تنظیمات شبکه وارد کنید.'];
    $key=np_decrypt(np_setting('navirapay_trongrid_key')); if ($key==='') return ['ok'=>false,'error'=>'کلید TronGrid تنظیم نشده است. پرداخت خودکار TRX تا زمان ثبت کلید معتبر غیرفعال می‌ماند.'];
    $url='https://api.trongrid.io/v1/accounts/'.rawurlencode($wallet).'/transactions?only_to=true&only_confirmed=true&limit=1&order_by=block_timestamp,desc';
    $r=np_http_get($url,['TRON-PRO-API-KEY: '.$key]); if (!$r['ok']) return $r;
    if (!isset($r['data']['data']) || !is_array($r['data']['data'])) return ['ok'=>false,'error'=>'پاسخ دریافت شد اما ساختار data معتبر نیست.'];
    return ['ok'=>true,'message'=>'کلید پذیرفته شد و TronGrid به درخواست دسترسی داد.','count'=>count($r['data']['data']),'key'=>'کلید معتبر از نظر احراز هویت و دسترسی endpoint'];
}
