<?php
// Takes the webhooks of Castomatrix, and checks that they come from your server. Needs no library.
//
//   CMX_WEBHOOK_SECRET=… php -S 127.0.0.1:9000 receive.php
declare(strict_types=1);

// $body: the bytes as they came, not JSON that was read and written again.
function is_signed(string $header, string $body, string $secret): bool
{
    // Older than 5 minutes: somebody may be sending again what they have seen.
    if (!preg_match('/^t=(\d{1,12}),v1=([0-9a-f]{64})$/D', $header, $parts) || abs(time() - (int) $parts[1]) > 300) {
        return false;
    }
    return hash_equals(hash_hmac('sha256', "$parts[1].$body", $secret), $parts[2]);
}

function handle(array $event): void
{
    // The same event can come twice, with the same id. PHP forgets everything after each request, so keep the id in
    // your database, in a unique column, and leave out an event whose id is there. Here, a file does that.
    $seen = (getenv('CMX_SEEN') ?: sys_get_temp_dir()) . '/webhook-' . hash('sha256', $event['id']);
    $new = @fopen($seen, 'x');
    if ($new === false) {
        return;
    }
    fclose($new);
    // Yours: keep the title, write to the database, … Ignore events that you don't know.
    error_log(implode(' ', [$event['event'], $event['data']['mount'] ?? '', $event['data']['title'] ?? '']));
}

$secret = (string) getenv('CMX_WEBHOOK_SECRET');
if (strlen($secret) < 32) {
    error_log('CMX_WEBHOOK_SECRET: the same secret as on the server, 32 characters or more');
    http_response_code(500);
    exit;
}
$body = (string) file_get_contents('php://input', length: 2_000_000);
if (!is_signed($_SERVER['HTTP_CASTOMATRIX_SIGNATURE'] ?? '', $body, $secret)) {
    http_response_code(401);
    exit;
}
foreach (json_decode($body, true, 32, JSON_THROW_ON_ERROR)['events'] as $event) {
    handle($event);
}
http_response_code(204); // Within 10 seconds. Anything but 2xx, and they come again.
