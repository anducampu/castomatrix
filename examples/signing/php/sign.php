<?php
// A link for one listener of a private mount. Prints it: php sign.php u123
require __DIR__ . '/vendor/autoload.php';

use Firebase\JWT\JWT;

// $userId: who is logged in on your website. Never take it from the request.
// Call this when the page or the player asks for a link, not in advance: it can be opened for 10 minutes.
function stream_url(string $userId): string
{
    // The private key from `castomatrix keygen --algorithm ES256`. Keep it out of the folder that your website serves.
    $key = file_get_contents(getenv('CMX_KEY_FILE'));
    $claims = [
        'aud' => getenv('CMX_AUDIENCE'), // [listener_tokens] audience
        'sub' => $userId, // your ID of the user, as text; no name or email address
        'mounts' => getenv('CMX_MOUNT'),
        'iat' => time(),
        'exp' => time() + 600, // at most [listener_tokens] max_ttl
    ];
    $token = JWT::encode($claims, $key, 'ES256', getenv('CMX_KEY_ID'));
    return getenv('CMX_SERVER') . getenv('CMX_MOUNT') . '?token=' . $token;
}

echo stream_url($argv[1]), "\n";
