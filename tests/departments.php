<?php
declare(strict_types=1);
define('STATE_DIR','/tmp/matrix-departments-test-' . getmypid());
define('MATRIX_DOMAIN','unit.example');
require dirname(__DIR__) . '/src/departments.php';
function check($value,$message) { if(!$value) throw new RuntimeException($message); }
check(departments_read()===[],'initial empty');
department_save('@one:unit.example','Отдел продаж');
department_save('@two:unit.example','<script>alert(1)</script>');
check(departments_read()['@one:unit.example']==='Отдел продаж','unicode round trip');
department_save('@one:unit.example','');
check(!isset(departments_read()['@one:unit.example']),'clear department');
check((fileperms(departments_path()) & 0777)===0600,'private file permissions');
check(!department_valid("line\nbreak"),'reject controls');
check(!department_valid(str_repeat('x',81)),'length limit');
check(!department_valid('__none__'),'reserved filter');
check(department_valid('0'),'numeric department');
check(panel_compare(null,1,'b')>0 && panel_compare('',1,'f')>0,'nulls last');
check(panel_compare(2,10,'f')<0 && panel_compare(2,10,'b')>0,'numeric sorting');
$before=file_get_contents(departments_path());
try { department_save('@one:unit.example',"bad\nname"); throw new Exception('bad name accepted'); } catch(InvalidArgumentException $e) {}
check(file_get_contents(departments_path())===$before,'invalid mutation preserves data');
file_put_contents(departments_path(),'{broken');
try { department_save('@one:unit.example','Product'); throw new Exception('corrupt file overwritten'); } catch(JsonException $e) {}
check(file_get_contents(departments_path())==='{broken','corrupt data preserved');
file_put_contents(departments_path(),'{}');
if(function_exists('pcntl_fork')) {
 $children=[];
 for($i=0;$i<12;$i++) { $pid=pcntl_fork(); if($pid===0) { department_save('@parallel'.$i.':unit.example','Product'); exit(0); } $children[]=$pid; }
 foreach($children as $pid) { pcntl_waitpid($pid,$status); check(pcntl_wexitstatus($status)===0,'child success'); }
 check(count(departments_read())===12,'concurrent writes preserve every user');
}
// Fetching a panel-only sort must include later API pages, not just page one.
function mx_admin($method,$path,$body,$query) {
 $items=[];for($i=0;$i<1001;$i++)$items[]=['name'=>'user'.$i];
 return ['ok'=>true,'data'=>['users'=>array_slice($items,$query['from'],$query['limit']),'total'=>1001],'error'=>''];
}
check(count(panel_all_records('/users','users',[]))===1001,'complete multi-page retrieval');
echo "PASS: metadata persistence/clearing, Unicode, validation, corruption handling, permissions, concurrent updates, complete pagination and sort comparison.\n";

foreach (glob(STATE_DIR . '/*') as $file) unlink($file);
rmdir(STATE_DIR);
