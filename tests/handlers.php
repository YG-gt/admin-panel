<?php
declare(strict_types=1);
define('MATRIX_DOMAIN','example.test');define('STATE_DIR','/tmp/matrix-handler-test-'.getmypid());
require dirname(__DIR__) . '/src/security.php';
require dirname(__DIR__) . '/src/departments.php';
require dirname(__DIR__) . '/src/handlers.php';
function is_logged_in(){return true;}function current_user(){return '@admin:example.test';}
function audit($m){}function flash($k,$v){$GLOBALS['flashes'][]=[$k,$v];}
function redirect($q=''):never {throw new RuntimeException('redirect:'.$q);}
function mx_admin($method,$path,$body=null,$query=[]){$GLOBALS['calls'][]=[$method,$path,$body];return ['ok'=>true,'code'=>200,'data'=>[]];}
function submit($values){$_POST=['action'=>'change_department','csrf_token'=>'fixture',...$values];$_SESSION=['csrf_token'=>'fixture'];try{handle_post('users');}catch(RuntimeException $e){if(!str_starts_with($e->getMessage(),'redirect:'))throw $e;}}
$_GET=['sort'=>'last_seen_ts','dir'=>'b','department'=>'Product','page_num'=>'2'];
$flashes=[];$calls=[];
submit(['user_id'=>'@user:example.test','new_department'=>'Отдел продаж']);
if(departments_read()['@user:example.test']!=='Отдел продаж')throw new Exception('save failed');
submit(['user_id'=>'@user:example.test','department'=>'']);
if(departments_read()!==[])throw new Exception('clear failed');
submit(['user_id'=>'@user:other.test','new_department'=>'Marketing']);
if(departments_read()!==[])throw new Exception('foreign user accepted');
foreach($calls as $call)if($call[0]!=='GET')throw new Exception('metadata changed Synapse');
if(!str_contains(back_query('users'),'sort=last_seen_ts'))throw new Exception('sort not preserved');
$_POST=['action'=>'change_department','csrf_token'=>'wrong','user_id'=>'@user:example.test','new_department'=>'X'];try{handle_post('users');}catch(RuntimeException $e){}
if(departments_read()!==[])throw new Exception('CSRF bypass');
echo "PASS: department POST/save/clear validation, foreign-user rejection, CSRF enforcement, preserved filters, and no Matrix mutations.\n";

foreach (glob(STATE_DIR . '/*') as $file) unlink($file);
rmdir(STATE_DIR);
