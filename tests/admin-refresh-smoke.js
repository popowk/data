// Exercise the actual browser closure in a small DOM fixture, with no dependencies.
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const source=fs.readFileSync('assets/app.js','utf8');
const marker='  // Entering maintenance is intentionally idle: only an explicit click checks the mirror.';
assert.ok(source.includes(marker));
const instrumented=source.replace(marker,'  globalThis.testHooks={preserveDetails,refreshContent,syncAccountSelection,checkUpdate,pollGithubStatus,scheduleGithubPoll,stopGithubTimer};');
const item=(key,open)=>({dataset:{refreshKey:key},open});
let live;
const root=items=>({isConnected:true,querySelectorAll:()=>items,replaceWith(next){assert.equal(this,live);this.isConnected=false;live=next;}});
const pending=[];
let bulk=null, rows=[], master=null;
let updateStatus=null, updateButton=null, checkButton=null, githubTask=null;
const timers=new Map();let timerId=0;
const context={setTimeout(fn,ms){timers.set(++timerId,{fn,ms});return timerId;},clearTimeout(id){timers.delete(id);},document:{visibilityState:'visible',addEventListener(){},querySelector(selector){if(selector==='[data-github-task-state]')return githubTask;if(selector==='#content')return live;if(selector==='#customer-bulk-form')return bulk;if(selector==='[data-account-select-all]')return master;if(selector==='#update-status')return updateStatus;if(selector==='#apply-update')return updateButton;if(selector==='[data-action="check-update"]')return checkButton;return null;},querySelectorAll(selector){assert.equal(selector,'input[form="customer-bulk-form"][name="ids[]"]');return rows;}},location:{href:'index.php?view=communications'},FormData:class{set(){} append(){}},fetch(){return new Promise(resolve=>pending.push(resolve));},DOMParser:class{parseFromString(body){return {querySelector:()=>body};}}};
vm.createContext(context);vm.runInContext(instrumented,context);
const {preserveDetails,refreshContent,syncAccountSelection,checkUpdate,pollGithubStatus,scheduleGithubPoll,stopGithubTimer}=context.testHooks;
const old=[item('announcement-1',true),item('feedback-4-pending',true),item('help',false)];
const fresh=[item('announcement-1',false),item('feedback-4-handled',false),item('help',true),item('new',true)];
preserveDetails(root(old),root(fresh));
assert.deepEqual(fresh.map(x=>x.open),[true,false,false,true]);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  live=root([item('help',true)]);
  const first=refreshContent(),second=refreshContent();
  await tick();assert.equal(pending.length,1);
  const next=root([item('help',false)]);
  pending.shift()({ok:true,text:async()=>next});
  await first;await tick();assert.equal(live,next);assert.equal(next.querySelectorAll()[0].open,true);assert.equal(pending.length,1);
  const final=root([item('help',false)]);
  pending.shift()({ok:true,text:async()=>final});await second;
  assert.equal(live,final);assert.equal(final.querySelectorAll()[0].open,true);
  const bad=refreshContent(),retry=refreshContent();
  await tick();pending.shift()({ok:false});
  await assert.rejects(bad);await tick();assert.equal(pending.length,1);
  const recovered=root([]);pending.shift()({ok:true,text:async()=>recovered});await retry;assert.equal(live,recovered);
  // The communications page has no account bulk form; refresh must not touch it.
  syncAccountSelection();
  // Model an account page with real selector-specific return values.
  const output={textContent:''},submit={disabled:true};
  master={checked:false,indeterminate:false,disabled:false};
  rows=[{checked:false},{checked:false}];
  bulk={elements:{group_id:{hidden:true,disabled:true},operation:{value:'disable'}},
    querySelector(selector){if(selector==='[data-account-selection-count]')return output;if(selector==='button[type="submit"]')return submit;return null;}};
  syncAccountSelection();assert.equal(submit.disabled,true);assert.equal(output.textContent,'已选 0 位');
  rows[0].checked=true;syncAccountSelection();
  assert.equal(submit.disabled,false);assert.equal(master.indeterminate,true);assert.equal(master.checked,false);
  assert.equal(output.textContent,'已选 1 位');
  rows[1].checked=true;bulk.elements.operation.value='move';syncAccountSelection();
  assert.equal(master.checked,true);assert.equal(master.indeterminate,false);
  assert.equal(bulk.elements.group_id.hidden,false);assert.equal(bulk.elements.group_id.disabled,false);
  rows=[];bulk.elements.operation.value='disable';syncAccountSelection();
  assert.equal(master.disabled,true);assert.equal(submit.disabled,true);
  assert.equal(bulk.elements.group_id.hidden,true);assert.equal(bulk.elements.group_id.disabled,true);
  updateStatus={textContent:''};updateButton={disabled:false,textContent:''};checkButton={disabled:false};
  const check=checkUpdate(),duplicate=checkUpdate();
  await duplicate;assert.equal(pending.length,1);assert.equal(checkButton.disabled,true);assert.equal(updateButton.disabled,true);assert.equal(updateButton.hidden,true);
  pending.shift()({ok:true,json:async()=>({ok:true,available:true,signature_verified:false,current:'0.5.78',latest:'0.5.79'})});
  await check;assert.equal(checkButton.disabled,false);assert.equal(updateButton.disabled,true);
  const retryCheck=checkUpdate();assert.equal(pending.length,1);
  pending.shift()({ok:true,json:async()=>({ok:true,available:true,signature_verified:true,current:'0.5.78',latest:'0.5.79'})});
  await retryCheck;assert.equal(checkButton.disabled,false);assert.equal(updateButton.disabled,false);assert.equal(updateButton.hidden,false);
  const badCheck=checkUpdate();pending.shift()({ok:false,json:async()=>({ok:false,error:'CI failure'})});
  await badCheck;assert.equal(checkButton.disabled,false);assert.equal(updateButton.disabled,true);
  // A late response must not authorize or overwrite a newly rendered page.
  const oldStatus=updateStatus,oldApply=updateButton;
  const staleCheck=checkUpdate();assert.equal(pending.length,1);
  const replace=refreshContent();await tick();assert.equal(pending.length,2);
  const replacement=root([]);
  pending.splice(1,1)[0]({ok:true,text:async()=>{
    updateStatus={textContent:''};updateButton={disabled:false,textContent:''};checkButton={disabled:false};
    return replacement;
  }});
  await replace;assert.equal(updateStatus.textContent,'请重新检查更新');assert.equal(updateButton.disabled,true);assert.equal(checkButton.disabled,true);assert.equal(updateButton.hidden,true);
  pending.shift()({ok:true,json:async()=>({ok:true,available:true,signature_verified:true,current:'0.5.79',latest:'0.5.80'})});
  await staleCheck;assert.equal(updateButton.disabled,true);assert.equal(oldApply.disabled,true);assert.equal(checkButton.disabled,false);
  assert.equal(updateStatus.textContent,'请重新检查更新');assert.match(oldStatus.textContent,/正在从国内镜像/);
  const freshCheck=checkUpdate();
  pending.shift()({ok:true,json:async()=>({ok:true,available:true,signature_verified:true,current:'0.5.79',latest:'0.5.80'})});
  await freshCheck;assert.equal(updateButton.disabled,false);
  // Poll without refreshing the whole page or replaying a cleanup request.
  const feedback={textContent:''},refreshButton={disabled:false,isConnected:true};
  const task=(state,run)=>({dataset:{githubTaskState:state,githubTaskRun:String(run)},querySelector(sel){return sel==='[data-github-poll-feedback]'?feedback:refreshButton;},querySelectorAll(){return [];},replaceWith(next){githubTask=next;}});
  githubTask=task('pending',0);
  scheduleGithubPoll();scheduleGithubPoll();
  assert.equal(timers.size,1);assert.equal([...timers.values()][0].ms,5000);
  const poll=pollGithubStatus();await pollGithubStatus();assert.equal(pending.length,1);assert.equal(timers.size,0);
  pending.shift()({ok:true,json:async()=>({ok:true,state:'pending',run:0})});
  await poll;assert.equal(timers.size,1);assert.equal(feedback.textContent,'自动刷新');
  const failed=pollGithubStatus();
  pending.shift()({ok:false,json:async()=>({ok:false,error:'CI network failure'})});
  await failed;assert.equal([...timers.values()][0].ms,15000);assert.equal(feedback.textContent,'刷新失败，自动重试');
  context.document.visibilityState='hidden';scheduleGithubPoll();assert.equal(timers.size,0);
  context.document.visibilityState='visible';scheduleGithubPoll();assert.equal(timers.size,1);
  const finished=pollGithubStatus(),ready=task('ready',123);
  pending.shift()({ok:true,json:async()=>({ok:true,state:'ready',run:123,html:ready})});
  // The production payload is a string; make the parser fixture resolve the
  // rendered HTML string to the next simulated task node.
  // (The simulated parser accepts an object in existing refresh tests.)
  await finished;
  assert.equal(githubTask.dataset.githubTaskState,'pending');
  stopGithubTimer();
  const terminal=pollGithubStatus();
  context.DOMParser=class{parseFromString(){return {querySelector:()=>ready};}};
  pending.shift()({ok:true,json:async()=>({ok:true,state:'ready',run:123,html:'<div></div>'})});
  await terminal;assert.equal(githubTask,ready);assert.equal(timers.size,0);
  githubTask=null;scheduleGithubPoll();assert.equal(timers.size,0);
  console.log('PASS: refresh, recovery, account selection, update isolation and GitHub polling');
})().catch(e=>{console.error(e);process.exitCode=1;});
