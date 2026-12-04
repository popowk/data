// Exercise the actual browser closure in a small DOM fixture, with no dependencies.
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const source=fs.readFileSync('assets/app.js','utf8');
const marker='  if ($(\'#update-status\')) checkUpdate();';
assert.ok(source.includes(marker));
const instrumented=source.replace(marker,'  globalThis.testHooks={preserveDetails,refreshContent,syncAccountSelection};');
const item=(key,open)=>({dataset:{refreshKey:key},open});
let live;
const root=items=>({isConnected:true,querySelectorAll:()=>items,replaceWith(next){assert.equal(this,live);this.isConnected=false;live=next;}});
const pending=[];
let bulk=null, rows=[], master=null;
const context={document:{addEventListener(){},querySelector(selector){if(selector==='#content')return live;if(selector==='#customer-bulk-form')return bulk;if(selector==='[data-account-select-all]')return master;return null;},querySelectorAll(selector){assert.equal(selector,'input[form="customer-bulk-form"][name="ids[]"]');return rows;}},location:{href:'index.php?view=communications'},fetch(){return new Promise(resolve=>pending.push(resolve));},DOMParser:class{parseFromString(body){return {querySelector:()=>body};}}};
vm.createContext(context);vm.runInContext(instrumented,context);
const {preserveDetails,refreshContent,syncAccountSelection}=context.testHooks;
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
  console.log('PASS: keyed disclosure state, serialized refresh, recovery and account selection');
})().catch(e=>{console.error(e);process.exitCode=1;});
