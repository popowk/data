const assert=require('node:assert/strict');
const {chromium}=require('playwright-core');
const {execFileSync,spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const root=path.resolve(__dirname,'..');
const config=path.join(root,'storage/config.php');
const base='http://127.0.0.1:18771';
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function main(){
  assert.equal(process.env.CI,'true');
  assert.ok(!fs.existsSync(config));
  fs.writeFileSync(config,"<?php return ['db_host'=>'127.0.0.1','db_port'=>3306,'db_name'=>'phonehub_ci','db_user'=>'root','db_pass'=>'ci_password'];\n");
  // All fixtures use the CI database and a dedicated admin.
  execFileSync('php',['-r','require "app/core.php";sql("INSERT INTO phonehub_admins(username,password_hash,role,enabled) VALUES(?,?,?,1)",["ci_browser_owner",password_hash_safe("CI-browser-only-29!"),"global"]);'],{cwd:root,stdio:'ignore'});
  const server=spawn('php',['-S','127.0.0.1:18771','-t',root],{cwd:root,stdio:'ignore'});
  let browser;
  try{
    for(let i=0;i<100;i++){try{if((await fetch(base+'/api/phonehub.php?action=health')).ok)break;}catch{} await wait(100);}
    browser=await chromium.launch({executablePath:process.env.CHROME_BIN||'/usr/bin/google-chrome',headless:true,args:['--no-sandbox']});
    const page=await browser.newPage({viewport:{width:390,height:844}});
    page.on('pageerror',e=>{console.error('Browser JS error:',e.name);process.exitCode=1;});
    // Record only step labels, never input values, tokens or response bodies.
    async function noOverflow(label){
      const widths=await page.evaluate(()=>[document.documentElement.scrollWidth,document.documentElement.clientWidth]);
      assert.ok(widths[0]<=widths[1]+2,label+' document overflow '+widths.join('/'));
      console.log('PASS browser: '+label+' narrow viewport');
    }
    const goto=async view=>{await page.goto(base+'/index.php?view='+view);await page.locator('#content').waitFor();};
    const refreshed=async (action,click)=>{
      const resp=page.waitForResponse(r=>r.request().method()==='POST'&&r.url().endsWith('/index.php')&&(r.request().postData()||'').includes(action));
      const reload=page.waitForResponse(r=>r.request().method()==='GET'&&r.url().includes('index.php'));
      await click();const response=await resp;const j=await response.json();assert.ok(response.ok()&&j.ok,action+' failed');
      await reload;
      await page.waitForTimeout(100);return j;
    };
    await page.emulateMedia({colorScheme:'light'});
    await page.goto(base+'/index.php');
    const theme=page.getByRole('group',{name:'界面主题'});
    const chosenTheme=()=>theme.locator('button[aria-pressed="true"]').getAttribute('data-theme-choice');
    const chooseTheme=mode=>theme.locator('button[data-theme-choice="'+mode+'"]').click();
    const scheme=()=>page.evaluate(()=>getComputedStyle(document.documentElement).colorScheme);
    const surface=()=>page.evaluate(()=>getComputedStyle(document.documentElement).getPropertyValue('--surface').trim());
    assert.equal(await chosenTheme(),'auto');
    assert.equal(await scheme(),'light');const lightSurface=await surface();
    await page.emulateMedia({colorScheme:'dark'});
    assert.equal(await scheme(),'dark');assert.notEqual(await surface(),lightSurface);
    await chooseTheme('light');assert.equal(await scheme(),'light');
    await chooseTheme('dark');await page.emulateMedia({colorScheme:'light'});assert.equal(await scheme(),'dark');
    await page.reload();assert.equal(await chosenTheme(),'dark');assert.equal(await scheme(),'dark');
    await noOverflow('dark login');
    await page.getByLabel('管理员账号',{exact:true}).fill('ci_browser_owner');
    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(()=>document.activeElement.id),'login-password');
    await page.keyboard.type('CI-browser-only-29!');
    await page.keyboard.press('Enter');
    await page.locator('#content').waitFor();
    console.log('PASS browser: keyboard login');
    assert.equal(await chosenTheme(),'dark');assert.equal(await scheme(),'dark');
    await noOverflow('dark dashboard');
    await chooseTheme('auto');assert.equal(await scheme(),'light');
    await page.emulateMedia({colorScheme:'dark'});assert.equal(await scheme(),'dark');
    await page.emulateMedia({colorScheme:'light'});assert.equal(await scheme(),'light');
    const mainNav=page.getByRole('navigation',{name:'后台主导航'});
    const skip=page.getByRole('link',{name:'跳到主内容',exact:true});
    assert.equal(await skip.getAttribute('href'),'#content');
    await skip.focus();await page.keyboard.press('Enter');
    assert.equal(await page.locator('#content').evaluate(el=>document.activeElement===el),true);
    assert.equal(await mainNav.locator('[aria-current="page"]').count(),1);
    assert.equal(await mainNav.getByRole('link',{name:'历史操作包',exact:true}).count(),0);
    assert.equal(await page.locator('.admin-context').innerText().then(s=>s.includes('全局管理员')),true);
    for(const [view,route] of [['performance','update'],['audit','update'],['account_history','accounts']]){
      await goto(view);
      assert.equal(await mainNav.locator('[aria-current="location"]').getAttribute('href'),'?view='+route);
      await noOverflow(view+' navigation');
      assert.ok(await mainNav.evaluate(nav=>{
        const active=nav.querySelector('[aria-current]');
        const bounds=nav.getBoundingClientRect(),item=active.getBoundingClientRect();
        return item.left>=bounds.left-1&&item.right<=bounds.right+1;
      }),view+' active navigation item must be visible');
    }
    await goto('cloud_features');
    const capability=page.locator('form[data-ajax="cloud_features_save"]');
    assert.equal(await capability.locator('.settings-switch').count(),4);
    for(const name of ['mcp_enabled','skill_enabled','mcp_codex_enabled','mcp_harness_enabled']){
      assert.equal(await capability.locator('input[name="'+name+'"]').count(),1);
    }
    assert.equal(await capability.getByRole('button',{name:'保存能力设置'}).count(),1);
    await noOverflow('unified capability settings');
    await goto('plans');
    const planTable=page.locator('#plan-list table');
    assert.equal(await planTable.locator('thead th').count(),7);
    assert.ok(await planTable.locator('tbody td.table-number').count()>0);
    await noOverflow('compact plan table');
    const registration=page.locator('#client-registration');
    assert.equal(await registration.evaluate(el=>el.open),false);
    await registration.locator(':scope > summary').focus();await page.keyboard.press('Enter');
    assert.equal(await registration.evaluate(el=>el.open),true);
    assert.equal(await registration.locator('form[data-ajax="registration_save"]').count(),1);
    assert.equal(await registration.locator('.form-section-heading').count(),2);
    assert.equal(await page.locator('#plan-editor').getByLabel('套餐名称').count(),1);
    assert.equal(await registration.locator('.entitlement-options input[name="entitlements[]"]').count(),6);
    assert.equal(await registration.locator('.entitlement-options input:disabled').count(),0);
    await noOverflow('registration settings');
    await goto('groups');
    assert.equal(await mainNav.locator('[aria-current="page"]').getAttribute('href'),'?view=groups');await noOverflow('groups');
    const groupForm=page.locator('form[data-ajax="group_create"]');
    await groupForm.getByLabel('新建分组名称').fill('CI Browser Group');
    await refreshed('group_create',()=>groupForm.getByRole('button',{name:'创建分组'}).click());
    await page.getByText('CI Browser Group',{exact:true}).waitFor();
    const batchForm=page.locator('#group-bulk-form');
    const targetGroup=batchForm.getByLabel('目标客户分组');
    const groupOption=targetGroup.locator('option').filter({hasText:'CI Browser Group'});
    await targetGroup.selectOption(await groupOption.getAttribute('value'));
    assert.match(await batchForm.locator('#bulk-member-count').innerText(),/位客户将受到影响/);
    for(const [flag,field] of [['apply_device_limit','device_limit'],['apply_mobile_limit','mobile_limit'],['apply_enabled','enabled'],['apply_license_until','license_until']]){
      const toggle=batchForm.locator('[name="'+flag+'"]');
      const input=batchForm.locator('[name="'+field+'"]');
      assert.equal(await input.isDisabled(),true);
      await toggle.focus();await page.keyboard.press('Space');
      assert.equal(await input.isEnabled(),true);
      assert.ok(await batchForm.evaluate((form,name)=>new FormData(form).has(name),field));
      await page.keyboard.press('Space');
      assert.equal(await input.isDisabled(),true);
      assert.equal(await batchForm.evaluate((form,name)=>new FormData(form).has(name),field),false);
    }
    assert.equal(await batchForm.locator('.entitlement-options input:disabled').count(),6);
    const permissionsToggle=batchForm.locator('[name="apply_entitlements"]');
    await permissionsToggle.check();
    assert.ok(await batchForm.evaluate(form=>new FormData(form).getAll('entitlements[]').includes('douyin')));
    await permissionsToggle.uncheck();
    assert.equal(await batchForm.evaluate(form=>new FormData(form).has('entitlements[]')),false);
    assert.equal(await batchForm.getByRole('button',{name:'预览批量修改'}).count(),1);
    await noOverflow('compact group bulk form');
    await goto('accounts');await noOverflow('accounts list');
    assert.equal(await page.locator('#account-editor .form-section-heading').count(),2);
    assert.equal(await page.locator('#customer-list .table-timezone').innerText(),'北京时间');
    assert.equal(await page.locator('#customer-list').getByRole('columnheader',{name:'最后活跃（北京时间）'}).innerText(),'最后活跃');
    const filters=page.locator('form.account-filter-form');
    const extra=filters.locator('details');
    assert.equal(await extra.evaluate(el=>el.open),false);
    await extra.locator('summary').focus();await page.keyboard.press('Enter');
    assert.equal(await extra.evaluate(el=>el.open),true);
    await filters.getByLabel('到期情况').selectOption('permanent');
    await filters.getByRole('button',{name:'查询'}).click();
    await page.waitForURL(/expiry=permanent/);
    assert.equal(await extra.evaluate(el=>el.open),true);
    assert.equal(await filters.getByLabel('到期情况').inputValue(),'permanent');
    await filters.getByRole('link',{name:'重置'}).click();
    await page.waitForURL(/view=accounts$/);
    assert.equal(await extra.evaluate(el=>el.open),false);
    await page.locator('[data-action="new-account"]').click();
    const accountForm=page.locator('form[data-ajax="account_save"]');
    await accountForm.locator('[name="opening_plan"]').selectOption('custom');
    await accountForm.getByLabel('客户账号',{exact:true}).fill('ci_browser_customer');
    await accountForm.locator('[name="group_id"]').selectOption({label:'CI Browser Group'});
    await noOverflow('account editor');
    // Leave password blank to exercise the one-time credential dialog.
    const saved=await refreshed('account_save',()=>accountForm.getByRole('button',{name:'保存授权'}).click());
    const modal=page.getByRole('dialog',{name:'随机密码（仅显示一次）'});
    await modal.waitFor();
    const close=modal.getByRole('button',{name:'已保存，关闭'});
    const copy=modal.getByRole('button',{name:'复制密码'});
    await close.focus();await page.keyboard.press('Tab');assert.equal(await copy.evaluate(el=>document.activeElement===el),true);
    await page.keyboard.press('Tab');assert.equal(await close.evaluate(el=>document.activeElement===el),true);
    await page.keyboard.press('Escape');assert.equal(await modal.isVisible(),true);
    await page.keyboard.press('Enter');await modal.waitFor({state:'detached'});
    const password=saved.password;
    assert.equal(typeof password,'string');
    await page.goto(base+'/index.php?view=accounts&q=ci_browser_customer');
    const row=page.locator('tr').filter({hasText:'ci_browser_customer'}).first();
    await row.locator('summary').focus();await page.keyboard.press('Enter');
    assert.equal(await row.locator('details').evaluate(el=>el.open),true);
    const bulk=page.locator('#customer-bulk-form');
    const execute=bulk.getByRole('button',{name:'执行',exact:true});
    assert.equal(await execute.isDisabled(),true);
    assert.equal(await bulk.locator('[name="group_id"]').isVisible(),false);
    await bulk.getByLabel('批量操作').selectOption('move');
    assert.equal(await bulk.getByLabel('目标分组').isVisible(),true);
    await bulk.getByLabel('批量操作').selectOption('disable');
    assert.equal(await bulk.locator('[name="group_id"]').isDisabled(),true);
    await row.locator('input[type=checkbox]').check();
    assert.equal(await execute.isEnabled(),true);
    assert.equal(await bulk.locator('output').innerText(),'已选 1 位');
    assert.equal(await row.evaluate(el=>getComputedStyle(el).backgroundColor),await row.evaluate(el=>{const probe=document.createElement('span');probe.style.backgroundColor='var(--selected)';el.append(probe);const color=getComputedStyle(probe).backgroundColor;probe.remove();return color;}));
    assert.equal(await row.locator('td.actions').evaluate(el=>getComputedStyle(el).display),'table-cell');
    assert.equal(await page.locator('[data-account-select-all]').isChecked(),true);
    await page.locator('[data-account-select-all]').uncheck();
    assert.equal(await execute.isDisabled(),true);
    await row.locator('input[type=checkbox]').check();
    page.once('dialog',d=>d.dismiss());
    await bulk.getByRole('button',{name:'执行',exact:true}).click();
    await page.waitForTimeout(100);
    assert.match(await row.innerText(),/启用/);
    const searchField=filters.locator('[name="q"]');
    await searchField.fill('ci_draft_search');
    assert.equal(await filters.locator('[data-filter-draft]').isVisible(),true);
    const tableViewport=page.locator('#customer-list .table-scroll');
    const savedLeft=await tableViewport.evaluate(el=>{el.scrollLeft=100;return el.scrollLeft;});
    page.once('dialog',d=>d.accept());
    await refreshed('account_bulk',()=>bulk.getByRole('button',{name:'执行',exact:true}).click());
    await page.locator('tr').filter({hasText:'ci_browser_customer'}).getByText('停用',{exact:true}).waitFor();
    assert.equal(await searchField.inputValue(),'ci_draft_search');
    assert.equal(await filters.locator('[data-filter-draft]').isVisible(),true);
    assert.ok(Math.abs(await tableViewport.evaluate(el=>el.scrollLeft)-savedLeft)<=2);
    await searchField.fill('ci_browser_customer');
    assert.equal(await filters.locator('[data-filter-draft]').isVisible(),false);
    const currentRow=page.locator('tr').filter({hasText:'ci_browser_customer'});
    await currentRow.locator('input[type=checkbox]').check();
    await bulk.locator('[name="operation"]').selectOption('enable');
    page.once('dialog',d=>d.accept());
    await refreshed('account_bulk',()=>bulk.getByRole('button',{name:'执行',exact:true}).click());
    const selectionRow=page.locator('tr').filter({hasText:'ci_browser_customer'});
    await selectionRow.locator('input[type=checkbox]').check();
    await bulk.getByLabel('批量操作').selectOption('delete');
    const remove=bulk.getByRole('button',{name:'删除所选',exact:true});
    assert.ok(await remove.isEnabled());
    assert.ok(await remove.evaluate(el=>el.classList.contains('danger-action')));
    await remove.click();
    const removal=page.locator('dialog.confirm-dialog');
    await removal.waitFor();
    assert.equal(await removal.locator('button[type=submit]').isDisabled(),true);
    await removal.getByRole('textbox').fill('incorrect');
    assert.equal(await removal.locator('button[type=submit]').isDisabled(),true);
    await page.keyboard.press('Escape');
    await removal.waitFor({state:'detached'});
    assert.equal(await selectionRow.count(),1);
    await bulk.getByLabel('批量操作').selectOption('enable');
    await goto('communications');await noOverflow('announcement list');
    const create=page.locator('details[data-refresh-key="new-announcement"]');
    await create.locator('summary').focus();await page.keyboard.press('Enter');
    const announcement=create.locator('form[data-ajax="announcement_save"]');
    await announcement.locator('[name="title"]').fill('CI browser notice');
    await announcement.locator('[name="content"]').fill('CI-only content');
    await announcement.locator('[name="enabled"]').check();
    await refreshed('announcement_save',()=>announcement.getByRole('button',{name:'保存公告'}).click());
    await page.getByText(/CI browser notice/).first().waitFor();
    const device='1a'.repeat(32);
    const login=await fetch(base+'/api/phonehub.php?action=login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'ci_browser_customer',password,device_id:device})});
    const auth=await login.json();assert.ok(login.ok&&auth.ok,'fixture client login');
    const feedback=await fetch(base+'/api/phonehub.php?action=feedback_submit',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+auth.token},body:JSON.stringify({device_id:device,content:'CI browser feedback'})});
    assert.equal(feedback.status,201);
    await page.goto(base+'/index.php?view=communications&tab=feedback&q=CI%20browser%20feedback');await noOverflow('feedback');
    const feedbackRow=page.locator('details').filter({hasText:'CI browser feedback'}).first();
    assert.equal(await feedbackRow.locator('summary .pill').innerText(),'待处理');
    assert.equal(await feedbackRow.locator('.feedback-content').innerText(),'CI browser feedback');
    await feedbackRow.locator('[name="handled_note"]').fill('CI reviewed');
    await refreshed('feedback_handle',()=>feedbackRow.locator('form[data-ajax="feedback_handle"] button[type="submit"]').click());
    await goto('cloud_features');await noOverflow('client capabilities');
    const capabilityForm=page.locator('form[data-ajax="cloud_features_save"]');
    for(const name of ['MCP 连接能力','Skill 技能能力']){
      const control=capabilityForm.getByRole('checkbox',{name,exact:true});
      const initial=await control.isChecked();
      await control.focus();await page.keyboard.press('Space');assert.equal(await control.isChecked(),!initial);
      await page.keyboard.press('Space');assert.equal(await control.isChecked(),initial);
    }
    assert.equal(await capabilityForm.getByRole('button',{name:'保存能力设置'}).count(),1);
    await page.goto(base+'/index.php?view=devices&device_tab=computers&device_q=ci_browser_customer');
    const revoke=page.locator('[data-action="revoke-session"]').first();
    assert.equal(await revoke.innerText(),'踢下线');
    assert.equal(await revoke.getAttribute('aria-label'),'撤销该电脑全部会话');
    assert.ok(await revoke.evaluate(el=>el.getBoundingClientRect().height>=36));
    await noOverflow('compact computer device actions');
    await page.goto(base+'/index.php?view=devices&device_tab=mobiles&device_q=ci_browser_customer');
    await noOverflow('mobile devices');
    const mobileBinding=page.locator('details[data-refresh-key="mobile-bind"]');
    assert.equal(await mobileBinding.evaluate(el=>el.open),false);
    await mobileBinding.locator(':scope > summary').focus();await page.keyboard.press('Enter');
    const customerSearch=mobileBinding.locator('form[method="get"]');
    await customerSearch.getByLabel('先查找客户').fill('ci_browser_customer');
    await customerSearch.getByRole('button',{name:'查找客户'}).click();
    await page.waitForURL(/mobile_customer_q=ci_browser_customer/);
    assert.equal(await mobileBinding.evaluate(el=>el.open),true);
    assert.equal(await page.locator('#device-search').inputValue(),'ci_browser_customer');
    assert.ok(await mobileBinding.getByLabel('客户账号',{exact:true}).locator('option').count()>1);
    await page.locator('#device-search').fill('ci_browser');
    await page.locator('form.device-search-form').first().getByRole('button',{name:'搜索',exact:true}).click();
    await page.waitForURL(url=>url.searchParams.get('device_q')==='ci_browser' && url.searchParams.get('mobile_customer_q')==='ci_browser_customer');
    assert.equal(await customerSearch.getByLabel('先查找客户').inputValue(),'ci_browser_customer');
    await noOverflow('expanded mobile binding');
    await goto('releases');await noOverflow('release and downloads');
    assert.equal(await page.locator('[data-refresh-key="github-maintenance"]').count(),0);
    const publicKey=page.locator('[data-refresh-key="release-public-key"]');
    assert.equal(await publicKey.evaluate(el=>el.open),false);
    await publicKey.locator(':scope > summary').focus();await page.keyboard.press('Enter');
    assert.equal(await publicKey.evaluate(el=>el.open),true);
    await noOverflow('expanded signing key');
    await publicKey.locator(':scope > summary').click();
    for(const name of ['发布令牌状态','发布任务状态']){
      const nav=page.getByRole('navigation',{name});
      assert.equal(await nav.locator('[aria-current="page"]').count(),1);
    }
    for(const [key,action] of [['release-publish','release_publish'],['package-publish','package_publish']]){
      const panel=page.locator('details[data-refresh-key="'+key+'"]');
      const form=panel.locator('form[data-ajax="'+action+'"]');
      assert.equal(await panel.evaluate(el=>el.open),false);
      assert.equal(await form.isVisible(),false);
      await panel.locator(':scope > summary').focus();await page.keyboard.press('Enter');
      assert.equal(await form.isVisible(),true);
      assert.equal(await form.locator('button[data-confirm-submit]').count(),1);
      await noOverflow(action);
      await panel.locator(':scope > summary').click();
    }
    const downloads=page.locator('#download-settings');
    assert.equal(await downloads.evaluate(el=>el.open),false);
    await downloads.locator(':scope > summary').focus();
    await page.keyboard.press('Enter');
    assert.equal(await downloads.evaluate(el=>el.open),true);
    await noOverflow('expanded download settings');
    assert.equal(await page.getByRole('navigation',{name:'版本页面导航'}).getByRole('link').count(),3);
    for(const action of ['scrcpy_url_save','main_program_url_save']){
      const form=downloads.locator('form[data-ajax="'+action+'"]');
      assert.equal(await form.locator('input[type="url"][name="download_url"]').count(),1);
      assert.equal(await form.locator('button[data-confirm-submit]').count(),1);
    }
    assert.equal(await downloads.locator('details[data-refresh-key="download-api-help"] a').count(),2);
    // Update page itself is real; do not issue an install or probe production in browser test.
    let updateRequests=0, heldCheck=null;
    await page.route('**/index.php',async route=>{
      if(route.request().method()==='POST'&&(route.request().postData()||'').includes('update_check')){
        updateRequests++;heldCheck=route;return;
      }
      return route.continue();
    });
    await goto('update');await noOverflow('maintenance');
    assert.equal(updateRequests,0,'Entering maintenance must not contact update mirror');
    assert.equal(await page.getByRole('navigation',{name:'系统维护导航'}).getByRole('link',{name:'接口性能'}).count(),1);
    assert.equal(await page.locator('#update-status').innerText(),'尚未检查');
    await page.locator('[data-action="check-update"]').click();
    await page.waitForFunction(()=>document.querySelector('[data-action="check-update"]').disabled);
    for(let i=0;i<30&&!heldCheck;i++)await wait(50);
    assert.equal(updateRequests,1);
    assert.equal(await page.locator('#update-status').innerText(),'正在从国内镜像获取版本信息…');
    assert.equal(await page.locator('[data-action="check-update"]').getAttribute('aria-busy'),'true');
    await mainNav.locator('a[href="?view=accounts"]').click();
    await page.waitForURL('**/index.php?view=accounts');
    await page.locator('#content').waitFor();
    if(heldCheck)await heldCheck.abort().catch(()=>{});
    await goto('update');
    assert.equal(updateRequests,1,'Returning to maintenance must not restart a check');
    assert.equal(await page.locator('[data-action="check-update"]').getAttribute('aria-busy'),null);
    const region=page.locator('.table-scroll[tabindex="0"]').first();
    if(await region.count()){await region.focus();assert.equal(await region.evaluate(el=>document.activeElement===el),true);}
    await chooseTheme('dark');
    for(const view of ['accounts','groups','devices','plans','client_logs','releases','cloud_features','communications']){
      await goto(view);assert.equal(await chosenTheme(),'dark');assert.equal(await scheme(),'dark');
      await noOverflow('dark '+view);
      assert.equal(await page.locator('.card').first().evaluate(el=>getComputedStyle(el).backgroundColor), 'rgb(25, 35, 50)');
    }
    await page.setViewportSize({width:1280,height:900});
    await goto('accounts');await noOverflow('desktop dark');
    const controlSizes=await page.evaluate(()=>{
      const root=getComputedStyle(document.documentElement);
      const height=parseFloat(root.getPropertyValue('--control-height'));
      const select=document.querySelector('.account-filter-form select');
      const input=document.querySelector('.account-filter-form input:not([type=hidden])');
      const button=document.querySelector('.account-filter-form button');
      const card=document.querySelector('#content .card');
      return {height,select:select.getBoundingClientRect().height,input:input.getBoundingClientRect().height,button:button.getBoundingClientRect().height,padding:parseFloat(getComputedStyle(card).paddingLeft)};
    });
    assert.equal(controlSizes.height,34);
    for(const key of ['select','input','button'])assert.ok(Math.abs(controlSizes[key]-controlSizes.height)<=1,key+' height '+controlSizes[key]);
    assert.equal(controlSizes.padding,12);
    const primaryFilterAlignment=await page.locator('.account-filter-form').evaluate(form=>{
      const fields=[...form.querySelectorAll(':scope > .field')];
      const button=form.querySelector('.account-filter-actions button');
      return fields.every(field=>Math.abs(field.getBoundingClientRect().bottom-button.getBoundingClientRect().bottom)<=2);
    });
    assert.ok(primaryFilterAlignment,'desktop filters and query button must share one row');
    await chooseTheme('light');assert.equal(await scheme(),'light');
    await noOverflow('desktop light');
    // Render production maintenance markup with inert fixtures: no GitHub
    // credential, dispatch, network request or actual deletion is involved.
    const fixture=await browser.newPage({viewport:{width:390,height:844}});
    try{
      const phpFixture='require "app/core.php";require "app/release_admin.php";$report=["versions"=>["0.17.70","0.17.69","0.17.68","0.17.67"],"digest"=>str_repeat("a",64),"bytes"=>1048576,"tag_count"=>0,"release_count"=>0,"candidates"=>[["tag"=>"phonehub-components","name"=>"runtime-".str_repeat("b",64).".zip","size"=>1048576]]];gh_maint_render(true,["state"=>"ready","mode"=>"preview","report"=>$report]);';
      const expandedFixture=phpFixture.replace('gh_maint_render(true,', '$report["diagnostics"]=["publish_total"=>28,"publish_current"=>2,"publish_archive_candidates"=>20,"dev_total"=>3,"component_total"=>19,"bootstrap_total"=>3];for($i=0;$i<30;$i++)$report["candidates"][]=["tag"=>"phonehub-publish-0.16.".$i,"name"=>"Git branch","size"=>0];$report["branch_count"]=30;gh_maint_render(true,');
      const markup=execFileSync('php',['-r',expandedFixture],{cwd:root,encoding:'utf8'});
      const css=fs.readFileSync(path.join(root,'assets/app.css'),'utf8');
      await fixture.setContent('<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><style>'+css+'</style></head><body><main class="content">'+markup+'</main></body></html>');
      const panel=fixture.locator('[data-refresh-key="github-maintenance"]');
      assert.equal(await panel.locator('.maintenance-metrics dd').count(),5);
      assert.equal(await panel.locator('[data-action="github-cleanup-apply"]').count(),1);
      assert.equal(await panel.locator('#github-token').isVisible(),false);
      const detail=panel.locator('[data-refresh-key="github-cleanup-files"]');
      await detail.locator(':scope > summary').focus();await fixture.keyboard.press('Enter');
      assert.equal(await detail.evaluate(el=>el.open),true);
      const table=detail.locator('.maintenance-table');
      assert.ok(await table.evaluate(el=>el.scrollHeight>el.clientHeight));
      assert.equal(await table.locator('thead th').first().evaluate(el=>getComputedStyle(el).position),'sticky');
      const diagnostics=panel.locator('[data-refresh-key="github-cleanup-diagnostics"]');
      assert.equal(await diagnostics.evaluate(el=>el.open),false);
      await diagnostics.locator('summary').click();
      assert.equal(await diagnostics.locator('.maintenance-diagnostic-group').count(),4);
      assert.equal(await panel.locator('.maintenance-metrics').count(),1);
      for(const colorScheme of ['light','dark']){
        await fixture.emulateMedia({colorScheme});
        const widths=await fixture.evaluate(()=>[document.documentElement.scrollWidth,document.documentElement.clientWidth]);
        assert.ok(widths[0]<=widths[1]+2,'maintenance fixture '+colorScheme+' overflow');
      }
      console.log('PASS browser: compact GitHub maintenance, authorization disclosure and theme layout');
    }finally{await fixture.close();}
    console.log('PASS browser: account creation, secret keyboard focus, cancellation, batch enable/disable, announcements, feedback, release/maintenance navigation');
  }finally{if(browser)await browser.close();server.kill();fs.unlinkSync(config);}
}
main().catch(e=>{console.error('Browser smoke failed:',e.message);process.exitCode=1;});
