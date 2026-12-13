(() => {
  const $ = (selector, root=document) => root.querySelector(selector);
  // Only persist a presentation preference; storage access can be blocked.
  const themeKey='phonehub.theme';
  function normalizeTheme(value){return ['light','dark'].includes(value)?value:'auto';}
  function applyTheme(value){
    const mode=normalizeTheme(value);
    if(!document.documentElement)return;
    if(mode==='auto')document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme',mode);
    document.querySelectorAll('button[data-theme-choice]').forEach(button=>{
      button.setAttribute('aria-pressed',String(button.dataset.themeChoice===mode));
    });
  }
  if(document.documentElement){
    let preference='auto';
    try{preference=localStorage.getItem(themeKey);}catch{}
    applyTheme(preference);
    document.addEventListener('click',event=>{
      const choice=event.target.closest('button[data-theme-choice]');
      if(!choice)return;
      const mode=normalizeTheme(choice.dataset.themeChoice);
      applyTheme(mode);
      try{localStorage.setItem(themeKey,mode);}catch{}
    });
    window.addEventListener('storage',event=>{
      if(event.key===themeKey || event.key===null)applyTheme(event.key===null?'auto':event.newValue);
    });
  }
  const token = () => $('meta[name="csrf"]')?.content || '';
  let updateAvailable = false;
  let updateCheckRunning=false;
  const submittingForms=new WeakSet();
  // Selection lives in this page only; no customer identity in browser storage.
  const selectedAccounts=new Map();
  const accountSelectionLimit=100;
  let accountPageLoading=false,accountPagingUsed=false;
  function setActionBusy(button,busy){
    if(!button)return;
    button.disabled=busy;
    if(busy)button.setAttribute?.('aria-busy','true');
    else button.removeAttribute?.('aria-busy');
  }
  // One accessible confirmation for destructive customer operations. The server
  // still validates the exact typed phrase and locked customer identities.
  let confirmationOpen=false;
  function confirmCustomerRemoval({names,expected}){
    if(confirmationOpen)return Promise.resolve(null);
    const dialog=document.createElement('dialog');
    const titleText='永久删除 '+names.length+' 位客户';
    const description='客户将无法登录，电脑会话及手机绑定将被清理。历史记录和黑名单保留。此操作不可撤销。';
    if(typeof dialog.showModal!=='function'){
      const typed=prompt(titleText+'\n'+names.join('、')+'\n'+description+'\n请输入「'+expected+'」确认：','');
      return Promise.resolve(typed===expected?typed:null);
    }
    confirmationOpen=true;
    return new Promise(resolve=>{
      dialog.className='confirm-dialog';
      dialog.setAttribute('aria-labelledby','customer-removal-title');
      dialog.setAttribute('aria-describedby','customer-removal-description');
      const title=document.createElement('h2');title.id='customer-removal-title';title.textContent=titleText;
      const note=document.createElement('p');note.id='customer-removal-description';note.textContent=description;
      const list=document.createElement('ul');list.className='confirm-customer-list';list.setAttribute('aria-label','待删除客户');
      names.forEach(name=>{const li=document.createElement('li');li.textContent=name;list.append(li);});
      const form=document.createElement('form');form.method='dialog';
      const field=document.createElement('div');field.className='field';
      const label=document.createElement('label');label.htmlFor='customer-removal-confirmation';label.textContent='输入「'+expected+'」确认';
      const input=document.createElement('input');input.id='customer-removal-confirmation';input.type='text';input.autocomplete='off';input.spellcheck=false;input.maxLength=64;
      const actions=document.createElement('div');actions.className='editor-actions';
      const cancel=document.createElement('button');cancel.type='button';cancel.className='btn';cancel.textContent='取消';cancel.autofocus=true;
      const remove=document.createElement('button');remove.type='submit';remove.className='btn danger-confirm';remove.textContent='永久删除';remove.disabled=true;
      let result=null;
      input.addEventListener('input',()=>{remove.disabled=input.value!==expected;});
      cancel.addEventListener('click',()=>dialog.close());
      form.addEventListener('submit',event=>{event.preventDefault();if(input.value===expected){result=input.value;dialog.close();}});
      dialog.addEventListener('close',()=>{dialog.remove();confirmationOpen=false;resolve(result);},{once:true});
      field.append(label,input);actions.append(cancel,remove);form.append(field,actions);dialog.append(title,note,list,form);
      document.body.append(dialog);
      try{dialog.showModal();cancel.focus();}
      catch(error){dialog.remove();confirmationOpen=false;resolve(null);}
    });
  }
  function showSecret({titleText,description,value,copyLabel,closeLabel,copiedMessage,copyError}) {
    const previousFocus=document.activeElement;
    const overlay=document.createElement('div');overlay.className='secret-overlay';
    const dialog=document.createElement('dialog');dialog.className='secret-dialog';
    dialog.setAttribute('role','dialog');dialog.setAttribute('aria-modal','true');
    const title=document.createElement('h2');title.textContent=titleText;
    title.id='secret-dialog-title';dialog.setAttribute('aria-labelledby',title.id);
    const note=document.createElement('p');note.id='secret-dialog-description';note.textContent=description;dialog.setAttribute('aria-describedby',note.id);
    const secret=document.createElement('code');secret.className='secret-value';secret.textContent=value;
    const actions=document.createElement('div');actions.className='secret-buttons';
    const copy=document.createElement('button');copy.type='button';copy.className='btn primary';copy.textContent=copyLabel;
    const close=document.createElement('button');close.type='button';close.className='btn';close.textContent=closeLabel;
    const feedback=document.createElement('p');feedback.className='secret-feedback';feedback.setAttribute('role','status');feedback.setAttribute('aria-live','polite');
    copy.addEventListener('click',async()=>{
      setActionBusy(copy,true);
      try{await navigator.clipboard.writeText(value);feedback.textContent=copiedMessage;feedback.classList.remove('error');}
      catch(error){feedback.textContent=copyError;feedback.classList.add('error');}
      finally{setActionBusy(copy,false);if(dialog.isConnected)copy.focus();}
    });
    const dismiss=()=>{
      if(dialog.open && typeof dialog.close==='function')dialog.close();
      overlay.remove();
      if(previousFocus?.isConnected)previousFocus.focus();
      else {const heading=document.querySelector('#content h1');if(heading){heading.tabIndex=-1;heading.focus();}}
    };
    close.addEventListener('click',dismiss);
    dialog.addEventListener('cancel',event=>event.preventDefault());
    dialog.addEventListener('keydown',event=>{
      if(event.key==='Tab'){
        // Keep keyboard focus within one-time credential dialog; never
        // dismiss by Escape because closing loses the only copy.
        event.preventDefault();
        (document.activeElement===close?copy:close).focus();
      }
    });
    actions.append(copy,close);dialog.append(title,note,secret,feedback,actions);overlay.append(dialog);document.body.append(overlay);
    // Native top-layer focus trapping when available; never allow Escape to
    // discard a one-time credential. Preserve the existing overlay fallback.
    try{if(typeof dialog.showModal==='function')dialog.showModal();else dialog.setAttribute('open','');}
    catch(error){dialog.setAttribute('open','');}
    close.focus();
  }
  function showPassword(username,password) {
    showSecret({titleText:'随机密码（仅显示一次）',
      description:'账号：'+username+'。请立即复制并安全交付，关闭后无法再次查看原密码。',
      value:password,copyLabel:'复制密码',closeLabel:'已保存，关闭',
      copiedMessage:'密码已复制',copyError:'复制失败，请手动选择密码复制'});
  }
  function showAutomationToken(value,expires) {
    showSecret({titleText:'发布令牌（仅显示一次）',
      description:'立即保存到 CI 安全密钥库；到期：'+(expires||'未知')+' UTC。不要发送到聊天、日志或 Git 仓库。',
      value,copyLabel:'复制令牌',closeLabel:'已安全保存，关闭',
      copiedMessage:'令牌已复制',copyError:'复制失败'});
  }
  function dismissToast(){
    const el=$('#toast');if(!el)return;
    clearTimeout(el._hide);
    const button=$('.toast-dismiss',el);
    if(button&&document.activeElement===button){
      const focus=el._returnFocus;
      if(focus?.isConnected&&!focus.disabled)focus.focus({preventScroll:true});
      else $('#content')?.focus({preventScroll:true});
    }
    el.classList.remove('show');
    if(button)button.hidden=true;
  }
  function toast(message, error=false) {
    const el = $('#toast');
    if (!el) { const hint=$('#message'); if (hint) {hint.textContent=message;hint.classList.toggle('alert',error);} return; }
    const text=$('#toast-message',el),button=$('.toast-dismiss',el);
    if(text){text.textContent=message;if(button)button.hidden=false;}
    else el.textContent=message;
    if(!el.contains(document.activeElement))el._returnFocus=document.activeElement;
    el.classList.toggle('error', error); el.classList.add('show');
    clearTimeout(el._hide);
    // Errors remain readable until dismissed or superseded by a new result.
    if(!error)el._hide=setTimeout(()=>{if(!el.contains(document.activeElement))dismissToast();},3800);
  }
  async function request(action, fields={}) {
    const body = fields instanceof FormData ? fields : new FormData();
    if (!(fields instanceof FormData)) Object.entries(fields).forEach(([k,v])=>body.append(k,v));
    body.set('action',action); body.set('csrf',token());
    let response;
    try{response=await fetch('index.php',{method:'POST',body,credentials:'same-origin',cache:'no-store',headers:{'X-Requested-With':'XMLHttpRequest'}});}
    catch(error){throw new Error('网络连接失败；请检查连接后重试。若刚提交修改，请先刷新核对结果。');}
    return decodeAdminResponse(response);
  }
  async function decodeAdminResponse(response){
    const payload=await response.json().catch(()=>null);
    if(!payload||typeof payload!=='object'||Array.isArray(payload)||typeof payload.ok!=='boolean')
      throw new Error('服务器返回格式异常；请刷新页面核对操作结果。');
    if(!response.ok||!payload.ok){
      const message=typeof payload.error==='string'&&payload.error.trim()?payload.error:'操作失败';
      throw new Error(message);
    }
    return payload;
  }
  // Shared simple mutation flow: preserve result notices and avoid resending
  // an operation when only the subsequent page refresh failed.
  async function performAdminMutation(trigger,operation,fields,fallback='操作成功'){
    setActionBusy(trigger,true);
    try{
      const result=await request(operation,fields);
      toast(result.message||fallback,!!result.file_cleanup_pending);
      await refreshAfterSuccess();
    }catch(error){toast(error.message,true);}
    finally{setActionBusy(trigger,false);}
  }
  // Preserve explicitly keyed disclosure state. A changed key uses the new server default.
  function preserveDetails(current,updated) {
    const states=new Map();
    current.querySelectorAll('details[data-refresh-key]').forEach(el=>{
      states.set(el.dataset.refreshKey,el.open);
    });
    updated.querySelectorAll('details[data-refresh-key]').forEach(el=>{
      if(states.has(el.dataset.refreshKey))el.open=states.get(el.dataset.refreshKey);
    });
  }
  // Restore keyboard focus only to stable action controls, never to credential
  // fields or a newly rendered input with a different customer identity.
  function refreshFocusTarget(current,updated,active){
    if(!active || !current.contains?.(active))return null;
    if(active.matches?.('summary')){
      const key=active.parentElement?.dataset.refreshKey;
      if(!key)return null;
      const matches=[...updated.querySelectorAll('details[data-refresh-key]')].filter(el=>el.dataset.refreshKey===key);
      return matches.length===1?matches[0].querySelector(':scope > summary'):null;
    }
    if(!active.matches?.('button[data-action]'))return null;
    const action=active.dataset.action,id=active.dataset.id||'',job=active.dataset.jobId||'';
    const matches=[...updated.querySelectorAll('button[data-action]')].filter(el=>
      el.dataset.action===action&&(el.dataset.id||'')===id&&(el.dataset.jobId||'')===job);
    return matches.length===1?matches[0]:null;
  }
  // Only the customer GET filter has draft preservation. Never copy POST
  // forms, credentials, selected customers, or server confirmation snapshots.
  const customerFilterNames=['q','group','status','expiry','usage','activity','plan'];
  function filterChanged(control){
    if(!control||control.disabled)return false;
    if(control.tagName==='INPUT'&&control.type==='text')return control.value!==control.defaultValue;
    if(control.tagName!=='SELECT'||control.multiple)return false;
    const initial=[...control.options].find(option=>option.defaultSelected)||control.options[0];
    return !!initial&&control.value!==initial.value;
  }
  function markFilterDraft(form){
    if(!form)return;
    const hint=form.querySelector('[data-filter-draft]');
    if(hint)hint.hidden=!customerFilterNames.some(name=>filterChanged(form.elements.namedItem(name)));
  }
  function preserveCustomerFilters(current,updated){
    const before=current.querySelector?.('form[data-preserve-customer-filters]');
    const after=updated.querySelector?.('form[data-preserve-customer-filters]');
    if(!before||!after||before.method!=='get'||after.method!=='get')return;
    for(const name of customerFilterNames){
      const old=before.elements.namedItem(name),next=after.elements.namedItem(name);
      if(!filterChanged(old)||!next||next.disabled||old.tagName!==next.tagName)continue;
      if(next.tagName==='INPUT'&&next.type==='text')next.value=old.value;
      else if(next.tagName==='SELECT'&&[...next.options].some(option=>option.value===old.value&&!option.disabled))next.value=old.value;
    }
    markFilterDraft(after);
  }
  // Restore horizontal positions only for explicitly keyed, unique tables.
  // New/ambiguous keys start at the default position; never copy selection.
  function tableScrollRestore(current,updated){
    const collect=root=>{
      const keyed=new Map();
      for(const el of root.querySelectorAll('[data-scroll-key]')){
        const key=el.dataset.scrollKey;
        if(!key)continue;
        keyed.set(key,keyed.has(key)?null:el);
      }
      return keyed;
    };
    const previous=collect(current),next=collect(updated),positions=[];
    for(const [key,el] of next){
      const old=previous.get(key);
      if(old&&el)positions.push([el,old.scrollLeft]);
    }
    return ()=>{for(const [el,left] of positions)el.scrollLeft=left;};
  }
  let refreshQueue=Promise.resolve(),queuedRefresh=null;
  function refreshContent() {
    // Coalesce only requests waiting to start; a mutation committed during
    // an in-flight GET still schedules a fresh, serialized read.
    if(queuedRefresh)return queuedRefresh;
    const refresh=refreshQueue.catch(()=>{}).then(async()=>{
      queuedRefresh=null;
      const root=$('#content');
      if(!root)throw new Error('页面内容不存在');
      const response=await fetch(location.href,{credentials:'same-origin',cache:'no-store'});
      if(!response.ok)throw new Error('页面数据获取失败');
      const doc=new DOMParser().parseFromString(await response.text(),'text/html');
      const updated=$('#content',doc);
      if(!updated || !root.isConnected)throw new Error('页面会话可能已失效');
      preserveDetails(root,updated);
      preserveCustomerFilters(root,updated);
      const restoreScroll=tableScrollRestore(root,updated);
      const focusTarget=refreshFocusTarget(root,updated,document.activeElement);
      root.replaceWith(updated);
      selectedAccounts.clear();
      restoreScroll();
      // Refreshing maintenance replaces the verification controls. Never carry
      // the old page's approval into a new set of controls.
      updateAvailable=false;
      const updateStatus=$('#update-status');
      if(updateStatus){
        updateStatus.textContent='请重新检查更新';
        const apply=$('#apply-update'),check=$('[data-action="check-update"]');
        if(apply){apply.disabled=true;apply.hidden=true;}
        setActionBusy(check,updateCheckRunning);
      }
      syncAccountSelection();
      syncDeviceSelection();
      syncBulkJobControls();
      if(focusTarget && !focusTarget.disabled)focusTarget.focus({preventScroll:true});
      scheduleGithubPoll();
    });
    refreshQueue=refresh;
    queuedRefresh=refresh;
    return refresh;
  }
  async function refreshAfterSuccess() {
    try { await refreshContent(); }
    catch (error) { toast('操作已完成，但页面刷新失败，请手动刷新页面',true); }
  }
  // Poll only a pending GitHub task; never refresh unrelated forms or dispatch
  // another workflow automatically. A single in-flight status request is enough.
  let githubTimer=null,githubBusy=false,githubPageActive=true,githubDelay=5000,githubUnchanged=0;
  function githubTask(){return $('[data-github-task-state]');}
  function stopGithubTimer(){
    if(githubTimer!==null){clearTimeout(githubTimer);githubTimer=null;}
  }
  function scheduleGithubPoll(delay=githubDelay){
    stopGithubTimer();
    if(githubBusy||!githubPageActive||document.visibilityState==='hidden'||githubTask()?.dataset.githubTaskState!=='pending')return;
    githubTimer=setTimeout(()=>{githubTimer=null;void pollGithubStatus();},delay);
  }
  async function pollGithubStatus(){
    const task=githubTask();
    if(githubBusy||!githubPageActive||!task||task.dataset.githubTaskState!=='pending')return;
    stopGithubTimer();githubBusy=true;
    const trigger=$('[data-action="github-cleanup-status"]',task);
    const feedback=$('[data-github-poll-feedback]',task);
    if(trigger)setActionBusy(trigger,true);
    try{
      const result=await request('github_cleanup_status',{
        known_state:task.dataset.githubTaskState,known_run:task.dataset.githubTaskRun||'0'
      });
      if(!githubPageActive||githubTask()!==task)return;
      if(typeof result.state!=='string'||!Number.isSafeInteger(result.run)||result.run<0)
        throw new Error('任务状态格式异常');
      if(result.state!==task.dataset.githubTaskState||String(result.run)!==task.dataset.githubTaskRun){
        if(typeof result.html!=='string')throw new Error('任务面板未返回');
        const doc=new DOMParser().parseFromString(result.html,'text/html');
        const next=$('[data-github-task-state]',doc);
        if(!next||next.dataset.githubTaskState!==result.state||next.dataset.githubTaskRun!==String(result.run))
          throw new Error('任务面板状态不一致');
        preserveDetails(task,next);
        task.replaceWith(next);
        const summary=$('[data-github-summary-status]');
        const stateLabel=$('.maintenance-state .pill',next);
        if(summary&&stateLabel)summary.textContent=stateLabel.textContent;
        githubUnchanged=0;
        githubDelay=5000;
        const remove=$('[data-action="github-cleanup-remove"]');
        if(remove){remove.hidden=result.state==='pending';remove.disabled=remove.hidden;}
        const sweep=$('[data-action="history-cleanup-all"]');
        if(sweep?.dataset.includeGithub==='1'&&!historySweepRunning)setActionBusy(sweep,result.state==='pending');
      }else{
        githubUnchanged++;
        githubDelay=githubUnchanged>=6?15000:githubUnchanged>=3?10000:5000;
        if(feedback)feedback.textContent='自动刷新';
      }
    }catch(error){
      githubUnchanged=0;
      if(githubTask()===task&&feedback)feedback.textContent='刷新失败，自动重试';
      githubDelay=Math.min(30000,Math.max(15000,githubDelay*2));
    }finally{
      githubBusy=false;
      if(trigger&&trigger.isConnected)setActionBusy(trigger,false);
      scheduleGithubPoll();
    }
  }
  if(typeof window!=='undefined'){
    document.addEventListener('visibilitychange',()=>scheduleGithubPoll(document.visibilityState==='hidden'?githubDelay:0));
    window.addEventListener('pagehide',()=>{githubPageActive=false;stopGithubTimer();});
    window.addEventListener('pageshow',()=>{githubPageActive=true;scheduleGithubPoll();});
  }
  // Stateless browser runner: each request commits a bounded transaction.
  // Closing the tab simply pauses execution; the durable job remains resumable.
  let bulkJobRunning=false,bulkJobPauseRequested=false;
  function syncBulkJobControls(){
    const pause=$('[data-action="bulk-job-pause"]');
    if(pause){
      pause.hidden=!bulkJobRunning;
      pause.disabled=bulkJobPauseRequested;
      pause.textContent=bulkJobPauseRequested?'正在暂停…':'暂停执行';
    }
  }
  function requestBulkJobPause(){
    if(bulkJobRunning){bulkJobPauseRequested=true;syncBulkJobControls();}
  }
  async function continueBulkJob(jobId) {
    if(bulkJobRunning){toast('当前已有分批任务正在执行');return;}
    bulkJobRunning=true;
    bulkJobPauseRequested=false;
    syncBulkJobControls();
    try {
      for(let step=0;step<200;step++) {
        if(bulkJobPauseRequested)break;
        const result=await request('group_bulk_job_step',{job_id:String(jobId)});
        const status=$('#bulk-job-live');
        const completed=(result.processed||0)+(result.conflicts||0);
        if(status)status.textContent='任务 #'+jobId+'：'+completed+' / '+result.total+
          ' 人，实际变更 '+result.changed+' 人，冲突 '+result.conflicts+
          ' 人；撤销 '+result.revoked_sessions+' 条会话。';
        if(result.terminal) {
          toast(result.conflicts?'任务结束，'+result.conflicts+' 位客户存在授权冲突，需重新预览':
            result.status==='cancelled'?'任务已取消':'分批任务已全部完成');
          await refreshAfterSuccess();
          return;
        }
      }
      toast(bulkJobPauseRequested?'任务已暂停，已完成的批次保留，可点击继续执行':'单次执行已达安全步数上限，请点击继续执行');
      await refreshAfterSuccess();
    } finally {
      bulkJobRunning=false;bulkJobPauseRequested=false;syncBulkJobControls();
    }
  }
  document.addEventListener('change',async event=>{
    const fileInput=event.target;
    if(!fileInput.matches('form[data-ajax="package_publish"] input[name="file"]'))return;
    const form=fileInput.form,file=fileInput.files?.[0],hint=form.querySelector('[data-package-identity]');
    form.elements.package_id.value='';form.elements.version.value='';
    if(!file){if(hint)hint.textContent='选择文件后自动识别包 ID 和版本。';return;}
    if(file.size>12582912){if(hint)hint.textContent='文件超过 12 MiB。';return;}
    try {
      const data=JSON.parse(await file.text());
      if(fileInput.files?.[0]!==file || !form.isConnected)return;
      const id=typeof data.package_id==='string'&&/^[a-z0-9-]{1,32}$/.test(data.package_id)?data.package_id:'';
      const version=Number.isInteger(data.version)&&data.version>=1&&data.version<=2147483647?data.version:null;
      if(id)form.elements.package_id.value=id;
      if(version!==null)form.elements.version.value=String(version);
      if(hint)hint.textContent=id&&version!==null?'已识别 '+id+' v'+version:'旧格式或字段缺失，请补全包 ID 和版本；发布时服务器会校验。';
    } catch(error) {
      if(fileInput.files?.[0]===file&&form.isConnected&&hint)hint.textContent='JSON 无法读取，请检查文件。';
    }
  });
  document.addEventListener('submit',async event=>{
    const form=event.target.closest('form[data-ajax]');if (!form)return;
    event.preventDefault();
    if(submittingForms.has(form))return;
    const confirmMessage=form.dataset.confirmSubmit ||
      event.submitter?.dataset.confirmSubmit ||
      form.querySelector('[data-confirm-submit]')?.dataset.confirmSubmit;
    const action=form.dataset.ajax;
    if(action==='account_save' && Number(form.elements.id?.value)>0) {
      const chosen=form.elements.opening_plan?.value||'';
      if(chosen && chosen!==form.dataset.originalPlan &&
         !confirm('修改客户套餐将更新该客户的电脑和手机授权名额，可能导致超额设备立即不可用。确认继续？'))
        return;
    }
    if(action!=='group_bulk' && confirmMessage && !confirm(confirmMessage))return;
    const githubSave=action==='github_cleanup_save';
    if(githubSave&&githubBusy){toast('正在查询状态，请稍后保存');return;}
    if(githubSave){githubBusy=true;stopGithubTimer();}
    submittingForms.add(form);
    const submit=event.submitter || $('button[type="submit"],button:not([type])',form);
    form.setAttribute('aria-busy','true');
    setActionBusy(submit,true);
    try {
      const fields=new FormData(form);
      if(action==='account_bulk'){
        if(accountPageLoading)return;
        const selected=[...selectedAccounts];
        const ids=selected.map(([id])=>id);
        if(!ids.length){toast('请先选择客户',true);return;}
        fields.delete('ids[]');
        for(const [id,name] of selected){fields.append('ids[]',id);fields.set('confirm_names['+id+']',name);}
        const op=fields.get('operation');
        if(op==='delete'){
          const names=selected.map(([,name])=>name);
          const typed=await confirmCustomerRemoval({names,expected:'删除'});
          if(typed===null || !form.isConnected)return;
          if(selectedAccounts.size!==selected.length||selected.some(([id,name])=>selectedAccounts.get(id)!==name))throw new Error('客户选择已变更，请重新选择');
          fields.set('confirm_delete',typed);
        }else{
          const label=op==='move'?'移至 '+(form.elements.group_id.selectedOptions[0]?.textContent||'未分组'):op==='enable'?'启用':'停用并撤销会话';
          if(!confirm('确认对所选 '+ids.length+' 位客户执行：'+label+'？'))return;
        }
        fields.set('confirmed','1');
      }
      if(action==='device_bulk_revoke'){
        const selected=deviceSelectionRows().filter(el=>el.checked);
        if(!selected.length){toast('请先选择设备',true);return;}
        const op=fields.get('kind')==='computers'?'下线（撤销电脑会话）':'解绑手机';
        if(!confirm('确认对所选 '+selected.length+' 台设备执行'+op+'？'))return;
        fields.delete('ids[]');
        for(const el of selected){
          fields.append('ids[]',el.value);
          fields.set('proofs['+el.value+']',el.dataset.deviceProof);
        }
        fields.set('confirmed','1');
      }
      if(action==='release_cleanup_apply'){
        const preview=await request('release_cleanup_preview',fields);
        if(!Array.isArray(preview.items)||!Number.isInteger(preview.total)||typeof preview.snapshot!=='string')
          throw new Error('服务器未返回有效的旧版本预览');
        if(!preview.items.length){toast('没有可安全清理的旧版本'+(preview.protected?'；'+preview.protected+' 个核心版本受保护':''));return;}
        const families=new Map();
        preview.items.forEach(r=>{
          const key=r.family+'（保留可用 v'+r.replacement+'）';
          if(!families.has(key))families.set(key,[]);
          families.get(key).push('v'+r.version);
        });
        const details=Array.from(families,([k,v])=>k+'：'+v.join('、')).join('\n');
        if(!confirm('确认永久清理以下 '+preview.items.length+' 个旧版本？\n\n'+details+
          (preview.total>preview.items.length?'\n剩余 '+(preview.total-preview.items.length)+' 个可再次清理。':'')+
          (preview.protected?'\n另有 '+preview.protected+' 个核心版本因兼容性、文件完整性或引用受保护。':'')+
          '\n\n不删除下载历史、客户授权或服务器自身更新文件。此操作不可撤销。'))return;
        fields.set('snapshot',preview.snapshot);
      }
      if(action==='history_cleanup_apply'){
        const preview=await request('history_cleanup_preview',fields);
        if(!Number.isInteger(preview.eligible)) throw new Error('服务器未返回有效的清理预览');
        const confirmText='确认清理【'+preview.label+'】中早于 '+preview.days+
          ' 天的历史记录？共有 '+preview.eligible+' 条符合条件，本次最多删除 '+
          Math.min(500,preview.eligible)+' 条。此操作无法撤销；授权与设备数据不会删除。';
        if(!preview.eligible){toast('没有符合保留策略的旧记录');return;}
        if(!confirm(confirmText))return;
        fields.set('preview_at',String(preview.preview_at));
        fields.set('preview_count',String(preview.preview_count));
        fields.set('preview_token',preview.preview_token);
      }
      if(action==='group_bulk'){
        const preview=await request('group_bulk_preview',fields);
        if(!preview.snapshot || !Array.isArray(preview.fields) || !Number.isInteger(preview.members))
          throw new Error('服务器未返回有效的批量操作预览');
        const details=(Array.isArray(preview.field_changes)?preview.field_changes:[])
          .map(x=>x.field+'：'+x.count+' 人').join('；');
        const examples=(Array.isArray(preview.examples)?preview.examples:[]).slice(0,5)
          .map(x=>x.username+'：'+(x.changes||[])
            .map(change=>change.field+' '+change.before+' → '+change.after).join('、'))
          .join('\n');
        const message='服务器预览：分组 '+preview.members+' 人，实际变化 '+
          preview.changed+' 人。\n字段变化：'+(details||'无')+
          '\n预计撤销 '+(preview.revoke_users||0)+' 人、'+
          (preview.revoke_session_count||0)+' 条电脑会话。'+
          (examples?'\n示例（最多 5 人）：\n'+examples:'')+
          '\n\n再次确认后执行；原授权值变化会要求重新预览。';
        if(preview.changed===0){toast('所有客户均已是目标配置，无需修改');return;}
        if(!confirm(message))return;
        fields.set('preview_snapshot',preview.snapshot);
      }
      const result=await request(action,fields);
      if(action==='login'){location.href='index.php';return;}
      if(action==='group_bulk' && result.job_created) {
        toast(result.message||'分批任务已创建');
        await continueBulkJob(result.job_id);
        return;
      }
      if(action==='account_bulk')selectedAccounts.clear();
      toast(result.message || '保存成功',!!result.file_cleanup_pending);
      // Reveal one-time credentials before refreshing page content. If the refresh
      // fails after the server committed the password reset, the secret must not be lost.
      if (result.password) showPassword(result.username || '客户', result.password);
      if (result.token) showAutomationToken(result.token,result.expires_at);
      await refreshAfterSuccess();
    } catch(err){toast(err.message,true);}
    finally {
      submittingForms.delete(form);
      form.removeAttribute('aria-busy');
      setActionBusy(submit,false);
      if(githubSave){githubBusy=false;githubUnchanged=0;githubDelay=5000;scheduleGithubPoll();}
      if(action==='account_bulk')syncAccountSelection();
      if(action==='device_bulk_revoke')syncDeviceSelection();
    }
  });
  function openPlanEditor(data) {
    const panel=$('#plan-editor');
    if(!panel) return;
    const form=$('form',panel);
    form.reset();
    form.elements.id.value=data?.id||0;
    form.elements.name.value=data?.name||'';
    form.elements.device_limit.value=data?.device_limit??3;
    form.elements.mobile_limit.value=data?.mobile_limit??5;
    form.elements.sort_order.value=data?.sort_order??100;
    $('#plan-editor-title').textContent=data?'编辑套餐':'新增套餐';
    panel.hidden=false;
    panel.scrollIntoView({behavior:window.matchMedia?.('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
    form.elements.name.focus({preventScroll:true});
  }
  document.addEventListener('submit',event=>{
    const form=event.target.closest('form[data-backup-key-download]');
    if(!form)return;
    if(!confirm('即将生成备份密钥：私钥只会下载这一次，无法从服务器再次取回。请确认能保存到安全离线位置。')) {
      event.preventDefault();return;
    }
    const submit=$('button[type="submit"]',form);
    if(submit)submit.disabled=true;
  },true);
  function applyOpeningPlan(form,changed=false) {
    const picker=form.elements.opening_plan;
    if(!picker) return;
    const code=picker.value;
    const option=picker.selectedOptions[0];
    const original=form.dataset.originalPlan||'';
    const preset=!!code && code!=='custom' &&
      (!Number(form.elements.id.value) || code!==original);
    if(preset && option?.dataset.pc && option?.dataset.mobile) {
      form.elements.device_limit.value=option.dataset.pc;
      form.elements.mobile_limit.value=option.dataset.mobile;
    } else if(changed && Number(form.elements.id.value) && code===original) {
      form.elements.device_limit.value=form.dataset.originalDeviceLimit;
      form.elements.mobile_limit.value=form.dataset.originalMobileLimit;
    }
    // A changed preset is read-only; existing same-plan manual quotas remain
    // editable and are not reset to later template revisions.
    form.elements.device_limit.readOnly=preset;
    form.elements.mobile_limit.readOnly=preset;
  }
  let accountEditorTrigger=null;
  function closeAccountEditor(){
    const panel=$('#account-editor');if(!panel)return;
    panel.hidden=true;
    const password=$('input[name="password"]',panel);if(password)password.value='';
    if(accountEditorTrigger?.isConnected)accountEditorTrigger.focus({preventScroll:true});
    else $('[data-action="new-account"]')?.focus({preventScroll:true});
    accountEditorTrigger=null;
  }
  function openEditor(payload,trigger) {
    const container=$('#account-editor');if(!container)return;
    accountEditorTrigger=trigger||document.activeElement;
    const form=$('form',container);form.reset();
    const picker=form.elements.opening_plan;
    const original=payload?.opening_plan_code||'';
    form.dataset.originalPlan=original;
    form.dataset.originalDeviceLimit=String(payload?.device_limit??3);
    form.dataset.originalMobileLimit=String(payload?.mobile_limit??1);
    if(picker) {
      picker.required=!payload;
      picker.querySelectorAll('option[data-unknown-plan]').forEach(option=>option.remove());
      [...picker.options].forEach(option=>{
        if(option.dataset.enabled==='0') option.disabled=option.value!==original;
      });
      if(original && ![...picker.options].some(option=>option.value===original)) {
        const unknown=document.createElement('option');
        unknown.value=original;
        unknown.textContent='历史套餐（已删除，保留原配额）';
        unknown.dataset.unknownPlan='1';
        picker.append(unknown);
      }
      picker.options[0].textContent=payload?'原有授权（不变更套餐）':'请选择客户套餐';
      picker.value=original;
      picker.disabled=false;
    }
    form.elements.id.value=payload?.id || 0;
    const createPasswordField=$('#customer-create-password-field');
    if(createPasswordField){
      createPasswordField.hidden=!!payload;
      const passwordInput=form.elements.password;
      passwordInput.value='';
      // Disabled fields are never submitted on edits, avoiding browser
      // autofill turning an ordinary edit into a forbidden password change.
      passwordInput.disabled=!!payload;
    }
    form.elements.username.value=payload?.username || '';
    form.elements.group_id.value=payload?.group_id || 0;
    form.elements.device_limit.value=payload?.device_limit || 3;
    form.elements.mobile_limit.value=payload?.mobile_limit ?? 1;
    applyOpeningPlan(form);
    form.elements.license_until.value=payload?.license_until || '';
    form.elements.notes.value=payload?.notes || '';
    form.elements.enabled.checked=payload?!!payload.enabled:true;
    form.elements.ai_enabled.checked=payload?!!payload.ai_enabled:true;
    form.elements.allow_client_ai_key.checked=payload?!!payload.allow_client_ai_key:false;
    form.elements.ai_daily_limit.value=payload?.ai_daily_limit ?? 100;
    form.querySelectorAll('input[name="entitlements[]"]').forEach(el=>el.checked=payload ? payload.entitlements.includes(el.value) : el.value==='douyin');
    $('#editor-title').textContent=payload?'编辑客户授权':'创建客户';
    container.hidden=false;
    container.scrollIntoView({behavior:window.matchMedia?.('(prefers-reduced-motion: reduce)').matches?'auto':'smooth',block:'start'});
    form.elements.username.focus({preventScroll:true});
  }
  async function checkUpdate() {
    const el=$('#update-status'),button=$('#apply-update'),check=$('[data-action="check-update"]');
    if(!el || updateCheckRunning)return;
    updateCheckRunning=true;
    setActionBusy(check,true);
    el.textContent='正在从国内镜像获取版本信息…';
    if(button){button.disabled=true;button.hidden=true;} updateAvailable=false;
    try {
      const info=await request('update_check');
      if($('#update-status')!==el)return;
      if(info.recovery_pending){
        updateAvailable=true;
        if(button){button.disabled=false;button.hidden=false;button.textContent='恢复中断升级';}
        el.textContent='升级中断，请先恢复。';
        return;
      }
      updateAvailable=!!info.available && !!info.signature_verified;
      if(button){button.disabled=!updateAvailable;button.hidden=!updateAvailable;button.textContent=info.repair?'修复程序文件':'安装更新';}
      const trustLabel=info.signature_verified
        ? ' · 验签通过'
        : ' · 验签失败，禁止安装';
      el.textContent=(info.mirror_older ? ('镜像 v'+info.latest+' 较旧，禁止降级') :
        info.repair ? ('检测到 '+(info.repair_files?.length||0)+' 个签名文件缺失、变更或待清理：'+(info.repair_files||[]).join('、')+'。确认后备份并修复') :
        info.available ? ('发现新版本 v'+info.latest) : ('已是最新版本'))+trustLabel;
    } catch(err){if($('#update-status')===el){el.textContent='检查失败：'+err.message;}}
    finally{
      updateCheckRunning=false;
      const currentCheck=$('[data-action="check-update"]');
      setActionBusy(currentCheck,false);
    }
  }
  // One confirmation, sequential bounded batches. Never retry an ambiguous
  // network failure automatically: the preceding request may have committed.
  let historySweepRunning=false;
  async function runHistorySweep(trigger){
    if(historySweepRunning)return;
    const versions=trigger.dataset.includeVersions==='1', remote=trigger.dataset.includeGithub==='1';
    if(remote&&githubBusy)return;
    if(!confirm('确认按默认保留期限清理全部历史日志、统计、过期会话及已处理反馈'+(versions?'，同时清理符合保留规则的旧操作包和核心版本':'')+(remote?'，并清理已核验 GitHub 历史资源（请先暂停客户端发布，旧下载链接将失效）':'')+'？近期记录、客户授权、设备及密钥不会删除。此操作不可撤销。'))return;
    historySweepRunning=true;
    if(remote){githubBusy=true;stopGithubTimer();}
    const counts=new Map();
    let removed=0,packages=0,cores=0,remaining=0,versionRemaining=0,protectedVersions=0,failed=false,finished=false,round=0;
    const describe=()=>['已清理历史记录 '+removed+' 条'+(versions?'，旧操作包 '+packages+' 个、核心版本 '+cores+' 个':''),
      ...Array.from(counts.values()).filter(x=>x.removed||x.error).map(x=>x.label+'：'+x.removed+' 条'+(x.error?'（'+x.error+'）':'')),
      ...(protectedVersions?['受保护核心版本：'+protectedVersions+' 个']:[]),
      ...(remaining||versionRemaining?['已知剩余：'+remaining+' 条历史记录、'+versionRemaining+' 个旧版本']:[])].join('\n');
    let remoteStatus='';
    const show=message=>{const out=$('#history-cleanup-result');if(out)out.textContent=message;};
    try{
      for(round=1;round<=20;round++){
        setActionBusy($('[data-action="history-cleanup-all"]'),true);
        show('正在清理，第 '+round+' 批…\n'+describe());
        const r=await request('history_cleanup_all',{confirmed:'1'});
        if(!Array.isArray(r.results)||!Number.isSafeInteger(r.removed)||!Number.isSafeInteger(r.remaining)||!Number.isSafeInteger(r.errors))
          throw new Error('服务器未返回有效的清理结果');
        for(const row of r.results){
          const current=counts.get(row.kind)||{label:row.label,removed:0,error:''};
          current.removed+=Number(row.removed)||0;
          if(row.error)current.error=row.error;
          counts.set(row.kind,current);
        }
        removed+=r.removed;remaining=r.remaining;
        packages+=Number(r.versions?.packages_deleted)||0;
        cores+=Number(r.versions?.core_deleted)||0;
        versionRemaining=Number(r.versions?.remaining)||0;
        protectedVersions=Number(r.versions?.protected)||0;
        if(r.errors||r.versions?.error){
          failed=true;
          if(r.versions?.error)counts.set('version_error',{label:'旧版本',removed:0,error:r.versions.error});
          if(r.versions?.file_cleanup_pending)counts.set('file_error',{label:'回收文件',removed:0,error:'有文件需要检查权限'});
          break;
        }
        if(!remaining&&!versionRemaining){finished=true;break;}
        if(!r.removed&&!r.versions?.packages_deleted&&!r.versions?.core_deleted)break;
      }
      if(remote&&!failed&&finished){
        show('本地清理完成，正在提交 GitHub 清理…\n'+describe());
        await request('github_cleanup_auto',{confirmed:'1'});
        remoteStatus='GitHub 清理已提交，见发布资源任务状态';
      }
    }catch(error){
      failed=true;
      counts.set('request_error',{label:'请求',removed:0,error:error.message});
    }finally{
      await refreshAfterSuccess();
      historySweepRunning=false;
      if(remote){githubBusy=false;githubUnchanged=0;githubDelay=5000;scheduleGithubPoll();}
      const button=$('[data-action="history-cleanup-all"]');
      setActionBusy(button,remote&&githubTask()?.dataset.githubTaskState==='pending');
      const status=failed?'清理部分完成或结果待核对':finished?(remoteStatus?'本地清理完成，GitHub 任务已提交':'清理完成'):'已达本次批次上限，请再次清理剩余记录';
      show(status+'\n'+describe()+(remoteStatus?'\n'+remoteStatus:''));
      toast(status+'：历史记录 '+removed+' 条'+(versions?'，旧版本 '+(packages+cores)+' 个':''),failed);
    }
  }
  document.addEventListener('click',async event=>{
    const edit=event.target.closest('[data-edit]');
    if (edit) {try{openEditor(JSON.parse(edit.dataset.edit),edit);}catch(e){toast('客户数据无法读取',true);}return;}
    const editPlan=event.target.closest('[data-plan-edit]');
    if(editPlan) {
      try {openPlanEditor(JSON.parse(editPlan.dataset.planEdit));}
      catch(e){toast('套餐数据读取失败',true);}
      return;
    }
    const trigger=event.target.closest('[data-action]');if(!trigger || trigger.disabled)return;
    const action=trigger.dataset.action, id=trigger.dataset.id;
    if(action==='history-cleanup-all'){await runHistorySweep(trigger);return;}
    if (action==='github-cleanup-status'){await pollGithubStatus();return;}
    if (['github-cleanup-preview','github-cleanup-remove','github-cleanup-apply','github-cleanup-auto'].includes(action)) {
      if(githubBusy||historySweepRunning)return;
      const fields={};
      if(action==='github-cleanup-auto'){
        if(!confirm('一键扫描并清理符合保留规则的历史附件、启动器、Release、标签及分支？请先暂停客户端发布。当前及回退版本和必要依赖保留，独立发布历史先归档。旧资源链接将失效，此操作不可撤销。'))return;
        fields.confirmed='1';
      }
      if(action==='github-cleanup-apply'){
        const archiveCount=Number(trigger.dataset.archiveCount||0);
        const archiveNote=archiveCount>0?'\n其中 '+archiveCount+' 个旧发布分支将先保存完整提交历史到 archive/phonehub-publications，核实后再清理原分支。请勿删除归档分支。':'';
        if(!confirm('确认已暂停客户端发布任务，并清理预览中的历史附件、Release、标签及已核验分支？旧安装包下载链接及原分支链接将失效。此操作不可撤销。'+archiveNote))return;
        fields.plan_sha256=trigger.dataset.digest;fields.confirmed='1';
      }
      if(action==='github-cleanup-remove'&&!confirm('移除网站保存的 GitHub 授权？令牌本身需在 GitHub 撤销。'))return;
      githubBusy=true;stopGithubTimer();setActionBusy(trigger,true);
      try{const result=await request(action.replaceAll('-','_'),fields);toast(result.message);}
      catch(err){toast(err.message,true);}
      finally{await refreshAfterSuccess();githubBusy=false;githubUnchanged=0;githubDelay=5000;setActionBusy(trigger,false);scheduleGithubPoll();}
      return;
    }
    if (action==='bulk-job-pause') {requestBulkJobPause();return;}
    if (action==='bulk-job-resume') {
      const jobId=Number(trigger.dataset.jobId);
      if(!Number.isSafeInteger(jobId)||jobId<1)return;
      setActionBusy(trigger,true);
      try{await continueBulkJob(jobId);}
      catch(error){toast('分批任务暂停，可稍后继续：'+error.message,true);await refreshAfterSuccess();}
      finally{setActionBusy(trigger,false);}
      return;
    }
    if (action==='bulk-job-cancel') {
      const jobId=Number(trigger.dataset.jobId);
      if(!Number.isSafeInteger(jobId)||jobId<1)return;
      if(!confirm('确认取消任务 #'+jobId+'？已完成的客户授权不会自动回滚，未处理客户保持原状态。'))return;
      setActionBusy(trigger,true);
      try{const result=await request('group_bulk_job_cancel',{job_id:String(jobId)});
        toast('任务已取消：已处理 '+result.processed+' 位客户，剩余 '+result.remaining+' 位未执行');
        await refreshAfterSuccess();
      }catch(err){toast(err.message,true);}
      finally{setActionBusy(trigger,false);}
      return;
    }
    if (action==='dismiss-toast'){dismissToast();return;}
    if (action==='new-account'){openEditor(null,trigger);return;}
    if (action==='new-plan'){openPlanEditor(null);return;}
    if (action==='close-plan-editor'){const panel=$('#plan-editor');if(panel)panel.hidden=true;return;}
    if (action==='close-editor'){closeAccountEditor();return;}
    if (action==='check-update'){await checkUpdate();return;}
    if (action==='diagnose-update'){
      const target=$('#update-diagnostics');
      setActionBusy(trigger,true);
      if(target) target.textContent='正在检查 PHP、数据库及程序目录…';
      try{
        const result=await request('update_diagnostics');
        const checks=Array.isArray(result.checks)?result.checks:[];
        const symbols={ok:'✓',warning:'!',error:'×'};
        const lines=checks.map(x=>(symbols[x.status]||'?')+' '+x.name+'：'+x.detail);
        lines.unshift('自检结果：'+(result.summary?.errors||0)+' 项异常，'+(result.summary?.warnings||0)+' 项需人工确认');
        if(target) target.textContent=lines.join('\n');
      }catch(err){
        if(target) target.textContent='运行环境自检失败：'+err.message;
      }finally{setActionBusy(trigger,false);}
      return;
    }
    if (action==='apply-update'){
      if(!updateAvailable || !confirm(trigger.textContent==='恢复中断升级'?'确认恢复升级前的程序文件？':'更新将备份并替换管理后台代码，确认继续？'))return;
      setActionBusy(trigger,true);$('#update-status').textContent='正在下载、备份并安装更新…';
      try{
        const result=await request('update_apply');
        if(result.cache_reset===false){
          const warning=result.message||'更新文件已安装，但 PHP OPcache 未能确认刷新';
          toast(warning,true);
          $('#update-status').textContent=warning+'。请在服务器重启 PHP-FPM/Web 服务后，再重新打开管理后台。';
          return;
        }
        toast((result.message||'更新成功')+'：v'+result.version);
        location.replace('index.php?view=update&_='+Date.now());
      } catch(err){
        toast(err.message,true);
        $('#update-status').textContent='更新失败：'+err.message;
      }
      finally{setActionBusy(trigger,false);}
      return;
    }
    if (action==='device-block') {
      const kind=trigger.dataset.kind;
      const reason=prompt('独立拉黑 '+kind+'，请输入原因（不会同时拉黑其他标识）：','管理员禁止访问');
      if (reason===null) return;
      if (!reason.trim()) {toast('拉黑原因不能为空',true);return;}
      if (!confirm('确认拉黑该设备标识？匹配设备会立即失效。')) return;
      await performAdminMutation(trigger,'device_blacklist_add',{id,kind,reason:reason.trim()},'已拉黑');
      return;
    }
    if (action==='delete-announcement' || action==='delete-feedback') {
      const label=action==='delete-announcement'?'已停用公告':'反馈';
      if(!confirm('确认永久删除'+label+' #'+id+'？此操作不可撤销。'))return;
      await performAdminMutation(trigger,action==='delete-announcement'?'announcement_delete':'feedback_delete',{id,confirmed:'1'},'记录已删除');
      return;
    }
    if (action==='rename-group') {
      const name=prompt('修改分组名称',trigger.dataset.label||'');
      if(name===null)return;
      const trimmed=name.trim();
      if(!trimmed || Array.from(trimmed).length>100){toast('请输入 1–100 字的分组名称',true);return;}
      if(trimmed===trigger.dataset.label)return;
      await performAdminMutation(trigger,'group_rename',{id,name:trimmed},'分组名称已保存');
      return;
    }
    if (action==='delete-account') {
      const label=trigger.dataset.label||'';
      if(!label)return;
      setActionBusy(trigger,true);
      try {
        const typed=await confirmCustomerRemoval({names:[label],expected:label});
        if(typed===null || !trigger.isConnected)return;
        const result=await request('account_delete',{id,confirm_username:typed});
        toast(result.message||'客户已删除');await refreshAfterSuccess();
      }catch(err){toast(err.message,true);}
      finally{setActionBusy(trigger,false);}
      return;
    }
    if (action==='release-delete') {
      const label=trigger.dataset.label||'该旧版 core';
      if(!confirm('确认永久删除【'+label+'】？\n将删除版本记录及服务器中的旧 ZIP 文件，无法从后台恢复。仅可删除已停用且有更新版本仍启用的 core。'))return;
      await performAdminMutation(trigger,'release_delete',{id},'旧版已删除');
      return;
    }
    const map={
      'logout':['logout',{},false],
      'signing-activate':['signing_activate',{},true],
      'revoke-account':['reset_sessions',{id},true],
      'reset-account-password':['account_password',{id},true],
      'revoke-session':['revoke_session',{id},true],
      'delete-group':['group_delete',{id},true],
      'admin-reset':['admin_reset',{id},true],
      'admin-toggle':['admin_toggle',{id},true],
      'admin-delete':['admin_delete',{id},true],
      'plan-toggle':['plan_toggle',{id},true],
      'mobile-revoke':['mobile_revoke',{id},true],
      'mobile-blacklist':['mobile_blacklist',{id,reason:'管理员手动拉黑'},true],
      'mobile-unblacklist':['mobile_unblacklist',{id},true],
      'release-toggle':['release_toggle',{id},true],
      'package-toggle':['package_toggle',{id},true],
      'automation-token-revoke':['automation_token_revoke',{id},true],
      'automation-token-rotate':['automation_token_rotate',{id},true],
      'automation-release-approve':['automation_release_approve',{id},true],
      'automation-release-reject':['automation_release_reject',{id},true],

    };
    if(!map[action])return;
    const [operation,fields,confirmNeeded]=map[action];
    const confirmation={
      'delete-group':'确认永久删除此分组？分组内仍有客户时将拒绝删除；关联公告会调整目标或停用。',
      'revoke-account':'确认撤销此客户的全部电脑会话？客户需要重新登录。',
      'reset-account-password':'确认重置此客户密码？旧密码及电脑会话将失效。',
      'admin-delete':'确认永久删除此管理员？',
      'automation-token-revoke':'确认撤销此发布令牌？使用它的自动化任务将无法继续认证。'
    };
    if(confirmNeeded && !confirm(confirmation[action]||'确定执行此操作吗？'))return;
    setActionBusy(trigger,true);
    try{
      const result=await request(operation,fields);
      if(operation==='logout'){location.href='index.php';return;}
      toast(result.message||'操作成功');
      // Display one-time passwords before any non-critical page refresh.
      if(result.password)showPassword(result.username||'账号',result.password);
      if(result.token)showAutomationToken(result.token,result.expires_at);
      await refreshAfterSuccess();
    }catch(err){toast(err.message,true);}
    finally{setActionBusy(trigger,false);}
  });
  document.addEventListener('click',event=>{
    const copy=event.target.closest('[data-device-copy]');
    if(copy) {
      navigator.clipboard.writeText(copy.dataset.deviceCopy||'')
        .then(()=>toast('电脑 ID 已复制')).catch(()=>toast('复制失败，请手动选择',true));
    }
  });
  function syncBulkMaster(master,total,checked){
    if(!master)return;
    master.checked=total>0&&checked===total;
    master.indeterminate=checked>0&&checked<total;
    master.disabled=total===0;
  }
  function syncBulkClear(control,form,count){
    if(!control)return;
    control.hidden=count===0;
    control.disabled=submittingForms.has(form);
  }
  function syncAccountSelection() {
    const form=$('#customer-bulk-form');if(!form)return;
    const rows=[...document.querySelectorAll('input[form="customer-bulk-form"][name="ids[]"]')];
    for(const el of rows){
      if(selectedAccounts.has(el.value)&&selectedAccounts.get(el.value)!==el.dataset.customerName)selectedAccounts.delete(el.value);
      el.checked=selectedAccounts.get(el.value)===el.dataset.customerName;
    }
    const visible=rows.filter(el=>el.checked).length;
    const count=selectedAccounts.size;
    const all=$('[data-account-select-all]');
    syncBulkMaster(all,rows.length,visible);
    const output=$('[data-account-selection-count]',form);
    if(output)output.textContent='已选 '+count+' 位'+(count>visible?'（其他页 '+(count-visible)+' 位）':'');
    const clear=$('[data-account-clear]',form);
    syncBulkClear(clear,form,count);
    const submit=$('button[type="submit"]',form);
    if(submit){
      const deleting=form.elements.operation.value==='delete';
      submit.disabled=count===0||accountPageLoading||submittingForms.has(form);
      submit.textContent=deleting?'删除所选':'执行';
      submit.classList.toggle('danger-action',deleting);
    }
    const group=form.elements.group_id;
    if(group){group.hidden=form.elements.operation.value!=='move';group.disabled=group.hidden;}
  }
  document.addEventListener('click',event=>{
    const clear=event.target.closest('[data-account-clear]');
    if(!clear||clear.disabled)return;
    const form=clear.closest('form');
    if(!form||submittingForms.has(form))return;
    selectedAccounts.clear();
    syncAccountSelection();
  });
  function deviceSelectionRows(){
    return [...document.querySelectorAll('input[form="device-bulk-form"][name="ids[]"]')];
  }
  function syncDeviceSelection(){
    const form=$('#device-bulk-form');if(!form)return;
    const rows=deviceSelectionRows(),count=rows.filter(el=>el.checked).length;
    const master=$('[data-device-select-all]');
    syncBulkMaster(master,rows.length,count);
    const output=$('[data-device-selection-count]',form);
    if(output)output.textContent='已选 '+count+' 台';
    const submit=$('button[type="submit"]',form);
    if(submit)submit.disabled=!count||submittingForms.has(form);
    const clear=$('[data-device-clear]',form);
    syncBulkClear(clear,form,count);
  }
  document.addEventListener('change',event=>{
    if(event.target.matches('[data-device-select-all]')){
      deviceSelectionRows().forEach(el=>{el.checked=event.target.checked;});
      syncDeviceSelection();
    }else if(event.target.matches('input[form="device-bulk-form"][name="ids[]"]'))syncDeviceSelection();
  });
  document.addEventListener('click',event=>{
    const clear=event.target.closest('[data-device-clear]');
    if(!clear||clear.disabled)return;
    deviceSelectionRows().forEach(el=>{el.checked=false;});
    syncDeviceSelection();
  });
  // Intercept only customer pagination when selection must survive. The server
  // still renders the actual page, preserving its filter and permission checks.
  document.addEventListener('click',async event=>{
    const link=event.target.closest('nav[aria-label="客户列表分页"] a[href]');
    if(!link||!selectedAccounts.size||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return;
    const list=$('#customer-list'),form=$('#customer-bulk-form');
    if(!list||!form)return;
    event.preventDefault();
    if(accountPageLoading||submittingForms.has(form))return;
    accountPageLoading=true;
    syncAccountSelection();
    list.setAttribute('aria-busy','true');
    try{
      const response=await fetch(link.href,{credentials:'same-origin',cache:'no-store'});
      if(!response.ok)throw new Error('客户列表加载失败');
      const doc=new DOMParser().parseFromString(await response.text(),'text/html');
      const next=$('#customer-list',doc),nextForm=$('#customer-bulk-form',doc);
      if(!next||!nextForm||response.redirected)throw new Error('客户列表已变化，请刷新页面');
      if(!list.isConnected||submittingForms.has(form))return;
      nextForm.elements.operation.value=form.elements.operation.value;
      nextForm.elements.group_id.value=form.elements.group_id.value;
      history.pushState(null,'',link.href);
      accountPagingUsed=true;
      list.replaceWith(next);
      syncAccountSelection();
      const heading=next.querySelector('h2');
      if(heading){
        heading.setAttribute('tabindex','-1');
        heading.focus({preventScroll:true});
        heading.scrollIntoView({block:'nearest'});
      }
    }catch(error){toast(error.message,true);}
    finally{accountPageLoading=false;list.removeAttribute('aria-busy');syncAccountSelection();}
  });
  if(typeof window!=='undefined'){
    window.addEventListener('popstate',()=>{if(accountPagingUsed)location.reload();});
    window.addEventListener('pageshow',event=>{if(event.persisted){selectedAccounts.clear();syncAccountSelection();}});
  }
  function setAccountSelected(el,checked){
    if(!checked){selectedAccounts.delete(el.value);return true;}
    if(!el.dataset.customerName)return false;
    if(!selectedAccounts.has(el.value)&&selectedAccounts.size>=accountSelectionLimit)return false;
    selectedAccounts.set(el.value,el.dataset.customerName);
    return true;
  }
  // Draft filter changes never trigger a request until the user clicks 查询.
  function onFilterDraft(event){
    const form=event.target.closest?.('form[data-preserve-customer-filters]');
    if(form)markFilterDraft(form);
  }
  document.addEventListener('input',onFilterDraft);
  document.addEventListener('change',onFilterDraft);
  // Keep bulk controls aligned with actual row selection; preserve group bulk behavior.
  document.addEventListener('change',event=>{
    if(event.target.matches('[data-account-select-all]')){
      let limited=false;
      document.querySelectorAll('input[form="customer-bulk-form"][name="ids[]"]').forEach(el=>{if(!setAccountSelected(el,event.target.checked))limited=true;});
      if(limited)toast('每次最多选择 100 位客户',true);
      syncAccountSelection();
      return;
    }
    if(event.target.matches('input[form="customer-bulk-form"][name="ids[]"],#customer-bulk-form select[name="operation"]')){
      if(event.target.matches('input[type="checkbox"]')&&!setAccountSelected(event.target,event.target.checked))toast('每次最多选择 100 位客户',true);
      syncAccountSelection();
      return;
    }
    if(event.target.id==='opening-plan') {
      const editor=$('#account-editor form');
      if(editor) applyOpeningPlan(editor,true);
      return;
    }
    if(event.target.id==='history-cleanup-kind'){
      const chosen=event.target.selectedOptions[0];
      const days=$('#history-cleanup-days');
      if(days&&chosen){days.min=chosen.dataset.min||'7';days.value=chosen.dataset.default||'30';}
      return;
    }
    const toggle=event.target.closest('.bulk-option-toggle');
    if(toggle){
      const option=toggle.closest('.bulk-option');
      option?.classList.toggle('is-selected',toggle.checked);
      option?.querySelectorAll('[data-bulk-field]').forEach(field=>{field.disabled=!toggle.checked;});
      const summary=$('#bulk-summary');
      if(summary){
        const selected=[...document.querySelectorAll('.bulk-option-toggle:checked')].map(x=>x.closest('.bulk-option')?.querySelector('strong')?.textContent||'配置');
        summary.textContent=selected.length?('将修改：'+selected.join('、')):'尚未选择修改项';
      }
    }
    if(event.target.id==='bulk-group'){
      const option=event.target.selectedOptions[0];
      const count=option?.dataset.members;
      const meta=$('#bulk-member-count');
      if(meta)meta.textContent=event.target.value?(count+' 位客户将受到影响'):'尚未选择分组';
    }
  });
  // Reveal the current navigation item on narrow screens without moving the
  // document or stealing focus from the current form.
  function revealActiveNavigation(){
    const nav=$('.sidebar nav');
    const active=nav?.querySelector('[aria-current]');
    if(!active)return;
    const bounds=nav.getBoundingClientRect(),item=active.getBoundingClientRect();
    if(nav.scrollWidth>nav.clientWidth){
      if(item.left<bounds.left)nav.scrollLeft+=item.left-bounds.left-4;
      else if(item.right>bounds.right)nav.scrollLeft+=item.right-bounds.right+4;
    }
    if(nav.scrollHeight>nav.clientHeight){
      if(item.top<bounds.top)nav.scrollTop+=item.top-bounds.top-4;
      else if(item.bottom>bounds.bottom)nav.scrollTop+=item.bottom-bounds.bottom+4;
    }
  }
  if(typeof window!=='undefined'){
    revealActiveNavigation();
    window.addEventListener('resize',revealActiveNavigation);
  }
  syncAccountSelection();
  syncDeviceSelection();
  scheduleGithubPoll();
  // Entering maintenance is intentionally idle: only an explicit click checks the mirror.
})();