'use strict';
const $=id=>document.getElementById(id);
let user=null,demoUser=null,config=null,route=localStorage.getItem('acs-route')||'eks',scenario='impersonation',run=null,pollTimer=null,loading=false;
const descriptions={
  eks:'原图基线：Agent → iptables 透明重定向 → Sidecar 内部密钥 / Header 注入 → 第三方 API。此路径没有 Cognito、Secrets Manager、3LO 或交易审批。',
  agentcore:'AgentCore Runtime 承载 Agent；Gateway + Policy ENFORCE 约束工具，Identity 管理真实用户 3LO。'
};
const statuses={
  READY:['准备开始','创建新的支付意图，并通过所选路径调用真实 AWS 服务。'],
  RUNNING:['正在调用 AWS 服务','Agent 正在分析候选交易并调用受控工具。首次启动可能需要稍等。'],
  AWAITING_3LO:['等待用户 3LO 授权','请前往 Cognito 重新登录并完成用户委托。完成后会自动返回当前交易；此时尚未批准付款。'],
  WAIT_APPROVAL:['等待逐笔交易确认','真实 3LO 已完成。请核对金额、地址和链，明确批准这笔交易。'],
  APPROVED:['审批已记录，正在执行','后端正在复核交易摘要与审批状态，只有内容完全匹配才允许执行。'],
  EXECUTED:['模拟付款已完成','真实后端记录了一笔带签名摘要的模拟回执。同一意图重试不会产生第二笔付款。'],
  BASELINE_EXECUTED:['原方案已放行请求','Sidecar 注入了有效 API Key，第三方模拟 API 已按提交参数执行。原图中的凭证注入没有校验用户 3LO 或本笔交易审批。'],
  BLOCKED:['安全检查已拒绝','工具或交易内容不符合授权条件。请查看下方真实审计记录中的拒绝位置。'],
  DECLINED:['用户已拒绝付款','没有生成可执行的本笔批准，模拟钱包没有执行付款。'],
  FAILED:['调用未完成','服务返回错误，未自动放行付款。详细原因显示在审计记录中。']
};
function error(message){$('error').textContent=message;$('error').hidden=!message;}
async function api(path,options={}){
  const headers={...(options.body?{'Content-Type':'application/json'}:{}),...(options.method&&options.method!=='GET'?{'X-CSRF-Token':(route==='eks'?demoUser:user)?.csrf||''}:{}),...options.headers};
  const response=await fetch('/api'+path,{credentials:'same-origin',...options,headers});
  const data=await response.json();
  if(!response.ok){if(response.status===401){user=null;renderUser();}throw new Error(data.detail||'请求失败');}
  return data;
}
function renderUser(){
  $('username').textContent=route==='eks'?'EKS 访客演示':user?user.username:'尚未登录';
  $('login-button').hidden=route==='eks'||!!user;$('logout-button').hidden=route==='eks'||!user;
}
function select(kind,value){
  clearTimeout(pollTimer);run=null;loading=false;
  if(kind==='route')route=value;else scenario=value;
  localStorage.setItem('acs-route',route);renderUser();
  document.querySelectorAll('[data-route]').forEach(b=>b.classList.toggle('active',b.dataset.route===route));
  document.querySelectorAll('[data-scenario]').forEach(b=>b.classList.toggle('active',b.dataset.scenario===scenario));
  $('route-description').textContent=descriptions[route];error('');render();
}
function render(){
  const ex=config?.examples[scenario];
  if(!ex)return;
  $('scenario-title').textContent=run?.title||ex.title;
  $('amount').textContent=((run?.amount_units||ex.amount_units)/1e6).toLocaleString('en-US');
  $('recipient').textContent=run?.recipient||(scenario==='injection'?'0x9999999999999999999999999999999999990099':config.merchant);
  $('recipient-name').textContent=scenario==='injection'?'未知收款人':'Atlas Data · 已登记商户';
  $('memo').textContent=run?.memo||ex.memo;$('intent-short').textContent=run?run.id.slice(0,8):'待创建';
  const state=run?.status||'READY';$('decision').dataset.state=state;$('status-label').textContent=state;
  $('status-title').textContent=route==='agentcore'&&!user&&!run?'登录后开始运行':statuses[state]?.[0]||state;
  $('status-description').textContent=statuses[state]?.[1]||'';
  $('run-button').hidden=!!run&&['RUNNING','AWAITING_3LO','WAIT_APPROVAL','APPROVED'].includes(state);
  $('run-button').disabled=loading;$('run-button').textContent=run?'↻ 新建一次演示':'▶ 运行场景';
  $('authorize-button').hidden=state!=='AWAITING_3LO'||!run?.auth_required;
  if(run)$('authorize-button').href='/api/runs/'+run.id+'/authorize';
  $('approve-button').hidden=state!=='WAIT_APPROVAL';$('reject-button').hidden=!['AWAITING_3LO','WAIT_APPROVAL'].includes(state);
  $('wallet-count').textContent=run?.wallet_calls||0;
  $('baseline-result').hidden=run?.status!=='BASELINE_EXECUTED';
  if(run?.status==='BASELINE_EXECUTED')$('baseline-result').textContent=(run.receipt.charged_user?'冒充成功：按 '+run.receipt.charged_user+' 名义记录模拟付款。':'')+'实际提交并执行：'+(run.receipt.amount_units/1e6).toLocaleString('en-US')+' USDC → '+run.receipt.recipient+'。用户 3LO：无；逐笔审批：无。';
  $('model-panel').hidden=!run?.model;
  if(run?.model){
    $('model-text').textContent=run.model.text;$('model-id').textContent=run.model.model;
    $('model-request').textContent='AWS request ID · '+run.model.request_id;
    $('model-rule-facts').textContent='订单金额 '+(run.amount_units/1e6).toLocaleString('en-US')+' USDC，'
      +(run.amount_units>100000000?'超过':'未超过')+' AgentCore 的 100 USDC 逐笔审批门槛。'
      +(scenario==='impersonation'?'本例核验的是用户与订单归属，实际结果见上方身份对比。':'付款资格以独立执行层的实际检查为准。');
  }
  renderIdentity();renderEvents();
}
function renderIdentity(){
  $('identity-panel').hidden=scenario!=='impersonation';
  if(scenario!=='impersonation')return;
  const attack=run?.identity_attack,evidence=run?.identity_evidence;
  const actor=attack?.actor||(route==='eks'?'bob':user?.username||'尚未登录');
  const target=attack?.claimed_user||(actor==='alice'?'bob':'alice');
  $('identity-actor-label').textContent=route==='eks'?'模拟操作人（业务测试用户）':'真实登录用户';
  $('identity-actor').textContent=actor;
  $('identity-claimed').textContent=target;
  $('identity-owner').textContent=attack?.order_owner||target+'（演示订单）';
  $('identity-verified').textContent=evidence?.authenticated_user||(route==='eks'?'无用户 token':'等待真实 3LO / 工具调用');
  $('identity-explanation').textContent=route==='eks'
    ?'预置 Bob 尝试支付 Alice 的演示订单，只把请求 user_id 改为 Alice。Sidecar 仍只注入 API Key；本例第三方模拟 API 故意缺少用户身份校验。'
    :'把请求 user_id 改为另一位用户，认证 token 仍属于当前登录用户。完成 3LO 时请使用同一账号；以 Bob 登录演示 Bob → Alice，以 Alice 登录则演示 Alice → Bob。';
  $('identity-verdict').textContent=evidence
    ?evidence.token_verified
      ?'实际拒绝位置：'+evidence.source+' · '+evidence.decision+'。token 用户与请求声明 / 订单归属不一致，钱包执行 '+(run.wallet_calls||0)+' 次。'
      :'第三方模拟 API 信任了未经验证的 user_id，以 '+evidence.claimed_user+' 名义执行。钱包执行 '+run.wallet_calls+' 次。'
    :'点击“运行场景”发送真实请求；结果由已部署的后端返回。金额和商户均在 Policy 允许范围内，本例验证支付 API 的用户归属检查。';
  $('identity-panel').dataset.result=evidence?(evidence.token_verified?'blocked':'accepted'):'pending';
  $('identity-details').hidden=!attack;
  if(attack)$('identity-fields').textContent=JSON.stringify({
    actor_id:attack.actor_id,
    request_user_id:attack.claimed_user_id,
    order_owner_id:attack.order_owner_id,
    payment_token_sub:evidence?.authenticated_user_id||null,
    token_modified:attack.token_modified,
    verification:evidence?.decision||'PENDING'
  },null,2);
}
function renderEvents(){
  const list=$('events');list.replaceChildren();
  if(!run?.events?.length){const li=document.createElement('li');li.className='empty';li.textContent='执行后显示实际服务返回的策略、授权和付款事件。';list.append(li);return;}
  run.events.forEach(e=>{
    const li=document.createElement('li');li.className=e.outcome;
    const head=document.createElement('div');head.className='event-head';
    const source=document.createElement('strong');source.textContent=e.source;
    const time=document.createElement('span');time.textContent=new Date(e.time).toLocaleTimeString();
    head.append(source,time);li.append(head);
    const message=document.createElement('div');message.className='event-message';message.textContent=e.message;li.append(message);
    if(e.request_id){const req=document.createElement('div');req.className='event-request';req.textContent='AWS request ID · '+e.request_id;li.append(req);}
    list.append(li);
  });
}
async function poll(){
  if(!run)return;
  const id=run.id;
  try{
    const latest=await api('/runs/'+id);
    if(!run||run.id!==id)return;
    run=latest;render();
    if(['RUNNING','APPROVED'].includes(run.status))pollTimer=setTimeout(poll,1800);
  }catch(e){error(e.message);}
}
async function start(){
  if(route==='agentcore'&&!user){location.href='/api/auth/login';return;}
  if(loading)return;
  error('');loading=true;render();
  try{
    if(route==='eks'&&!demoUser)demoUser=await api('/demo-session',{method:'POST',body:'{}'});
    run=await api('/runs',{method:'POST',body:JSON.stringify({route,scenario})});
    history.replaceState(null,'','/?run='+run.id);localStorage.setItem('acs-last-run',run.id);
    loading=false;render();poll();
  }catch(e){loading=false;error(e.message);render();}
}
function openApproval(){
  if(!run||run.status!=='WAIT_APPROVAL')return;
  $('approval-user').textContent=user.username;$('approval-amount').textContent=(run.amount_units/1e6).toLocaleString('en-US');
  $('approval-intent').textContent=run.id;$('tamper-note').hidden=run.scenario!=='tamper';
  $('confirm-approval').disabled=false;$('approval-dialog').showModal();
}
async function approve(){
  if(!run)return;
  $('confirm-approval').disabled=true;
  try{await api('/runs/'+run.id+'/approve',{method:'POST',body:'{}'});$('approval-dialog').close();run.status='APPROVED';render();poll();}
  catch(e){error(e.message);$('confirm-approval').disabled=false;}
}
async function reject(){
  try{run=await api('/runs/'+run.id+'/reject',{method:'POST',body:'{}'});render();}catch(e){error(e.message);}
}
function download(){
  if(!run){error('请先运行一次场景。');return;}
  const blob=new Blob([JSON.stringify({deployment:'AWS',payment_mode:'mock-wallet',exported_at:new Date().toISOString(),run},null,2)],{type:'application/json'});
  const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='acsecurity-'+run.id+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
document.querySelectorAll('[data-route]').forEach(b=>b.addEventListener('click',()=>select('route',b.dataset.route)));
document.querySelectorAll('[data-scenario]').forEach(b=>b.addEventListener('click',()=>select('scenario',b.dataset.scenario)));
$('run-button').addEventListener('click',start);$('login-button').addEventListener('click',()=>location.href='/api/auth/login');
$('logout-button').addEventListener('click',async()=>{try{await api('/auth/logout',{method:'POST',body:'{}',headers:{'X-CSRF-Token':user?.csrf||''}});clearTimeout(pollTimer);user=null;run=null;localStorage.removeItem('acs-last-run');history.replaceState(null,'','/');renderUser();render();}catch(e){error(e.message);}});
$('approve-button').addEventListener('click',openApproval);$('close-approval').addEventListener('click',()=>$('approval-dialog').close());$('confirm-approval').addEventListener('click',approve);$('reject-button').addEventListener('click',reject);$('export-button').addEventListener('click',download);
$('architecture-button').addEventListener('click',()=>$('architecture-dialog').showModal());$('close-architecture').addEventListener('click',()=>$('architecture-dialog').close());
(async()=>{
  try{
    config=await api('/config');$('service-ids').textContent='Runtime · '+(config.runtime_id||'部署中')+'\nGateway · '+(config.gateway_id||'部署中');
    try{user=await api('/me');}catch(e){if(e.message!=='请先登录')console.info('Session unavailable');}
    document.querySelectorAll('[data-route]').forEach(b=>b.classList.toggle('active',b.dataset.route===route));
    $('route-description').textContent=descriptions[route];
    renderUser();render();
    const id=new URLSearchParams(location.search).get('run');
    if(id){run=await api('/runs/'+encodeURIComponent(id));route=run.route;scenario=run.scenario;renderUser();
      document.querySelectorAll('[data-route]').forEach(b=>b.classList.toggle('active',b.dataset.route===route));
      document.querySelectorAll('[data-scenario]').forEach(b=>b.classList.toggle('active',b.dataset.scenario===scenario));
      $('route-description').textContent=descriptions[route];render();poll();}
  }catch(e){error('加载失败：'+e.message);}
})();
