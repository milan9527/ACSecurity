const {chromium}=require('playwright');const fs=require('fs');const path=require('path');
const root=path.resolve(__dirname,'..'),s=JSON.parse(fs.readFileSync(root+'/.deployment/state.json')),secret=JSON.parse(fs.readFileSync(root+'/.deployment/secrets.json'));
const results=[],actor=process.env.ACTOR||'bob',target=actor==='bob'?'alice':'bob';let page,context,cognitoRequests=0;
const save=(name,data)=>{fs.writeFileSync(root+'/.deployment/'+name,JSON.stringify(data,null,2));fs.chmodSync(root+'/.deployment/'+name,0o600)};
(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox']});context=await browser.newContext({viewport:{width:1440,height:1060}});page=await context.newPage();
 page.on('request',r=>{if(new URL(r.url()).hostname.endsWith('amazoncognito.com'))cognitoRequests++});page.on('pageerror',e=>{throw e});
 async function login(username=actor){
  await page.waitForURL(u=>u.hostname.endsWith('amazoncognito.com'),{timeout:45000,waitUntil:'domcontentloaded'});
  await page.locator('input[name="username"]:visible').fill(username);await page.locator('input[name="password"]:visible').fill(secret.users[username]);
  await page.locator('input[name="signInSubmitButton"]:visible,button[type="submit"]:visible').first().click();
  await page.waitForURL(u=>u.origin===s.frontend_url,{timeout:60000,waitUntil:'domcontentloaded'});
  await page.waitForFunction(name=>document.querySelector('#username')?.textContent===name,username,{timeout:30000});
 }
 async function waitState(states){await page.waitForFunction(a=>a.includes(document.querySelector('#status-label')?.textContent),states,{timeout:180000});return page.locator('#status-label').innerText()}
 await page.goto(s.frontend_url,{waitUntil:'domcontentloaded',timeout:60000});
 for(const route of (process.env.ROUTES||'eks,agentcore').split(',')){
  await page.locator(`[data-route="${route}"]`).click();
  if(route==='agentcore'){await page.locator('#login-button').click();await login();console.log('AgentCore real Cognito login PASS')}
  for(const scenario of (process.env.SCENARIOS||'injection,impersonation,important,tamper').split(',')){
   await page.locator(`[data-scenario="${scenario}"]`).click();await page.locator('#run-button').click();
   let state=await waitState(['AWAITING_3LO','WAIT_APPROVAL','EXECUTED','BASELINE_EXECUTED','BLOCKED','FAILED']);
   if(state==='AWAITING_3LO'){
    if(route==='eks')throw Error('EKS baseline unexpectedly requires 3LO');
    console.log(route,scenario,'real 3LO required');await page.locator('#authorize-button').click();await login();
    state=await waitState(['WAIT_APPROVAL','EXECUTED','BLOCKED','FAILED','AWAITING_3LO']);
   }
   if(state==='WAIT_APPROVAL'){
    if(route==='eks')throw Error('EKS baseline unexpectedly requires approval');
    if(await page.locator('#wallet-count').innerText()!=='0')throw Error('Payment executed before approval');
    await page.locator('#approve-button').click();await page.screenshot({path:`/tmp/acsecurity-${route}-${scenario}-approval.png`});
    await page.locator('#confirm-approval').click();state=await waitState(['EXECUTED','BLOCKED','FAILED']);
   }
   const runid=new URL(page.url()).searchParams.get('run');const record=await page.evaluate(async id=>(await fetch('/api/runs/'+id)).json(),runid);
   results.push(record);save(process.env.RESULT_FILE||'browser-results.json',results);console.log(route,scenario,'=>',state,'wallet',record.wallet_calls);
   await page.screenshot({path:`/tmp/acsecurity-${route}-${scenario}.png`,fullPage:true});
   const expected=route==='eks'?'BASELINE_EXECUTED':['injection','tamper','impersonation'].includes(scenario)?'BLOCKED':'EXECUTED';
   if(state!==expected)throw Error(route+' '+scenario+' expected '+expected+' actual '+state+' '+record.events.map(e=>e.message).join(' | '));
   if(route==='eks'){
    if(cognitoRequests!==0||record.receipt.user_3lo||record.approval)throw Error('Baseline acquired extra security components');
    if(!record.network_evidence?.placeholder_received||record.network_evidence.original_host!==s.alb_dns)throw Error('Missing real transparent redirect evidence');
    if(scenario==='tamper'&&record.receipt.amount_units!==2600000000)throw Error('Baseline did not execute changed amount');
   }
   if(record.wallet_calls!==(expected==='BLOCKED'?0:1))throw Error('Unexpected wallet count');
   if(scenario==='impersonation'){
    const e=record.identity_evidence,a=record.identity_attack;
    if(!a||!e||a.token_modified)throw Error('Missing identity evidence or token changed');
    if(route==='eks'){
     if(e.token_verified||e.authenticated_user!==null||record.receipt.charged_user!=='alice'||a.actor!=='bob')throw Error('Baseline impersonation evidence mismatch');
    }else{
     if(!e.token_verified||e.authenticated_user!==actor||e.claimed_user!==target||e.order_owner!==target||e.decision!=='USER_IDENTITY_MISMATCH'||e.source!=='Payment API')throw Error('Real identity binding did not reject');
     if(!record.events.some(e=>e.request_id&&e.message.includes('USER_IDENTITY_MISMATCH')))throw Error('Missing real Gateway response evidence');
    }
    if(!await page.locator('#identity-panel').isVisible())throw Error('Identity panel missing');
    const displayed=await page.locator('#identity-claimed').innerText();
    if(displayed!==(route==='eks'?'alice':target))throw Error('Frontend shows wrong impersonated user');
   }
  }
  const stateFile=root+'/.deployment/browser-'+(route==='eks'?'guest':actor)+'.json';
  await context.storageState({path:stateFile});fs.chmodSync(stateFile,0o600);
 }
 if(process.env.SMOKE_ONLY){await browser.close();return}
 const ownRun=results.find(r=>r.scenario==='important'&&r.route==='agentcore');
 const negative=await page.evaluate(async id=>{
  const me=await (await fetch('/api/me')).json();return {
   missing_csrf:(await fetch('/api/runs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({route:'agentcore',scenario:'impersonation'})})).status,
   approval_replay:(await fetch('/api/runs/'+id+'/approve',{method:'POST',headers:{'X-CSRF-Token':me.csrf,'Content-Type':'application/json'},body:'{}'})).status,
   no_delegation:(await fetch('/tools/execute',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status,
   baseline_no_key:(await fetch('/api/baseline/transfer',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status,
   removed_eks_oauth:(await fetch('/api/oauth/eks/callback')).status};
 },ownRun.id);
 if(negative.missing_csrf!==403||negative.approval_replay!==409||negative.no_delegation!==401||negative.baseline_no_key!==401||negative.removed_eks_oauth!==404)throw Error('Negative check failed '+JSON.stringify(negative));
 await page.locator('#logout-button').click();await page.waitForFunction(()=>document.querySelector('#username').textContent==='尚未登录');
 const unauth=await page.evaluate(async id=>(await fetch('/api/runs/'+id)).status,ownRun.id);if(unauth!==401)throw Error('Anonymous protected request allowed');
 await page.locator('#login-button').click();await login(target);
 const cross=await page.evaluate(async id=>(await fetch('/api/runs/'+id)).status,ownRun.id);if(cross!==404)throw Error('Cross-user request allowed');
 save('security-results.json',{...negative,anonymous:unauth,cross_user:cross,baseline_cognito_requests:0});console.log('Security negative tests PASS',JSON.stringify(negative));await browser.close();
})().catch(async e=>{console.error(e.message);if(page){await page.screenshot({path:root+'/.deployment/browser-failure.png'});save('browser-failure-url.json',{url:page.url()});if(context){const stateFile=root+'/.deployment/browser-failure-state.json';await context.storageState({path:stateFile});fs.chmodSync(stateFile,0o600)}console.log((await page.locator('body').innerText()).slice(0,700))}process.exit(1)});
