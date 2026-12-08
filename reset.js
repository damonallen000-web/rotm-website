'use strict';
// Public client key only. No CDN, cookies, localStorage or analytics.
const AUTH="https://oacotilofvkohhdtbvqi.supabase.co/auth/v1";
const KEY="sb_publishable_zvnxVlnZwZLE4HpjxfvP0w_YY2ycXjg";
const $=id=>document.getElementById(id);
const forms=['request','verify','change'];
const status=$('status');
let tokenHash=null,accessToken=null,busy=false,expiry=0;
function show(which,message,restart=false){for(const id of forms)$(id).hidden=id!==which;status.textContent=message;$('restart').hidden=!restart}
function clearSecrets(){tokenHash=null;accessToken=null;expiry=0;$('password').value='';$('confirm').value='';$('account').textContent=''}
function lock(form,on){busy=on;for(const item of form.elements)item.disabled=on}
async function api(path,method,body,token){
 const headers={apikey:KEY,'Content-Type':'application/json'};
 if(token)headers.Authorization='Bearer '+token;
 const response=await fetch(AUTH+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'});
 let data={};try{data=await response.json()}catch{}
 return {ok:response.ok,status:response.status,data};
}
// Strip URL secrets before any request. Only explicit recovery links are accepted.
{
 const fragment=new URLSearchParams(location.hash.slice(1));
 const candidate=fragment.get('token_hash');
 const hasLink=!!location.hash||!!location.search;
 history.replaceState(null,'',location.pathname);
 if(fragment.get('type')==='recovery'&&candidate&&/^[A-Za-z0-9_-]{20,512}$/.test(candidate)){
  tokenHash=candidate;show('verify','Your reset link is ready.');
 }else if(hasLink){show(null,'This reset link is invalid or expired.',true)}
 else{show('request','Enter the email you use to sign in to ROTM.')}
}
$('request').addEventListener('submit',async event=>{
 event.preventDefault();if(busy)return;
 const email=$('email').value.trim();lock($('request'),true);
 try{
  const r=await api('/recover','POST',{email});
  if(r.status===429)show('request','Too many requests. Wait before trying again.');
  else if(r.status>=500||r.status===0)show('request','The reset service is temporarily unavailable. Try again later.');
  else{$('email').value='';show(null,'If an eligible account exists, check your inbox for a ROTM password reset email.',true)}
 }catch{show('request','Could not contact the reset service. Check your connection and try again.')}
 finally{lock($('request'),false)}
});
$('verify').addEventListener('submit',async event=>{
 event.preventDefault();if(busy||!tokenHash)return;lock($('verify'),true);
 try{
  const r=await api('/verify','POST',{token_hash:tokenHash,type:'recovery'});
  if(!r.ok||typeof r.data.access_token!=='string'){clearSecrets();show(null,'The reset link could not be verified. It may be expired or already used.',true);return}
  tokenHash=null;accessToken=r.data.access_token;
  expiry=Date.now()+Math.min(600,Number(r.data.expires_in)||600)*1000;
  $('account').textContent=r.data.user?.email?'Resetting password for '+r.data.user.email:'Your email link has been verified.';
  show('change','Your email link is verified. Choose your new password.');
 }catch{clearSecrets();show(null,'Verification could not be completed. Request a new reset link.',true)}
 finally{lock($('verify'),false)}
});
$('change').addEventListener('submit',async event=>{
 event.preventDefault();if(busy)return;
 if(!accessToken||Date.now()>=expiry){clearSecrets();show(null,'Your recovery session expired.',true);return}
 const password=$('password').value;
 if(password!==$('confirm').value||password.length<8||new TextEncoder().encode(password).length>72){status.textContent='Use matching passwords of at least 8 characters and no more than 72 UTF-8 bytes.';return}
 lock($('change'),true);
 try{
  const result=await api('/user','PUT',{password},accessToken);
  if(!result.ok){
   if(result.status===401||result.status===403){clearSecrets();show(null,'The recovery session is no longer valid. Request a new link.',true)}
   else{status.textContent='Could not save this password. Try a different strong password or request a new link.'}
   return;
  }
  let signedOut=false;try{signedOut=(await api('/logout?scope=global','POST',undefined,accessToken)).ok}catch{}
  clearSecrets();
  show(null,signedOut?'Password updated. Return to ROTM and sign in with your new password. Other sessions will need to sign in again.':'Password updated. Return to ROTM and sign in with your new password. Existing sessions may remain active.');
 }catch{clearSecrets();show(null,'Connection interrupted. Try signing in with your new password first; if needed, request another reset.',true)}
 finally{lock($('change'),false)}
});
window.addEventListener('pagehide',clearSecrets);
window.addEventListener('pageshow',event=>{if(event.persisted){clearSecrets();show(null,'Request a fresh reset link to continue.',true)}});
