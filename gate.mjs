import {openManifest,validateVersion} from './crypto.mjs';
const base=new URL('./',location.href);
let unlocked=null,controller=null;
const error=document.querySelector('#error'),input=document.querySelector('#password'),frame=document.querySelector('#workspace');
// Причина отказа словами оператора. «Пароль неверен» — только когда не подошёл сам пароль.
const REASONS={
  browser:'Здесь программа не откроется: встроенному окну приложения, приватной вкладке или старому браузеру не хватает нужных функций. Откройте адрес в обычном Chrome, Edge или Safari.',
  network:'Нет связи с сайтом. Проверьте интернет и повторите.',
  password:'Пароль неверен. Нажмите «Показать» и проверьте раскладку, большие буквы и лишние пробелы.',
  damaged:'Файлы программы пришли повреждёнными. Обновите страницу и повторите.',
  worker:'Пароль верный, но браузер не смог открыть программу. Обновите страницу. На iPhone и iPad может помочь обновление системы.',
};
class Refusal extends Error {constructor(reason){super(REASONS[reason]);this.reason=reason;}}
const refuse=reason=>{throw new Refusal(reason)};
async function load(path,options) {
  const response=await fetch(new URL(path,base),options).catch(()=>refuse('network'));
  if(!response.ok)refuse('network');
  return response;
}
function message(data) {
  return new Promise((resolve,reject)=>{
    const channel=new MessageChannel();
    const timer=setTimeout(()=>reject(new Error('Не удалось открыть защищённую сборку. Обновите страницу.')),30000);
    channel.port1.onmessage=({data})=>{clearTimeout(timer);
  channel.port1.close();
  data.ok?resolve(data):reject(new Error(data.error))};
    controller.postMessage(data,[channel.port2]);
  });
}
async function prepare(){
  if(!isSecureContext||!navigator.serviceWorker||!crypto.subtle)refuse('browser');
  await navigator.serviceWorker.register(new URL('vault-sw.js',base),{scope:base.pathname,type:'module',updateViaCache:'none'})
    .catch(async()=>{await load('vault-sw.js',{cache:'no-store'});refuse('browser')});
  await navigator.serviceWorker.ready;
  if(!navigator.serviceWorker.controller)await new Promise(resolve=>navigator.serviceWorker.addEventListener('controllerchange',resolve,{once:true}));
  controller=navigator.serviceWorker.controller;
}
let ready=prepare();
ready.catch(e=>{error.textContent=e.message});
navigator.serviceWorker?.addEventListener('message',event=>{
  if(event.data?.type==='restore'&&unlocked?.session===event.data.session)event.source.postMessage({type:'unlock',...unlocked});
});
navigator.serviceWorker?.addEventListener('controllerchange',()=>{controller=navigator.serviceWorker.controller});
document.querySelector('#unlock').addEventListener('submit',async event=>{
  event.preventDefault();
  error.textContent='';
  document.querySelector('#submit').disabled=true;
  try{
    // Не вышло при открытии страницы (пропала связь) — подготовка повторяется.
    await ready.catch(()=>(ready=prepare()));
    let version;
    const answer=await load('version.json',{cache:'no-store'});
    try{version=validateVersion(await answer.json())}catch{refuse('damaged')}
    const sealed=await (await load(`releases/${version.release}/${version.manifest.blob}`)).arrayBuffer().catch(()=>refuse('network'));
    const typed=input.value;
    input.value='';
    // Состав программы открывается здесь, до фонового потока: так известно, что именно не подошло.
    const key=await openManifest(version,sealed,typed).catch(failure=>refuse(failure.reason||'browser'));
    const session=[...crypto.getRandomValues(new Uint8Array(16))].map(n=>n.toString(16).padStart(2,'0')).join('');
    await message({type:'unlock',session,version,key}).catch(()=>refuse('worker'));
    unlocked={session,version,key};
    const localTest = base.hostname === '127.0.0.1' && location.hash.startsWith('#selftest=');
    const target = localTest ? 'selftest.html#' + location.hash.slice(10) : 'index.html';
    frame.src=new URL(`run/${session}/${target}`,base).href;
    frame.hidden=false;
  document.querySelector('#login').hidden=true;
  document.querySelector('#bar').hidden=false;
    // Окно программы шире телефона: страница показывается целиком, увеличить можно пальцами.
    if(screen.width<1000)viewport.content='width=1100';
  }catch(reason){error.textContent=reason instanceof Refusal?reason.message:REASONS.worker;
  }
  finally{input.value='';
  document.querySelector('#submit').disabled=false;
  }
});
const viewport=document.querySelector('meta[name=viewport]'),narrow=viewport.content;
const reveal=document.querySelector('#reveal');
function showPassword(visible){
  input.type=visible?'text':'password';
  reveal.textContent=visible?'Скрыть':'Показать';
}
reveal.addEventListener('click',()=>{showPassword(input.type==='password');input.focus();});
document.querySelector('#lock').addEventListener('click',async()=>{
  const session=unlocked?.session;
  unlocked=null;
  frame.src='about:blank';
  frame.hidden=true;
  if(session)await message({type:'lock',session}).catch(()=>{});
  document.querySelector('#login').hidden=false;
  document.querySelector('#bar').hidden=true;
  viewport.content=narrow;
  showPassword(false);
  input.focus();
});
export async function checkUpdate(){
  if(!unlocked)return;
  try{
    const current=validateVersion(await (await fetch(new URL('version.json',base),{cache:'no-store'})).json());
    if(current.release!==unlocked.version.release){document.querySelector('#update').hidden=false;
  document.querySelector('#refresh').hidden=false;
  }
  }catch{/* Keep the running, authenticated release when the network is unavailable. */}
}
setInterval(checkUpdate,60000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkUpdate()});
document.querySelector('#refresh').addEventListener('click',()=>{
  if(confirm('Сохраните проект перед обновлением. Обновить страницу?'))location.reload();
});
