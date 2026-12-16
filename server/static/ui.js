'use strict';
const $=id=>document.getElementById(id), date=t=>new Date(t*1000).toLocaleString('zh-CN',{hour12:false});
let key='', state, historyView=false, busy=false;
async function api(data){
  const r=await fetch('/admin',{method:data?'POST':'GET',headers:{Authorization:'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify(data)});
  const result=await r.json();
  if(!r.ok) throw Error(result.error||'请求失败');
  return result;
}
function el(tag,txt){
  const element=document.createElement(tag);
  element.textContent=txt;
  return element;
}
function render(){
  const {live,nodes,grants,events,roles,checked,now}=state;
  $('health').textContent=live?'● 已同步 · '+date(checked):'控制器未连接 · 在线状态未知，设备撤销需等待同步';
  const active=g=>!g.disabled&&g.until>now;
  $('metrics').replaceChildren();
  for(const [name,count] of [['在线设备',live?nodes.filter(n=>n.online).length:'—'],['有效授权',grants.filter(active).length],['七天内到期',grants.filter(g=>active(g)&&g.until-now<=604800).length]]){
    const box=el('div',name);box.append(el('strong',count));$('metrics').append(box);
  }
  $('staff').classList.toggle('active',!historyView);
  $('log').classList.toggle('active',historyView);
  const header=el('tr','');
  for(const col of historyView?['时间','员工','最近 200 条记录']:['员工 / 权限','授权 · 尾号','设备 / 指纹尾号','连接状态','到期时间','操作']) header.append(el('th',col));
  $('head').replaceChildren(header);
  $('rows').replaceChildren();
  function row(cols){
    if(!cols.join(' ').toLowerCase().includes($('find').value.trim().toLowerCase())) return;
    const tr=el('tr','');
    for(const c of cols) tr.append(el('td',c));
    $('rows').append(tr);
    return tr;
  }
  if(historyView){
    for(const e of events) row([date(e.at),e.person,e.action]);
  }else for(const g of grants){
    const matches=nodes.filter(n=>n.gid===g.id);
    const status=g.pending?'解绑中':g.disabled?'已停用':g.until<=now?'已过期':g.device?'已绑定':'待激活';
    const device=matches.map(n=>[n.name,...n.ips].join(' ')).join('、');
    const online=!live?'未知':matches.some(n=>n.online)?'🟢 在线':matches.length?'离线':'未注册';
    const tr=row([g.person+' / '+roles[g.role],status+' · '+g.suffix,device+' '+(g.device||'—'),online,date(g.until)]);
    if(!tr) continue;
    const cell=el('td','');tr.append(cell);
    function action(op,label,tip){
      const btn=el('button',label);
      if(op==='disable')btn.className='danger';
      btn.onclick=()=>{if(confirm(g.person+'：'+tip)) mutate({op,id:g.id})};
      cell.append(btn);
    }
    if(active(g))action('disable','停用','立即禁止激活，并在同步时删除设备？');
    if(g.device&&!g.pending)action('unbind','解绑','作废旧码并删除设备？解绑后需要重新发码。');
    if(!g.device&&g.until>now)action('reissue','重新发码','作废原码并启用新码？');
  }
  $('empty').textContent=$('rows').children.length?'':$('find').value?'没有匹配项':historyView?'暂无操作记录':'还没有员工授权，点击「新建授权」开始。';
}
async function refresh(){state=await api();render()}
$('login').onsubmit=async e=>{
  e.preventDefault();key=$('token').value.trim();
  try{await refresh();$('login').hidden=true;$('home').hidden=$('logout').hidden=false;$('token').value=''}
  catch(err){key='';$('error').textContent=err.message}
};
$('logout').onclick=()=>location.reload();
$('find').oninput=render;
for(const id of ['staff','log'])$(id).onclick=()=>{historyView=id==='log';$('find').value='';render()};
$('new').onclick=()=>{$('create').reset();$('create').hidden=false;$('result').hidden=true;$('modal').showModal()};
$('close').onclick=()=>$('modal').close();
$('modal').onclose=()=>{$('secret').textContent=''};
$('copy').onclick=async()=>{
  try{await navigator.clipboard.writeText($('secret').textContent);$('copy').textContent='已复制'}
  catch{alert('请选中激活码手动复制')}
};
async function mutate(data){
  if(busy)return;
  busy=true;
  try{
    const r=await api(data);
    if(r.code){
      $('create').hidden=true;$('result').hidden=false;
      $('secret').textContent=r.code;$('copy').textContent='复制激活码';
      if(!$('modal').open)$('modal').showModal();
    }
    await refresh();
  }catch(e){alert(e.message)}finally{busy=false}
}
$('create').onsubmit=e=>{
  e.preventDefault();
  const data=Object.fromEntries(new FormData(e.target));
  mutate({...data,days:Number(data.days),op:'create'});
};
setInterval(()=>{if(key&&!busy&&!$('home').hidden)refresh().catch(()=>{state.live=false;render();$('health').textContent='无法刷新，当前显示上次记录'})},15000);
