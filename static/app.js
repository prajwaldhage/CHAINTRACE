const $ = id => document.getElementById(id)
const esc = v => String(v ?? '—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
const states = ['exposed','reachable','unknown','dormant','fixed']
let report, saved
async function post(data){
  const r = await fetch('/reviews',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
  if(!r.ok) throw Error('Check input format and size (2 MB maximum).')
  return r.json()
}
async function loadDemo(){
  display(await post(await (await fetch('/demo')).json()),'Fictional demo')
}
function openBox(){$('box').showModal()}
async function compare(){
  try{
    const read = async id => JSON.parse(await $(id).files[0].text())
    display(await post({base:await read('base'),head:await read('head'),save:true}),'Imported evidence')
    $('box').close()
  }catch(e){alert('Select two valid snapshot files for the same project. '+e.message)}
}
async function showHistory(){
  saved=await (await fetch('/reviews')).json()
  $('history').innerHTML=saved.map((r,i)=>`<button onclick="display(saved[${i}],'Saved review');$('archive').close()">${esc(r.project)} · ${esc(r.head)} · ${r.gate}</button>`).join('') || 'No imports yet.'
  $('archive').showModal()
}
function display(r,label){
  report=r
  $('source').textContent=label.toUpperCase()
  $('repo').textContent=r.project+'   /   '+r.base+'  →  '+r.head
  $('stats').innerHTML=states.map(s=>`<article class="${s}">${s.toUpperCase()}<strong>${r.rows.filter(f=>f.status===s).length}</strong></article>`).join('')
  const awake=r.rows.filter(f=>f.awake)
  $('gate').innerHTML=`<div class=line><span>◆</span><b>Risk Awakening</b> · ${awake.length} changed at the same version <div class="push badge ${r.gate}">Merge · ${r.gate}</div></div>`+
    awake.map(f=>`<div>${esc(f.name)} @ ${esc(f.version)} &nbsp; / &nbsp; dormant → ${f.status}</div>`).join('')+
    r.missing.map(m=>'<div>Missing from head · '+esc(m.join(' / '))+'</div>').join('')
  $('filter').innerHTML=['All findings',...states].map(s=>'<option>'+s+'</option>').join('')
  list()
}
function list(){
  const choices=report.rows.map((f,i)=>i).filter(i=>!$('filter').selectedIndex || report.rows[i].status===$('filter').value)
  $('queue').innerHTML=choices.map(i=>{
    const f=report.rows[i]
    return `<button class=row id="r${i}" onclick="inspect(${i})"><span><b>${esc(f.name)}</b><small>${esc(f.id)} · ${esc(f.version)}</small></span><span class="${f.status}">${f.status}</span><b>${f.score??'—'}</b></button>`
  }).join('') || 'No matching findings.'
  if(choices.length) inspect(choices[0])
  else $('detail').textContent='Select a different filter to see evidence.'
}
function inspect(i){
  document.querySelectorAll('.row').forEach(b=>b.classList.toggle('active',b.id==='r'+i))
  const f=report.rows[i]
  $('detail').innerHTML=`<small>REPORTED EVIDENCE / ${esc(f.id)}</small><h2>${esc(f.name)}</h2>
  <p>${f.previous} → <b class="${f.status}">${f.status}</b> · Priority ${f.score??'unscored'}</p>
  ${f.path.map(x=>'<div class=node>'+esc(x)+'</div>').join('')||'No evidence provided'}
  <p><small>CVSS ${esc(f.cvss)} · EPSS ${esc(f.epss)} · KEV ${esc(f.kev)}</small></p>
  <hr><h2>FixLab</h2>${f.status==='fixed'?'Reported fixed':f.upgrade?'Suggested in report · '+esc(f.version)+' → '+esc(f.upgrade)+'<br>Compatibility unverified.':'No upgrade evidence.'}
  <nav><button onclick="simulate(${i})">Simulate resolution</button></nav><p id=sim></p>`
}
function simulate(i){
  const others=report.rows.filter((_,j)=>j!==i)
  $('sim').textContent='What if fixed? '+others.filter(f=>f.status==='exposed').length+' exposed findings would remain. Original review unchanged.'
}
function save(data,name){
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}))
  a.download=name+'.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
async function sbom(input){
  try{save(await post({pins:await input.files[0].text()}),'bom')}
  catch{alert('Use exact pins such as flask==3.1.3, one per line.')}
  input.value=''
}
function sarif(){
  save({version:'2.1.0',runs:[{tool:{driver:{name:'ChainTrace'}},results:report.rows.filter(f=>f.status!=='fixed').map(f=>({
    ruleId:f.id,level:f.status==='exposed'?'error':f.status==='dormant'?'note':'warning',
    message:{text:f.name+' '+f.version+' · '+f.status+' · '+f.path.join(' → ')}
  }))}]},'review.sarif')
}
function vex(){
  const timestamp=new Date().toISOString()
  save({'@context':'https://openvex.dev/ns/v0.2.0','@id':'urn:uuid:'+crypto.randomUUID(),author:'ChainTrace local draft',timestamp,version:1,
    statements:report.rows.map(f=>({vulnerability:{name:f.id},products:[{'@id':'pkg:pypi/'+f.name.toLowerCase().replace(/[-_.]+/g,'-')+'@'+f.version}],
      status:({fixed:'fixed',exposed:'affected'})[f.status]||'under_investigation',
      ...(f.status==='exposed'?{action_statement:'Review evidence and validate remediation before release.'}:{})}))},'draft.openvex')
}
loadDemo().catch(e=>$('repo').textContent=e.message)
