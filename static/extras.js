const panel = document.createElement('article')
panel.style.marginTop='18px'
panel.innerHTML=`<h2>Dependency explorer</h2>
Load a CycloneDX JSON file with dependency references to browse direct relationships.
<label>Software bill of materials<input type=file id=bom accept=".json"></label>
<select hidden id=component aria-label="Component"></select><div id=edges></div>
<hr><h2>Test evidence</h2>Compare two JUnit XML reports locally. Confirm both reports belong to the intended builds.
<div class=line><label>Before upgrade<input type=file id=before></label><label>After upgrade<input type=file id=after></label></div>
<button id=compareTests>Compare tests</button><p id=result></p>`
document.querySelector('main').append(panel)
$('bom').onchange=async e=>{
  const select=$('component')
  select.hidden=true
  $('edges').textContent=''
  try{
    const data=JSON.parse(await e.target.files[0].text())
    if(data.bomFormat!=='CycloneDX') throw Error()
    const all=[data.metadata?.component,...(data.components||[])].filter(Boolean)
    if(!all.length) throw Error()
    const refs=new Map(all.filter(c=>c['bom-ref']).map(c=>[c['bom-ref'],c]))
    const edges=new Map((data.dependencies||[]).map(d=>[d.ref,d.dependsOn]))
    const label=c=>c.name+' @ '+(c.version||'?')
    select.replaceChildren(...all.map((c,i)=>new Option(label(c),i)))
    select.onchange=()=>{
      const item=all[select.selectedIndex],links=edges.get(item['bom-ref'])
      $('edges').replaceChildren()
      if(!Array.isArray(links)||!links.length){
        $('edges').textContent=links?.length===0?'No declared dependencies.':'No relationship evidence.'
        return
      }
      for(const ref of links){
        const target=refs.get(ref), button=document.createElement('button')
        button.textContent='↳ '+(target?label(target):ref+' (unresolved)')
        button.disabled=!target
        button.onclick=()=>{ select.selectedIndex=all.indexOf(target);select.onchange() }
        $('edges').append(button)
      }
    }
    select.hidden=false
    select.onchange()
  }catch{$('edges').textContent='Choose a valid CycloneDX JSON inventory.'}
}
async function cases(id){
  const xml=await $(id).files[0].text()
  if(/<!DOCTYPE/i.test(xml)) throw Error()
  const doc=new DOMParser().parseFromString(xml,'application/xml')
  const tests=new Map()
  if(doc.querySelector('parsererror')) throw Error()
  for(const t of doc.querySelectorAll('testcase')){
    const key=[t.getAttribute('classname'),t.getAttribute('name')].join(' / ')
    if(!t.getAttribute('name')||tests.has(key)) throw Error()
    tests.set(key,t.querySelector('failure,error')?'failed':t.querySelector('skipped')?'skipped':'passed')
  }
  if(!tests.size) throw Error()
  return tests
}
$('compareTests').onclick=async()=>{
  try{
    const a=await cases('before'),b=await cases('after')
    const count=(map,state)=>[...map.values()].filter(x=>x===state).length
    const regressions=[...b.keys()].filter(k=>b.get(k)==='failed'&&a.get(k)!=='failed')
    const missing=[...a.keys()].filter(k=>!b.has(k))
    $('result').textContent=`Failures ${count(a,'failed')} → ${count(b,'failed')} · Skipped after upgrade ${count(b,'skipped')} · Missing ${missing.length} · New failures ${regressions.length} ${regressions.join(', ')}`
  }catch{$('result').textContent='Choose two JUnit XML reports with unique class and test names.'}
}
