const el = (id) => document.getElementById(id);
let latestSummary = null;

function riskColor(score){
  if(score >= 90) return '#ff5978';
  if(score >= 70) return '#ffb45e';
  if(score >= 40) return '#ffd36b';
  return '#55d7ff';
}

async function refresh(){
  try{
    const res = await fetch('/api/summary');
    if(!res.ok) throw new Error(`Summary failed: HTTP ${res.status}`);
    const data = await res.json();
    render(data);
  }catch(err){
    el('source-message').innerHTML = `<span class="error">Could not refresh:</span> ${escapeHtml(err.message || err)}`;
  }
}

async function clearUploads(){
  if(!confirm('Clear browser/manual uploads from this local project?')) return;
  el('upload-status').innerHTML = `<span class="spinner"></span> Clearing uploaded input files...`;
  try{
    const res = await fetch('/api/clear-uploads', {method:'POST'});
    if(!res.ok) throw new Error(`Clear failed: HTTP ${res.status}`);
    const payload = await res.json();
    el('upload-status').innerHTML = '<b>Uploads cleared.</b> Drag files again to analyze.';
    render(payload.summary);
  }catch(err){
    el('upload-status').innerHTML = `<span class="error">Clear failed:</span> ${escapeHtml(err.message || err)}`;
  }
}

function downloadReport(){
  const data = latestSummary || {};
  const blob = new Blob([JSON.stringify(data, null, 2)], {type:'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `cloudsentinelx-report-${new Date().toISOString().replace(/[:.]/g,'-')}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function uploadAndAnalyze(files){
  if(!files || !files.length) return;
  const form = new FormData();
  [...files].forEach(file => form.append('files', file));
  el('upload-status').innerHTML = `<span class="spinner"></span> Uploading and analyzing ${files.length} file(s)...`;
  try{
    const res = await fetch('/api/analyze-upload', {method:'POST', body: form});
    if(!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    const saved = payload.saved || [];
    const rejected = payload.rejected || [];
    const savedHtml = saved.map(s => `<li><b>${escapeHtml(s.filename)}</b> → ${escapeHtml(s.detected_kind)} • records: ${s.records_found || 0} • findings: ${s.findings_created || 0}</li>`).join('');
    const rejectedHtml = rejected.map(r => `<li><b>${escapeHtml(r.filename)}</b> rejected: ${escapeHtml(r.message || r.reason || 'Not parseable')}</li>`).join('');
    el('upload-status').innerHTML = `
      <div><b>Analysis complete.</b> ${saved.length} file(s) accepted${rejected.length ? `, ${rejected.length} rejected` : ''}.</div>
      ${savedHtml ? `<ul>${savedHtml}</ul>` : ''}
      ${rejectedHtml ? `<ul class="rejects">${rejectedHtml}</ul>` : ''}
    `;
    render(payload.summary);
  }catch(err){
    el('upload-status').innerHTML = `<span class="error">Upload failed:</span> ${escapeHtml(err.message || err)}`;
  }
}

function render(data){
  latestSummary = data;
  el('total-findings').textContent = data.total_findings ?? 0;
  el('total-events').textContent = data.total_cloudtrail_events ?? 0;
  el('avg-score').textContent = data.average_soc_score ?? 0;
  el('critical-high').textContent = `${data.critical_count ?? 0}/${data.high_count ?? 0}`;
  const loaded = data.sources_loaded || {};
  if((data.total_findings || 0) === 0 && (data.total_cloudtrail_events || 0) === 0){
    el('source-message').innerHTML = `No parseable AWS security output is loaded yet. Drag CloudTrail, Prowler, GuardDuty, or Security Hub output files below.`;
  } else {
    el('source-message').innerHTML = `Loaded <b>${loaded.cloudtrail_events||0}</b> CloudTrail events, <b>${loaded.cloudtrail_derived_findings||0}</b> CloudTrail-derived detections, <b>${loaded.prowler_findings||0}</b> Prowler findings, <b>${loaded.guardduty_findings||0}</b> GuardDuty findings, and <b>${loaded.securityhub_findings||0}</b> Security Hub findings.`;
  }
  renderDiagnostics(data.input_diagnostics || []);
  renderBars('service-bars', data.top_services || [], 'service');
  renderBars('event-bars', data.top_events || [], 'event');
  renderFindings(data.findings || []);
  renderAttackPath(data.findings || []);
  renderTimeline(data.attack_timeline || []);
  renderTechnical(data);
}

function renderDiagnostics(rows){
  const wrap = el('diagnostics');
  if(!rows.length){ wrap.innerHTML = '<p class="muted">No file diagnostics yet. Upload files to see parser-level status.</p>'; return; }
  wrap.innerHTML = rows.slice().reverse().map(row => {
    const cls = row.status === 'accepted' ? 'ok' : 'bad';
    return `<div class="diag ${cls}">
      <div><b>${escapeHtml(row.filename)}</b><span>${escapeHtml(row.detected_kind)}</span></div>
      <p>${escapeHtml(row.message || '')}</p>
      <small>Status: ${escapeHtml(row.status)} • Records: ${row.records_found || 0} • Findings: ${row.findings_created || 0}${row.saved_to ? ` • ${escapeHtml(row.saved_to)}` : ''}</small>
    </div>`;
  }).join('');
}

function renderBars(id, rows, key){
  const wrap = el(id); wrap.innerHTML='';
  const max = Math.max(1, ...rows.map(r => r.count));
  if(!rows.length){ wrap.innerHTML = '<p class="muted">No data yet.</p>'; return; }
  rows.forEach(r => {
    const pct = Math.max(7, Math.round((r.count/max)*100));
    wrap.innerHTML += `<div class="bar-row"><span>${escapeHtml(r[key])}</span><div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div><b>${r.count}</b></div>`;
  });
}

function renderFindings(findings){
  const wrap = el('findings'); wrap.innerHTML='';
  if(!findings.length){wrap.innerHTML='<p>No findings yet. Upload real CloudTrail/Prowler/GuardDuty/Security Hub output files. Templates and documentation files are rejected because they do not contain security records.</p>'; return;}
  findings.slice(0, 20).forEach(f => {
    const reasons = (f.score_reasons||[]).join(' • ');
    const evidence = (f.correlated_events || []).slice(0,3).map(e => `${e.event_time} ${e.event_name} ${e.source_ip || ''}`).join(' | ');
    wrap.innerHTML += `<article class="finding">
      <div class="score" style="--p:${f.soc_score};color:${riskColor(f.soc_score)}">${f.soc_score}</div>
      <div><h3>${escapeHtml(f.title)}</h3>
        <div class="meta"><span class="tag">${escapeHtml(f.source)}</span><span class="tag">${escapeHtml(f.service)}</span><span class="tag">${escapeHtml(f.severity)}</span><span class="tag">${escapeHtml(f.region)}</span></div>
        <p class="reasons">${escapeHtml(reasons || f.description || 'Risk-ranked finding')}</p>
        <p class="resource"><b>Resource:</b> ${escapeHtml(f.resource || 'Unknown')}</p>
        ${evidence ? `<p class="evidence"><b>Evidence:</b> ${escapeHtml(evidence)}</p>` : ''}
      </div>
    </article>`;
  });
}

function renderAttackPath(findings){
  const top = findings[0]; const wrap = el('attack-path');
  if(!top){ wrap.innerHTML = '<p>No attack path yet.</p>'; return; }
  const nodes = [top.service || 'AWS', top.resource || 'Resource', top.mitre_tactics?.[0] || top.risk || 'SOC investigation', top.remediation ? 'Remediate' : 'Review'];
  wrap.innerHTML = nodes.map((n,i)=>`<div class="node">${escapeHtml(n)}</div>${i<nodes.length-1?'<div class="arrow">→</div>':''}`).join('');
}

function renderTimeline(events){
  const wrap = el('timeline'); wrap.innerHTML='';
  if(!events.length){wrap.innerHTML='<p>No suspicious CloudTrail events detected yet.</p>'; return;}
  events.slice(0,50).forEach(e => {
    wrap.innerHTML += `<div class="timeline-item"><strong>${escapeHtml(e.event_name)}</strong><span>${escapeHtml(e.event_time)} • ${escapeHtml(e.user_name || e.principal_id || 'unknown')} • ${escapeHtml(e.source_ip || '')}</span></div>`;
  });
}

function renderTechnical(data){
  const tech = data.technical_summary || {};
  const output = {
    sources_loaded: data.sources_loaded,
    risk_model: tech.risk_model,
    supported_inputs: tech.supported_inputs,
    top_suspicious_api_calls_detected: tech.top_suspicious_api_calls_detected || [],
    highest_risk_resources: tech.highest_risk_resources || [],
    first_5_findings: (data.findings || []).slice(0,5).map(f => ({
      source: f.source,
      title: f.title,
      service: f.service,
      resource: f.resource,
      severity: f.severity,
      soc_score: f.soc_score,
      reasons: f.score_reasons,
      correlated_event_count: (f.correlated_events || []).length,
      remediation: f.remediation
    }))
  };
  el('technical-output').textContent = JSON.stringify(output, null, 2);
}

function setupDropZone(){
  const zone = el('drop-zone');
  const input = el('file-input');
  if(!zone || !input) return;
  zone.addEventListener('click', () => input.click());
  input.addEventListener('change', e => uploadAndAnalyze(e.target.files));
  ['dragenter','dragover'].forEach(eventName => zone.addEventListener(eventName, e => {
    e.preventDefault(); e.stopPropagation(); zone.classList.add('drag-over');
  }));
  ['dragleave','drop'].forEach(eventName => zone.addEventListener(eventName, e => {
    e.preventDefault(); e.stopPropagation(); zone.classList.remove('drag-over');
  }));
  zone.addEventListener('drop', e => uploadAndAnalyze(e.dataTransfer.files));
}

function setupButtons(){
  el('refresh-btn')?.addEventListener('click', refresh);
  el('clear-btn')?.addEventListener('click', clearUploads);
  el('report-btn')?.addEventListener('click', downloadReport);
}

function escapeHtml(value){return String(value ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));}
setupDropZone();
setupButtons();
refresh();
