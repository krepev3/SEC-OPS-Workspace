"use strict";
(() => {
  const root = document.querySelector('[data-heatmap-root]');
  if (!root) return;
  const find = (name) => document.querySelector(`[data-heatmap-${name}]`);
  const node = (tag, text = '', className = '') => { const item = document.createElement(tag); item.textContent = text; item.className = className; return item; };
  const date = (value, options = {}) => { const parsed = new Date(value || ''); return Number.isFinite(parsed.getTime()) ? new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kuala_Lumpur',dateStyle:'medium',timeStyle:'short',...options}).format(parsed)+' MYT' : 'Not reported'; };
  const shortDate = (value, daily = false) => new Intl.DateTimeFormat('en-GB', {timeZone:'Asia/Kuala_Lumpur', ...(daily ? {day:'2-digit',month:'short'} : {hour:'2-digit',minute:'2-digit',hour12:false})}).format(new Date(value));
  const dialog = find('dialog');
  const endpoint = '/api/honeypot/meercata/heatmap';
  let data = null, busy = false, timer = null, generation = 0, controller = null, gridScope = null;
  let selected = null, selectionGeneration = 0, selectionController = null, opener = null, nextBefore = null;
  function message(text, error = false) { find('status').textContent = text; find('status').dataset.state = error ? 'error' : 'ready'; }
  function unknownCards() {
    find('cards').replaceChildren();
    for (const priority of [1,2,3]) { const card = node('button','','priority-card'); card.type = 'button'; card.disabled = true; card.dataset.priority = priority; card.append(node('span',`P${priority} · Rule priority ${priority}`,'priority-card-label'),node('strong','—'),node('span','Awaiting receiver data','priority-card-note')); find('cards').append(card); }
  }
  function clearSensitive(text = 'Receiver data is unavailable.') {
    data = null; gridScope = null; unknownCards(); find('grid').replaceChildren(node('p',text,'priority-empty'));
    find('coverage').textContent = 'Accepted IDS alerts only. Missing receiver data does not establish an absence of alerts.';
    find('events').replaceChildren(); find('dialog-title').textContent = 'Priority alerts'; find('dialog-scope').textContent = '';
    find('dialog-status').textContent = ''; selected = null; nextBefore = null;
    if (dialog.open) dialog.close();
  }
  function unauthorized() {
    generation++; selectionGeneration++; controller?.abort(); selectionController?.abort(); busy = false;
    clearSensitive('Sign in through Administrator maintenance to view priority activity.');
    message('Administrator sign-in is required. Return to this page after signing in.',true);
    find('sensor').replaceChildren(new Option('All sensors','')); find('refresh').disabled = false;
    clearTimeout(timer); if (!document.hidden) timer = setTimeout(load,15000);
  }
  async function request(params, signal) {
    const response = await fetch(endpoint+'?'+new URLSearchParams(params),{credentials:'same-origin',cache:'no-store',signal});
    if (response.status === 401) { unauthorized(); return null; }
    const payload = await response.json();
    if (!response.ok) {
      const error = new Error(payload.message || 'Priority activity could not be loaded.');
      error.status = response.status;
      throw error;
    }
    if (!Array.isArray(payload.rows) || !Array.isArray(payload.buckets) || !Array.isArray(payload.sensors)) throw new Error('Incomplete priority activity response.');
    return payload;
  }
  function intensity(count, maximum) { return count > 0 && maximum > 0 ? Math.min(4,Math.max(1,Math.ceil(Math.log1p(count)/Math.log1p(maximum)*4))) : 0; }
  function render() {
    if (!data) return;
    const focus = document.activeElement?.closest('.priority-cell');
    const focusKey = focus && {priority:focus.dataset.priority,bucket:focus.dataset.bucket};
    const filter = find('sensor'), sensor = filter.value;
    filter.replaceChildren(new Option('All sensors', ''), ...data.sensors.map(id => new Option(id, id)));
    if (data.sensors.includes(sensor)) filter.value = sensor;
    if (!data.configured && !data.archivedSensorIds?.length) {
      clearSensitive('Awaiting connection. No sensor has been provisioned for this receiver.');
      message('No configured sensors. Priority counts will appear after sensor provisioning and accepted delivery.'); return;
    }
    find('cards').replaceChildren();
    for (const row of data.rows) {
      const card = node('button','','priority-card'); card.type = 'button'; card.dataset.priority = row.priority;
      card.setAttribute('aria-label',`Inspect P${row.priority}: ${row.total} accepted alerts in this view`);
      card.append(node('span',`P${row.priority} · Rule priority ${row.priority}`,'priority-card-label'),node('strong',Number(row.total).toLocaleString()),node('span','Accepted alerts · Inspect ↗','priority-card-note'));
      card.addEventListener('click',()=>openSelection(row.priority,null,card)); find('cards').append(card);
    }
    const wrap = find('grid'), scope = JSON.stringify([data.window,sensor]), previousScroll = wrap.scrollLeft;
    const keepScroll = gridScope === scope && wrap.scrollWidth-wrap.clientWidth-previousScroll > 4;
    wrap.replaceChildren();
    const table = node('table','','priority-table'); table.style.minWidth = `${Math.max(620,86+data.buckets.length*40)}px`; const caption = node('caption',`${date(data.start)} – ${date(data.end)}. Select a cell for supporting alerts. Current hour/day is partial. Scroll horizontally to see all buckets.`); table.append(caption);
    const head = node('thead'), header = node('tr'); const corner = node('th','Priority'); corner.scope = 'col'; header.append(corner);
    data.buckets.forEach((bucket,index) => { const th = node('th'); th.scope = 'col'; th.dataset.partial = String(bucket.partial); th.append(node('span',shortDate(bucket.start,data.window !== '24h'))); if (data.window === '24h') th.append(node('small',new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Kuala_Lumpur',day:'2-digit',month:'short'}).format(new Date(bucket.start)))); if (bucket.partial) th.append(node('small','Partial')); header.append(th); });
    head.append(header); table.append(head); const body = node('tbody');
    for (const row of data.rows) {
      const tr = node('tr'), heading = node('th',`P${row.priority}`); heading.scope = 'row'; heading.dataset.priority = row.priority; tr.append(heading);
      row.counts.forEach((count,index) => {
        const td = node('td'), button = node('button',String(count),'priority-cell'); button.type = 'button';
        button.dataset.priority = row.priority; button.dataset.bucket = index; button.dataset.intensity = intensity(count,data.maximum);
        button.title = `P${row.priority} · ${date(data.buckets[index].start)} – ${date(data.buckets[index].end)} · ${count} accepted alerts`;
        button.setAttribute('aria-label',button.title+' · Open event evidence');
        button.addEventListener('click',()=>openSelection(row.priority,index,button));
        button.addEventListener('keydown',(event) => { const delta = {ArrowLeft:[0,-1],ArrowRight:[0,1],ArrowUp:[-1,0],ArrowDown:[1,0]}[event.key]; if (!delta) return; const target = root.querySelector(`.priority-cell[data-priority="${row.priority+delta[0]}"][data-bucket="${index+delta[1]}"]`); if (target) { event.preventDefault(); target.focus(); target.scrollIntoView({block:'nearest',inline:'nearest'}); } });
        td.append(button); tr.append(td);
      }); body.append(tr);
    }
    table.append(body); wrap.append(table); wrap.scrollLeft = keepScroll ? previousScroll : wrap.scrollWidth; gridScope = scope;
    const exclusions = [data.unknownTime ? `${data.unknownTime} stored P1–P3 alerts have no usable timezone-aware detection timestamp` : '',data.futureTime ? `${data.futureTime} stored P1–P3 alerts have a future detection time` : ''].filter(Boolean);
    find('coverage').textContent = `${data.basis} ${data.coverage}${exclusions.length ? ' Excluded: '+exclusions.join('; ')+'.' : ''} This view is independent of the event-history filters and pagination below.`;
    message(`${data.total.toLocaleString()} accepted P1–P3 alerts in view · Updated ${date(data.generatedAt)}${data.total ? '' : ' · No stored alerts match this time window and sensor'}`);
    if (focusKey && !dialog.open) root.querySelector(`.priority-cell[data-priority="${focusKey.priority}"][data-bucket="${focusKey.bucket}"]`)?.focus({preventScroll:true});
  }
  async function load() {
    if (busy || document.hidden) return;
    busy = true; clearTimeout(timer); const current = ++generation; controller = new AbortController(); find('refresh').disabled = true;
    const params = {window:find('window').value,sensor:find('sensor').value};
    try {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(12000)]);
      let result;
      try {
        result = await request(params, signal);
      } catch (error) {
        // A deleted sensor with no saved alerts is unknown to the receiver.
        if (!params.sensor || error.status !== 400 || error.message !== 'Unknown sensor.') throw error;
      }
      if (current !== generation) return;
      if (params.sensor && !result?.sensors.includes(params.sensor)) {
        // Archived counts still exist. Fetch the aggregate before switching labels.
        find('sensor').value = '';
        result = await request({...params, sensor: ''}, signal);
      }
      if (!result || current !== generation) return;
      data = result;
      render();
    }
    catch (error) { if (current !== generation) return; clearSensitive('Priority activity is unavailable. Refresh to try again.'); message(error.name === 'TimeoutError' ? 'The priority activity request timed out.' : error.message,true); }
    finally { if (current === generation) { busy = false; find('refresh').disabled = false; if (!document.hidden) timer = setTimeout(load,15000); } }
  }
  function eventCard(item) {
    const alert = item.event.alert, article = node('article','','honeypot-event'); article.dataset.priority = alert.severity;
    article.append(node('p',`${item.sensor} · Detection ${date(alert.timestamp)} · Received ${date(item.received)}`,'honeypot-event-meta'),node('h3',`P${alert.severity} · ${alert.signature}`));
    const address = (ip,port) => ip ? (ip.includes(':') ? `[${ip}]` : ip)+(port !== null ? ':'+port : '') : 'Unknown address';
    article.append(node('p',`${address(alert.src_ip,alert.src_port)} → ${address(alert.dest_ip,alert.dest_port)} · ${alert.proto}`),node('p',`${alert.category} · Reported action: ${alert.action} · ${item.event.interface}`));
    const details = node('details'); details.append(node('summary','Event evidence'),node('pre',JSON.stringify(item,null,2))); article.append(details); return article;
  }
  function openSelection(priority,bucket,button) {
    if (!data?.configured && !data?.archivedSensorIds?.length) return;
    opener = button; selected = {priority:String(priority),bucket:bucket === null ? '' : String(bucket),window:data.window,sensor:find('sensor').value,anchor:data.generatedAt}; nextBefore = null;
    find('dialog-title').textContent = `P${priority} · ${bucket === null ? 'Alerts in selected view' : 'Alerts in time bucket'}`;
    const period = bucket === null ? {start:data.start,end:data.end} : data.buckets[bucket];
    find('dialog-scope').textContent = `${date(period.start)} – ${date(period.end)} · ${selected.sensor || 'All sensors'}`;
    find('events').replaceChildren(); find('older').hidden = true; find('newest').hidden = true;
    if (!dialog.open) dialog.showModal(); dialog.scrollTop = 0; void loadSelection();
  }
  async function loadSelection(before = '') {
    if (!selected || document.hidden) return;
    const current = ++selectionGeneration; selectionController?.abort(); selectionController = new AbortController();
    find('dialog-status').textContent = 'Loading accepted alerts…'; find('older').disabled = true; find('newest').disabled = true;
    try {
      const payload = await request({...selected,before,limit:'50'},AbortSignal.any([selectionController.signal,AbortSignal.timeout(12000)]));
      if (!payload || current !== selectionGeneration || !selected) return;
      const selection = payload.selection; if (!selection || !Array.isArray(selection.events)) throw new Error('Selection response unavailable.');
      find('events').replaceChildren(); for (const item of selection.events) find('events').append(eventCard(item));
      if (!selection.events.length) find('events').append(node('p','No accepted alerts in this selection. This does not establish complete sensor coverage.','priority-empty'));
      find('dialog-status').textContent = `${selection.total.toLocaleString()} accepted alerts in this selection · Showing ${selection.events.length}${before ? ' older records' : ' newest records'}. Detection time and arrival time are shown separately.`;
      nextBefore = selection.nextBefore; find('older').hidden = !nextBefore; find('newest').hidden = !before;
    } catch (error) { if (current !== selectionGeneration) return; find('events').replaceChildren(); find('dialog-status').textContent = error.message || 'Selection could not be loaded.'; find('older').hidden = true; }
    finally { if (current === selectionGeneration) { find('older').disabled = false; find('newest').disabled = false; } }
  }
  find('older').addEventListener('click',()=>void loadSelection(nextBefore || '')); find('newest').addEventListener('click',()=>void loadSelection());
  find('close').addEventListener('click',()=>dialog.close());
  dialog.addEventListener('close',()=>{selectionGeneration++;selectionController?.abort();selected=null;(opener?.isConnected ? opener : find('refresh')).focus();});
  dialog.addEventListener('click',(event)=>{if(event.target!==dialog)return;const rect=dialog.getBoundingClientRect();if(event.clientX<rect.left||event.clientX>rect.right||event.clientY<rect.top||event.clientY>rect.bottom)dialog.close();});
  function changeView(event) { event?.preventDefault(); generation++;controller?.abort();busy=false;clearTimeout(timer);find('refresh').disabled=false;clearSensitive('Loading priority activity for the selected view…');message('Loading priority activity…');void load(); }
  find('form').addEventListener('submit',changeView); find('window').addEventListener('change',changeView);find('sensor').addEventListener('change',changeView);
  document.querySelector('[data-receiver-manager]')?.addEventListener('meercata-changed', changeView);
  function hide() { clearTimeout(timer);generation++;selectionGeneration++;controller?.abort();selectionController?.abort();busy=false;find('refresh').disabled=false;clearSensitive('Return to this tab to refresh priority activity.'); }
  document.addEventListener('visibilitychange',()=>{if(document.hidden)hide();else void load();});window.addEventListener('pagehide',hide);window.addEventListener('pageshow',()=>void load());
  unknownCards();void load();
})();
