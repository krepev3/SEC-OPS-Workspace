"use strict";
(() => {
  const root = document.querySelector('.honeypot-page');
  if (!root) return;
  const find = (name) => root.querySelector('[data-receiver-' + name + ']');
  const form = find('filters');
  const dates = new Intl.DateTimeFormat('en-GB', {timeZone: 'Asia/Kuala_Lumpur', dateStyle: 'medium', timeStyle: 'medium'});
  const date = (value) => value && Number.isFinite(Date.parse(value)) ? dates.format(new Date(value)) + ' MYT' : 'Not reported';
  const logDates = new Intl.DateTimeFormat('en-GB', {timeZone: 'Asia/Kuala_Lumpur', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false});
  let before = '', nextBefore = null, timer = null, historyRequest = null;
  const node = (tag, text, className) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    if (className) element.className = className;
    return element;
  };
  const clearSensitive = () => {
    historyRequest?.abort();
    finishMove(false);
    suppressClick = null;
    dismissManager();
    closePortal();
    closeNetwork();
    find('network-summary').textContent = 'View details';
    find('events').replaceChildren();
    for (const id of devices.keys()) removeDevice(id);
    clearMapView();
    map.hidden = true;
    find('collector-name').textContent = '';
    find('summary').textContent = 'Sensor status unavailable';
    find('links').replaceChildren();
    find('sensor').replaceChildren(new Option('All sensors', ''));
    readings.clear();
    find('total').textContent = 'Unavailable'; find('older').hidden = true;
    for (const name of ['endpoint', 'hostname', 'server-hostname']) {
      const field = find(name); if (field) field.textContent = 'Unavailable';
    }
  };
  const endpoint = (ip, port) => ip ? (ip.includes(':') ? '[' + ip + ']' : ip) + (port !== null && port !== undefined ? ':' + port : '') : 'Unknown';
  function logRow(item, opened, rawOpened) {
    const event = item.event, alert = event.event === 'ids-alert' ? event.alert : null;
    const row = node('details', undefined, 'honeypot-event honeypot-log-row');
    const key = item.sensor + '/' + item.event_id;
    row.dataset.eventKey = key;
    row.open = opened.has(key);
    if (alert) row.dataset.priority = String(alert.severity);
    else row.dataset.health = event.current.status;
    const label = alert ? 'P' + alert.severity : 'Health';
    const description = alert ? alert.signature : 'Health: ' + event.current.status + ' · ' + event.reason;
    const network = alert ? endpoint(alert.src_ip, alert.src_port) + ' → ' + endpoint(alert.dest_ip, alert.dest_port) : '—';
    const summary = node('summary', undefined, 'honeypot-log-summary');
    summary.setAttribute('aria-label', 'Received ' + date(item.received) + ' · ' + item.sensor + ' · ' + label + ' · ' + description + ' · ' + network);
    const arrow = node('span', '›', 'honeypot-log-chevron'); arrow.setAttribute('aria-hidden', 'true');
    const received = node('time', item.received && Number.isFinite(Date.parse(item.received)) ? logDates.format(new Date(item.received)) : 'Not reported', 'honeypot-log-time');
    if (item.received && Number.isFinite(Date.parse(item.received))) received.dateTime = item.received;
    received.title = 'Received ' + date(item.received);
    const sensor = node('span', item.sensor, 'honeypot-log-sensor'); sensor.title = item.sensor;
    const badge = node('span', label, 'honeypot-log-level');
    const message = node('span', description, 'honeypot-log-message'); message.title = description;
    const addresses = node('span', network, 'honeypot-log-network'); addresses.title = network;
    summary.append(arrow, received, sensor, badge, message, addresses); row.append(summary);

    const body = node('div', undefined, 'honeypot-log-body');
    const fields = [
      [alert ? 'Detection time' : 'Reported time', alert && !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(alert.timestamp) ? 'Unavailable: detection timestamp has no timezone' : date(alert ? alert.timestamp : event.generated_utc)],
      ['Received time', date(item.received)], ['Sensor', item.sensor]
    ];
    if (alert) fields.push(['Priority', label], ['Rule ID', alert.signature_id], ['Interface', event.interface],
      ['Signature', alert.signature], ['Category', alert.category], ['Protocol', alert.proto],
      ['Source', endpoint(alert.src_ip, alert.src_port)], ['Destination', endpoint(alert.dest_ip, alert.dest_port)], ['Reported action', alert.action]);
    else fields.push(['Reported status', event.current.status], ['Reason', event.reason],
      ['Previous status', event.previous?.status || 'Not reported'], ['Affected checks', event.affected_checks.map(check => check.id + ': ' + check.status + ' · ' + check.summary).join('\n') || 'None reported']);
    fields.push(['Sequence', event.sequence], ['Event ID', item.event_id]);
    const list = node('dl', undefined, 'honeypot-log-fields');
    for (const [name, value] of fields) {
      const field = node('div'); field.append(node('dt', name), node('dd', value === null || value === undefined ? 'Not reported' : String(value))); list.append(field);
    }
    body.append(list);
    const evidence = node('details', undefined, 'honeypot-log-evidence'); evidence.open = rawOpened.has(key);
    evidence.append(node('summary', 'Raw event JSON'), node('pre', JSON.stringify(item, null, 2))); body.append(evidence);
    row.append(body); return row;
  }
  function renderHistory(events) {
    const history = find('events');
    const opened = new Set(), rawOpened = new Set();
    for (const row of history.querySelectorAll('.honeypot-log-row[open]')) {
      opened.add(row.dataset.eventKey);
      if (row.querySelector('.honeypot-log-evidence[open]')) rawOpened.add(row.dataset.eventKey);
    }
    const active = document.activeElement;
    const focusedKey = active?.closest('.honeypot-log-row')?.dataset.eventKey;
    const focusedEvidence = active?.parentElement?.classList.contains('honeypot-log-evidence');
    const scrollTop = history.scrollTop, scrollLeft = history.scrollLeft;
    history.replaceChildren();
    const header = node('div', undefined, 'honeypot-log-header'); header.setAttribute('aria-hidden', 'true');
    for (const [label, className] of [['', ''], ['Received · MYT', ''], ['Sensor', 'honeypot-log-sensor'], ['Level', ''], ['Message', ''], ['Source → destination', 'honeypot-log-network']]) header.append(node('span', label, className));
    history.append(header);
    let focusedRow = null;
    for (const item of events) {
      const row = logRow(item, opened, rawOpened); history.append(row);
      if (row.dataset.eventKey === focusedKey) focusedRow = row;
    }
    if (!events.length) history.append(node('p', 'No accepted events match these filters.'));
    if (focusedRow) focusedRow.querySelector(focusedEvidence ? '.honeypot-log-evidence > summary' : '.honeypot-log-summary').focus({preventScroll: true});
    history.scrollTop = scrollTop; history.scrollLeft = scrollLeft;
  }
  const rateLabels = {
    healthy: 'Healthy', warning: 'Warning', critical: 'Critical', baseline: 'Sampling',
    idle: 'No traffic', waiting: 'Awaiting report', stale: 'Stale', revoked: 'Revoked',
    unavailable: 'Unavailable', offline: 'Connection lost', loading: 'Checking'
  };
  const number = new Intl.NumberFormat('en-GB');
  const percent = value => value > 0 && value < 0.0001 ? '<0.0001%' : value.toFixed(4) + '%';
  let readings = new Map(), fallback = 'loading', expiry, captureTimer, captureRequest;
  const canvas = find('canvas'), links = find('links'), sensors = find('sensors');
  const inspector = find('dialog'), inspectorRate = find('inspector-rate');
  const networkDialog = find('network-dialog'), networkSensor = find('network-sensor');
  const devices = new Map();
  let inspected = null, linkFrame = null;

  const viewport = find('viewport'), globe = find('globe'), portal = find('portal');
  const resetLayout = find('reset');
  const storageKey = 'secops.honeypot.positions.v1';
  let drag = null, suppressClick = null;
  const slots = new WeakMap([[globe, 'external'], [portal, 'receiver']]);
  const verticalMap = () => getComputedStyle(canvas).flexDirection === 'column';
  const slot = (button, vertical = verticalMap()) => (vertical ? 'narrow/' : 'wide/') + slots.get(button);
  const clamp = value => Math.max(0, Math.min(1, value));
  const positions = new Map();
  try {
    for (const [id, pair] of JSON.parse(sessionStorage.getItem(storageKey) || '[]')) {
      if (typeof id === 'string' && Array.isArray(pair) && pair.length === 2 &&
          pair.every(n => Number.isFinite(n) && clamp(n) === n)) positions.set(id, pair);
    }
  } catch { /* Storage is optional. The current map still works. */ }

  // Keep names, network details and readings out of browser storage.
  async function sensorSlot(button, sensor) {
    const name = sensor.id + '/' + sensor.interface;
    slots.set(button, name);
    if (!window.crypto?.subtle) return;
    const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(name)).catch(() => null);
    if (!bytes) return;
    if (!button.isConnected) return;
    const id = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
    for (const prefix of ['wide/', 'narrow/']) {
      if (positions.has(prefix + name)) {
        positions.set(prefix + id, positions.get(prefix + name));
        positions.delete(prefix + name);
      }
    }
    slots.set(button, id);
    scheduleLinks();
  }
  function saveLayout() {
    const saved = [...positions].filter(([key]) => /^(wide|narrow)\/(external|receiver|[0-9a-f]{64})$/.test(key));
    try {
      if (saved.length) sessionStorage.setItem(storageKey, JSON.stringify(saved.slice(-68)));
      else sessionStorage.removeItem(storageKey);
    } catch { /* Session storage can be disabled. */ }
    scheduleLinks();
  }
  // Layout and saved positions use unscaled map coordinates. The outer space
  // determines the real scroll range, even when the map is smaller than 100%.
  const map = find('map'), space = find('space'), locate = find('locate');
  const expand = find('expand'), expanded = find('expanded'), fitButton = find('fit');
  const zoomIn = find('zoom-in'), zoomOut = find('zoom-out'), zoomValue = find('zoom-value');
  let zoom = 1, fitting = false, pan = null;
  const maxZoom = 2.5;
  const minZoom = () => Math.min(.25, fitZoom());
  function fitZoom() {
    return Math.min(1, viewport.clientHeight / canvas.offsetHeight, viewport.clientWidth / canvas.offsetWidth);
  }
  function sizeMap() {
    if (map.hidden || !viewport.clientWidth || !viewport.clientHeight) return;
    // Some browsers include the scrollbar in 100cqw. Use the usable width
    // to avoid a horizontal scroll bar at normal scale.
    canvas.style.setProperty('--map-width', viewport.clientWidth + 'px');
    if (fitting) zoom = fitZoom();
    fitButton.classList.toggle('is-fitting', fitting);
    const width = Math.ceil(canvas.offsetWidth * zoom), height = Math.ceil(canvas.offsetHeight * zoom);
    space.style.width = width + 'px';
    space.style.height = height + 'px';
    canvas.style.transform = 'scale(' + zoom + ')';
    viewport.toggleAttribute('data-scrollable', width > viewport.clientWidth || height > viewport.clientHeight);
    const label = Math.round(zoom * 100) + '%';
    if (zoomValue.textContent !== label) zoomValue.textContent = label;
    zoomIn.disabled = zoom >= maxZoom;
    zoomOut.disabled = zoom <= minZoom();
  }
  function setZoom(value, point = null, fit = false) {
    if (map.hidden || drag || pan) return;
    const view = viewport.getBoundingClientRect(), old = canvas.getBoundingClientRect();
    const x = point?.clientX ?? view.left + viewport.clientWidth / 2;
    const y = point?.clientY ?? view.top + viewport.clientHeight / 2;
    const localX = (x - old.left) / old.width, localY = (y - old.top) / old.height;
    // A narrow screen can still show a useful overview of a large inventory.
    // Preserve a manually arranged map and return to the usual layout on zoom.
    canvas.classList.toggle('overview', fit && devices.size >= 14 && resetLayout.disabled);
    fitting = fit;
    zoom = Math.max(minZoom(), Math.min(maxZoom, value));
    sizeMap();
    // Keep the same map point under the wheel or in the centre of the view.
    const next = canvas.getBoundingClientRect();
    viewport.scrollBy(next.left + localX * next.width - x, next.top + localY * next.height - y);
    scheduleLinks();
  }
  function zoomStep(direction) {
    const round = direction > 0 ? Math.floor : Math.ceil;
    setZoom((round(zoom * 4) + direction) / 4);
  }
  zoomIn.addEventListener('click', () => zoomStep(1));
  zoomOut.addEventListener('click', () => zoomStep(-1));
  find('zoom-reset').addEventListener('click', () => setZoom(1));
  fitButton.addEventListener('click', () => {
    setZoom(1, null, true);
    if (!expanded.open) map.scrollIntoView({block: 'nearest'});
  });
  viewport.addEventListener('wheel', event => {
    if (!event.ctrlKey || !event.deltaY) return;
    event.preventDefault();
    const delta = event.deltaY * (event.deltaMode === 0 ? 1 : 16);
    setZoom(zoom * Math.exp(Math.max(-.25, Math.min(.25, -delta * .003))), event);
  }, {passive: false});
  viewport.addEventListener('keydown', event => {
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    if (event.key === '+' || event.key === '=') zoomStep(1);
    else if (event.key === '-') zoomStep(-1);
    else if (event.key === '0') setZoom(1);
    else return;
    event.preventDefault();
  });

  // Touch users can scroll the background directly. Mouse panning must
  // never start on a node, where dragging already changes the layout.
  viewport.addEventListener('pointerdown', event => {
    if (event.pointerType === 'touch' || event.button !== 0 || !event.isPrimary ||
        drag || pan || event.target.closest('button') || !viewport.hasAttribute('data-scrollable')) return;
    const rect = viewport.getBoundingClientRect();
    if (event.clientX >= rect.left + viewport.clientWidth || event.clientY >= rect.top + viewport.clientHeight) return;
    pan = {id: event.pointerId, x: event.clientX + viewport.scrollLeft, y: event.clientY + viewport.scrollTop};
    viewport.setPointerCapture(pan.id);
    viewport.classList.add('is-panning');
  });
  viewport.addEventListener('pointermove', event => {
    if (pan?.id === event.pointerId) viewport.scrollTo(pan.x - event.clientX, pan.y - event.clientY);
  });
  function endPan() {
    if (!pan) return;
    if (viewport.hasPointerCapture(pan.id)) viewport.releasePointerCapture(pan.id);
    pan = null;
    viewport.classList.remove('is-panning');
  }
  for (const type of ['pointerup', 'pointercancel', 'lostpointercapture']) {
    viewport.addEventListener(type, event => { if (pan?.id === event.pointerId) endPan(); });
  }
  window.addEventListener('blur', endPan);

  function expandMap(open) {
    if (open === expanded.open) return;
    finishMove(false);
    endPan();
    const centreX = viewport.scrollWidth > viewport.clientWidth
      ? (viewport.scrollLeft + viewport.clientWidth / 2) / space.offsetWidth : .5;
    const centreY = viewport.scrollHeight > viewport.clientHeight
      ? (viewport.scrollTop + viewport.clientHeight / 2) / space.offsetHeight : .5;
    if (open) {
      expanded.append(map);
      expanded.showModal();
    } else {
      expanded.close();
      expanded.before(map);
    }
    expand.setAttribute('aria-expanded', String(open));
    expand.title = open ? 'Exit expanded map' : 'Expand map';
    expand.setAttribute('aria-label', expand.title);
    expand.querySelector('span').textContent = open ? 'Collapse' : 'Expand';
    expand.focus({preventScroll: true});
    sizeMap();
    viewport.scrollTo(space.offsetWidth * centreX - viewport.clientWidth / 2,
                      space.offsetHeight * centreY - viewport.clientHeight / 2);
    scheduleLinks();
  }
  expand.addEventListener('click', () => expandMap(!expanded.open));
  expanded.addEventListener('cancel', event => {
    event.preventDefault();
    if (drag) finishMove(false);
    else expandMap(false);
  });

  function syncLocator() {
    const ids = [...devices.keys()];
    locate.hidden = ids.length < 4;
    if (locate.options.length === ids.length + 1 && ids.every((id, i) => locate.options[i + 1].value === id)) return;
    locate.replaceChildren(new Option('Locate sensor…', ''), ...ids.map(id => new Option(id, id)));
  }
  locate.addEventListener('change', () => {
    const button = devices.get(locate.value)?.button;
    locate.value = '';
    if (!button) return;
    if (zoom < 1 || fitting) setZoom(1);
    const r = button.getBoundingClientRect(), view = viewport.getBoundingClientRect();
    viewport.scrollBy(r.left + r.width / 2 - view.left - viewport.clientWidth / 2,
                      r.top + r.height / 2 - view.top - viewport.clientHeight / 2);
    button.focus({preventScroll: true});
    button.scrollIntoView({block: 'nearest', inline: 'nearest'});
    button.classList.add('is-located');
    button.addEventListener('blur', () => button.classList.remove('is-located'), {once: true});
  });
  function clearMapView() {
    endPan();
    expandMap(false);
    locate.replaceChildren(new Option('Locate sensor…', ''));
    locate.hidden = true;
    viewport.scrollTo(0, 0);
    fitting = false;
    canvas.classList.remove('overview');
    zoom = 1;
  }

  // Store a fraction of each button's travel, keeping its full label inside the canvas.
  const inset = 12;
  function travel(button) {
    return [Math.max(1, canvas.clientWidth - button.offsetWidth - 2 * inset),
            Math.max(1, canvas.clientHeight - button.offsetHeight - 2 * inset)];
  }
  function positionAt(button, x, y) {
    const bounds = canvas.getBoundingClientRect();
    const [width, height] = travel(button);
    return [clamp(((x - bounds.left) / zoom - inset) / width), clamp(((y - bounds.top) / zoom - inset) / height)];
  }
  function dragPosition() {
    return positionAt(drag.button, drag.x - drag.dx, drag.y - drag.dy);
  }
  const movableButtons = () => [globe, portal, ...sensors.querySelectorAll('.sensor-node')];
  function placeNodes(vertical) {
    let changed = false;
    for (const button of movableButtons()) {
      const target = button.closest('.sensor-movable') || button;
      const position = drag?.button === button && drag.moving ? dragPosition() : positions.get(slot(button, vertical));
      let x = 0, y = 0;
      if (position) {
        const [width, height] = travel(button);
        x = inset + position[0] * width - target.offsetLeft;
        y = inset + position[1] * height - target.offsetTop;
        changed = true;
      } else if (!vertical && (button === globe || button === portal) && canvas.clientHeight > viewport.clientHeight + 1 && canvas.clientHeight * zoom > viewport.clientHeight) {
        // Keep automatic hubs in view while scrolling a large inventory.
        y = (viewport.scrollTop + viewport.clientHeight / 2) / zoom - 20 - target.offsetTop;
      }
      target.style.translate = x || y ? Math.round(x) + 'px ' + Math.round(y) + 'px' : '';
    }
    resetLayout.disabled = !changed;
  }
  function finishMove(commit) {
    if (!drag) return;
    const {button, pointer, moving} = drag;
    if (moving) {
      suppressClick = button;
      if (commit) {
        positions.set(slot(button), dragPosition());
        saveLayout();
      }
    }
    drag = null;
    button.classList.remove('is-moving');
    if (button.hasPointerCapture(pointer)) button.releasePointerCapture(pointer);
    scheduleLinks();
  }
  canvas.addEventListener('pointerdown', event => {
    const button = event.target.closest('.sensor-node, .network-endpoint');
    if (!button || drag || !event.isPrimary || event.button !== 0) return;
    suppressClick = null;
    const rect = button.getBoundingClientRect();
    drag = {button, pointer: event.pointerId, startX: event.clientX, startY: event.clientY,
      dx: event.clientX - rect.left, dy: event.clientY - rect.top, moving: false};
    button.setPointerCapture(event.pointerId);
  });
  function trackPointer(event) {
    if (drag?.pointer !== event.pointerId) return;
    drag.x = event.clientX;
    drag.y = event.clientY;
    if (!drag.moving && Math.hypot(drag.x - drag.startX, drag.y - drag.startY) < 5) return;
    drag.moving = true;
    drag.button.classList.add('is-moving');
    scheduleLinks();
  }
  canvas.addEventListener('pointermove', trackPointer);
  canvas.addEventListener('pointerup', event => {
    trackPointer(event);
    if (drag?.pointer === event.pointerId) finishMove(true);
  });
  for (const type of ['pointercancel', 'lostpointercapture']) {
    canvas.addEventListener(type, event => {
      if (drag?.pointer === event.pointerId) finishMove(false);
    });
  }
  window.addEventListener('blur', () => finishMove(false));
  canvas.addEventListener('click', event => {
    if (suppressClick && event.detail && suppressClick.contains(event.target)) {
      event.stopPropagation();
      event.preventDefault();
    }
    suppressClick = null;
  }, true);
  window.addEventListener('keydown', event => {
    if (event.key === 'Escape' && (drag || pan)) {
      event.preventDefault();
      finishMove(false);
      endPan();
    }
  });
  canvas.addEventListener('keydown', event => {
    const button = event.target.closest('.sensor-node, .network-endpoint');
    if (!button || drag || event.ctrlKey || event.altKey || event.metaKey) return;
    const delta = {ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowRight: [1, 0], ArrowLeft: [-1, 0]}[event.key];
    if (!delta) return;
    event.preventDefault();
    const rect = button.getBoundingClientRect(), step = event.shiftKey ? 40 : 12;
    positions.set(slot(button), positionAt(button, rect.left + step * delta[0], rect.top + step * delta[1]));
    saveLayout();
    requestAnimationFrame(() => button.scrollIntoView({block: 'nearest', inline: 'nearest'}));
  });
  resetLayout.addEventListener('click', () => {
    finishMove(false);
    for (const button of movableButtons()) positions.delete(slot(button));
    viewport.scrollTo(Math.max(0, space.offsetWidth - viewport.clientWidth) / 2, 0);
    saveLayout();
  });

  // Lines describe traffic context and reporting relationships. They are not discovered routes.
  function drawLinks() {
    linkFrame = null;
    if (map.hidden) return;
    if (drag?.moving) {
      const view = viewport.getBoundingClientRect();
      const step = (value, low, high) => value < low + 24 ? -10 : value > high - 24 ? 10 : 0;
      viewport.scrollBy(step(drag.x, view.left, view.right), step(drag.y, view.top, view.bottom));
    }
    const vertical = verticalMap();
    placeNodes(vertical);
    const bounds = canvas.getBoundingClientRect();
    const point = (el) => {
      const r = el.getBoundingClientRect();
      const left = (r.left - bounds.left) / zoom, top = (r.top - bounds.top) / zoom;
      const width = r.width / zoom, height = r.height / zoom;
      return {left, right: left + width, top, bottom: top + height, x: left + width / 2, y: top + height / 2};
    };
    const outside = point(find('external'));
    const receiver = point(find('collector'));
    const externalBox = point(globe), portalBox = point(portal);
    const paths = document.createDocumentFragment();
    const line = (d, kind) => {
      const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('d', d);
      path.setAttribute('class', kind);
      if (kind === 'silent-link') paths.prepend(path);
      else paths.append(path);
    };
    const connect = (icon, box, card, kind) => {
      const left = icon.x < card.x, above = icon.y < card.y;
      if (box.right < card.left || card.right < box.left ||
          (box.bottom >= card.top && box.top <= card.bottom)) {
        const start = vertical ? box : icon;
        const x = left ? start.right : start.left, end = left ? card.left : card.right;
        const mid = (x + end) / 2;
        line(`M${x} ${icon.y} C${mid} ${icon.y} ${mid} ${card.y} ${end} ${card.y}`, kind);
      } else {
        const y = above ? box.bottom : box.top, end = above ? card.top : card.bottom;
        const mid = (y + end) / 2;
        line(`M${icon.x} ${y} C${icon.x} ${mid} ${card.x} ${mid} ${card.x} ${end}`, kind);
      }
    };
    // Route stacked mobile sensors along opposite edges even after rearrangement.
    const rail = (x, y, edge, toX, toY, kind) => {
      const r = Math.min(8, Math.abs(y - toY) / 2, Math.abs(x - edge), Math.abs(toX - edge));
      const dx = Math.sign(x - edge) * r, dy = Math.sign(toY - y) * r;
      line(`M${x} ${y} H${edge+dx} Q${edge} ${y} ${edge} ${y+dy} V${toY-dy} Q${edge} ${toY} ${edge+dx} ${toY} H${toX}`, kind);
    };
    // In a grid, run incoming lines above each row and outgoing lines
    // below it. Route manually positioned nodes to their actual edges.
    const grid = getComputedStyle(sensors).getPropertyValue('--routing').trim() === 'rows';
    const rack = point(sensors);
    const rowLink = (icon, card, kind, side) => {
      const x = side < 0 ? (vertical ? icon.left : icon.right) : (vertical ? icon.right : icon.left);
      const end = side < 0 ? card.left : card.right;
      const spine = (side < 0 ? rack.left : rack.right) + side * 18;
      const bend = end + side * 9;
      const y = (side < 0 ? card.top : card.bottom) + side * 10;
      if (Math.abs(end - spine) < 35) {
        rail(x, icon.y, spine, end, card.y, kind);
      } else {
        line(`M${x} ${icon.y} H${spine} V${y} H${bend} V${card.y} H${end}`, kind);
      }
    };
    const firstY = viewport.scrollTop / zoom, lastY = firstY + viewport.clientHeight / zoom;
    for (const {button} of devices.values()) {
      const target = point(button);
      if (target.bottom < firstY || target.top > lastY) continue;
      const kind = button.dataset.reporting === 'true' ? 'report-link' : 'silent-link';
      if (grid && !positions.has(slot(button, vertical)) && drag?.button !== button &&
          (vertical || (externalBox.right < rack.left && portalBox.left > rack.right))) {
        rowLink(outside, target, 'external-link', -1);
        rowLink(receiver, target, kind, 1);
      } else if (!vertical || (devices.size === 1 && !resetLayout.disabled)) {
        connect(outside, externalBox, target, 'external-link');
        connect(receiver, portalBox, target, kind);
      } else if (devices.size === 1) {
        line(`M${outside.x} ${outside.bottom} V${target.top}`, 'external-link');
        line(`M${receiver.x} ${target.bottom} V${receiver.top}`, kind);
      } else {
        const left = Math.max(4, Math.min(target.left, outside.left) - 16);
        const right = Math.min(canvas.clientWidth - 4, Math.max(target.right, receiver.right) + 16);
        rail(outside.left, outside.y, left, target.left, target.y, 'external-link');
        rail(receiver.right, receiver.y, right, target.right, target.y, kind);
      }
    }
    links.replaceChildren(paths);
  }
  function scheduleLinks() {
    if (linkFrame === null) linkFrame = requestAnimationFrame(drawLinks);
  }
  const layout = new ResizeObserver(() => {
    sizeMap();
    scheduleLinks();
  });
  layout.observe(viewport);
  layout.observe(canvas);
  layout.observe(sensors);
  layout.observe(globe);
  layout.observe(portal);
  viewport.addEventListener('scroll', scheduleLinks, {passive: true});

  function dismissInspector() {
    if (inspector.open) inspector.close();
    inspected = null;
    find('inspector-name').textContent = '';
    inspectorRate.replaceChildren();
    find('inspector-details').replaceChildren();
  }
  function bindDialog(dialog, closeButton, dismiss) {
    closeButton.addEventListener('click', dismiss);
    dialog.addEventListener('close', () => { if (!dialog.open) dismiss(); });
    dialog.addEventListener('click', (event) => {
      if (event.target !== dialog) return;
      const r = dialog.getBoundingClientRect();
      if (event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom) {
        dismiss();
      }
    });
  }
  bindDialog(inspector, find('close'), dismissInspector);
  bindDialog(networkDialog, find('network-close'), closeNetwork);
  const portalDialog = find('portal-dialog');
  const manager = find('manager');
  let managedId = null;
  function openManager(id = null) {
    if (manager.open || (id !== null && !devices.has(id))) return;
    managedId = id;
    find('manager-title').textContent = id === null ? 'Manage sensors' : 'Manage sensor';
    manager.toggleAttribute('data-single', id !== null);
    manager.showModal();
    manager.querySelector('.intel-dialog__body').scrollTop = 0;
    const selection = id === null ? null : devices.get(id).sensor;
    manager.dispatchEvent(new CustomEvent('meercata-open', {detail: selection}));
  }
  function dismissManager() {
    managedId = null;
    manager.dispatchEvent(new Event('meercata-clear'));
    if (manager.open) manager.close();
  }
  bindDialog(manager, find('manager-close'), dismissManager);
  manager.addEventListener('cancel', event => {
    event.preventDefault();
    dismissManager();
  });
  find('manage').addEventListener('click', () => { if (inspected) openManager(inspected); });
  find('network-manage').addEventListener('click', () => openManager(networkSensor.value));
  find('card-manage').addEventListener('click', () => openManager());
  find('portal-manage').addEventListener('click', () => openManager());
  manager.addEventListener('meercata-changed', () => {
    historyRequest?.abort();
    historyRequest = null;
    void refresh();
    void refreshCapture();
  });
  manager.addEventListener('meercata-expired', () => {
    clearSensitive();
    find('login').hidden = false;
    find('state').textContent = 'Administrator sign-in required';
  });
  function updatePortal() {
    const list = find('portal-details');
    list.replaceChildren();
    for (const [label, field] of [['Receiver', 'state'], ['Sensors', 'summary'],
      ['API hostname', 'hostname'], ['API endpoint', 'endpoint'], ['Stored events', 'total'],
      ['Last refreshed', 'updated']]) {
      list.append(node('dt', label), node('dd', find(field).textContent));
    }
  }
  function closePortal() {
    if (portalDialog.open) portalDialog.close();
    find('portal-details').replaceChildren();
  }
  bindDialog(portalDialog, find('portal-close'), closePortal);
  portal.addEventListener('click', () => {
    updatePortal();
    portalDialog.showModal();
  });
  find('portal-refresh').addEventListener('click', async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try { await Promise.all([refreshCapture(), refresh()]); }
    finally { button.disabled = false; }
  });
  function closeNetwork() {
    if (networkDialog.open) networkDialog.close();
    networkSensor.replaceChildren();
    find('network-details').replaceChildren();
    find('network-link').textContent = '';
    find('network-time').textContent = '';
  }
  function syncNetworkSensors() {
    const selected = networkSensor.value;
    const options = [...devices.values()].map(({sensor}) => [sensor.id, sensor.id + ' · ' + sensor.interface]);
    if (options.length === networkSensor.length && options.every(([id, text], i) =>
      networkSensor[i].value === id && networkSensor[i].text === text)) return;
    networkSensor.replaceChildren(...options.map(([id, text]) => new Option(text, id)));
    if (devices.has(selected)) networkSensor.value = selected;
    else networkSensor.value = options.find(([id]) => currentNetwork(id))?.[0] || options[0][0];
  }
  function currentNetwork(id) {
    const device = devices.get(id), row = readings.get(id);
    if (!device || device.sensor.enabled === false || row?.interface !== device.sensor.interface
        || !(row.until > performance.now()) || row.status === 'revoked' || row.status === 'stale') return null;
    return row.network;
  }
  function appendAddresses(list, label, values) {
    const value = node('dd');
    if (!values?.length) value.textContent = values ? 'None listed' : 'Not reported';
    else for (const entry of values) value.append(node('code', entry));
    list.append(node('dt', label), value);
  }
  function showNetwork() {
    const id = networkSensor.value;
    const device = devices.get(id);
    if (!device) return closeNetwork();
    const row = readings.get(id);
    const info = currentNetwork(id);
    const link = find('network-link'), time = find('network-time'), list = find('network-details');
    list.replaceChildren();
    time.textContent = '';
    link.dataset.link = info?.link || 'unknown';
    if (!info) {
      const state = device.button.dataset.state;
      const messages = {
        revoked: 'API access revoked', offline: 'Could not refresh the report', stale: 'Report expired',
        loading: 'Checking reports…', waiting: 'Awaiting the first report'
      };
      link.textContent = messages[state] || 'Network settings unavailable';
      if (state === 'stale') time.textContent = 'No fresh report for 30 seconds.';
      else if (!messages[state]) time.textContent = 'Check that this sensor has network reporting enabled in Meercata dev37 or later.';
      return;
    }
    const kind = {ethernet: 'Ethernet', wifi: 'Wi-Fi', virtual: 'Virtual'}[info.kind];
    link.textContent = (kind || 'Interface') + ' · Link ' + info.link;
    time.textContent = 'Sampled ' + date(new Date(row.sampledMs).toISOString());
    appendAddresses(list, 'DNS servers', info.dns);
    const gateways = [info.gateway4, info.gateway6].filter(Boolean);
    appendAddresses(list, 'Default gateways', gateways.length ? gateways : null);
    appendAddresses(list, 'IP addresses / prefix', info.addresses);
  }
  networkSensor.addEventListener('change', showNetwork);
  function openNetwork(id) {
    if (!devices.size) return;
    syncNetworkSensors();
    if (devices.has(id)) networkSensor.value = id;
    showNetwork();
    networkDialog.showModal();
    networkDialog.querySelector('.intel-dialog__body').scrollTop = 0;
  }
  globe.addEventListener('click', () => openNetwork());
  find('network-health').addEventListener('click', () => {
    const id = networkSensor.value;
    closeNetwork();
    openInspector(id);
  });
  find('inspector-network').addEventListener('click', () => {
    const id = inspected;
    dismissInspector();
    openNetwork(id);
  });
  find('inspector-events').addEventListener('click', () => {
    const id = inspected;
    if (!devices.has(id)) return;
    dismissInspector();
    expandMap(false);
    before = '';
    form.reset();
    find('sensor').value = id;
    historyRequest?.abort();
    historyRequest = null;
    find('events').replaceChildren(node('p', 'Loading sensor events…'));
    find('events').scrollTop = 0;
    find('older').hidden = true;
    find('sensor').focus({preventScroll: true});
    document.getElementById('event-history').scrollIntoView({block: 'start'});
    void refresh();
  });
  function openInspector(id) {
    if (!devices.has(id)) return;
    inspected = id;
    paintCapture();
    inspector.showModal();
    inspector.querySelector('.intel-dialog__body').scrollTop = 0;
  }
  function removeDevice(id) {
    const {button} = devices.get(id);
    if (drag?.button === button) finishMove(false);
    if (suppressClick === button) suppressClick = null;
    if (managedId === id) dismissManager();
    if (inspected === id) dismissInspector();
    if (networkSensor.value === id) closeNetwork();
    layout.unobserve(button);
    button.closest('.sensor-movable').remove();
    devices.delete(id);
  }
  function updateTopology(inventory, connection) {
    const byId = new Map(inventory.map(sensor => [sensor.id, sensor]));
    for (const [id, device] of devices) {
      if (byId.get(id)?.interface !== device.sensor.interface) removeDevice(id);
    }
    if (!inventory.length) clearMapView();
    map.hidden = !inventory.length;
    if (!inventory.length) {
      finishMove(false);
      closePortal();
      find('summary').textContent = 'No configured sensors';
    }
    find('collector-name').textContent = connection?.hostname || connection?.server_hostname || 'HTTPS receiver';
    for (const sensor of inventory) {
      const existing = devices.get(sensor.id);
      if (existing) {
        existing.sensor = sensor;
        continue;
      }
      const wrapper = find('template').content.firstElementChild.cloneNode(true);
      const button = wrapper.querySelector('.sensor-node');
      const manage = wrapper.querySelector('.sensor-manage');
      manage.title = 'Manage sensor ' + sensor.id;
      manage.setAttribute('aria-label', manage.title);
      manage.addEventListener('click', () => openManager(sensor.id));
      button.dataset.captureSensor = sensor.id;
      button.querySelector('strong').textContent = sensor.id;
      button.querySelector('.sensor-interface').textContent = sensor.interface;
      button.addEventListener('click', () => openInspector(sensor.id));
      devices.set(sensor.id, {button, sensor});
      sensors.append(wrapper);
      void sensorSlot(button, sensor);
      layout.observe(button);
    }
    canvas.classList.toggle('many-sensors', devices.size >= 7);
    if (devices.size < 14) canvas.classList.remove('overview');
    syncLocator();
    sizeMap();
    paintCapture();
  }
  function showDetails(sensor, state, row, addresses) {
    find('inspector-name').textContent = sensor.id;
    const health = sensor.lastHealth;
    const details = [
      ['Receiver', find('collector-name').textContent],
      ['API access', state === 'revoked' ? 'Revoked' : 'Enabled'],
      ['Last event received', date(sensor.lastReceived)],
      ['Last health transition', health ? health.status + ' · ' + date(health.generated) : 'No transition reported']
    ];
    const list = find('inspector-details');
    list.replaceChildren(node('dt', 'Capture interface'), node('dd', sensor.interface));
    appendAddresses(list, 'Sensor IP / prefix', addresses);
    for (const [label, value] of details) {
      list.append(node('dt', label), node('dd', value));
    }
    inspectorRate.dataset.state = state;
    renderRate(inspectorRate, state, row);
  }
  function paintCapture() {
    clearTimeout(expiry);
    let next = Infinity, reporting = 0;
    for (const {sensor, button} of devices.values()) {
      let row = readings.get(sensor.id);
      if (row?.interface !== sensor.interface) row = null;
      const remaining = row?.until - performance.now();
      let state = sensor.enabled === false ? 'revoked' : row?.status || fallback;
      if (state !== 'revoked' && Number.isFinite(remaining)) {
        if (remaining <= 0) state = 'stale';
        else next = Math.min(next, remaining);
      }
      const fresh = remaining > 0 && state !== 'revoked';
      if (fresh) reporting++;
      const rate = ['healthy', 'warning', 'critical'].includes(state) ? percent(row.percent) + ' drop' : '';
      const addresses = currentNetwork(sensor.id)?.addresses;
      const primary = addresses?.find(address => !address.includes(':')) || addresses?.[0];
      const ip = primary?.split('/')[0] || '';
      button.dataset.state = state;
      button.dataset.reporting = String(fresh);
      button.querySelector('.sensor-ip').textContent = ip;
      button.querySelector('.sensor-status').textContent = rateLabels[state];
      button.querySelector('.sensor-rate').textContent = rate;
      button.setAttribute('aria-label', [sensor.id, sensor.interface, ip, rateLabels[state], rate, 'Inspect health'].filter(Boolean).join(', '));
      if (sensor.id === inspected) showDetails(sensor, state, row, addresses);
    }
    if (!map.hidden) {
      find('summary').textContent = reporting + ' of ' + devices.size + ' reporting';
      if (portalDialog.open) updatePortal();
      const count = devices.size === 1 ? currentNetwork(devices.keys().next().value)?.dns?.length : null;
      find('network-summary').textContent = devices.size > 1 ? 'View by sensor' :
        count ? count + ' DNS server' + (count === 1 ? '' : 's') : 'View details';
      if (networkDialog.open) {
        syncNetworkSensors();
        showNetwork();
      }
      scheduleLinks();
    }
    if (next < Infinity) expiry = setTimeout(paintCapture, Math.ceil(next));
  }
  function renderRate(box, state, row) {
    const head = node('div', undefined, 'capture-head');
    const measured = ['healthy', 'warning', 'critical'].includes(state);
    const interval = measured || state === 'idle';
    const windowText = interval ? ' · ' + (row.intervalMs / 1000).toFixed(1) + ' s' : '';
    head.append(node('span', 'Capture drop rate' + windowText), node('strong', rateLabels[state], 'capture-state'));
    const metrics = node('div', undefined, 'capture-metrics');
    metrics.append(node('strong', measured ? percent(row.percent) : '—', 'capture-value'));
    const count = (label, value) => {
      const cell = node('div'); cell.append(node('span', label), node('strong', interval ? number.format(value) : '—'));
      return cell;
    };
    metrics.append(count('Dropped', row?.drops), count('Packets', row?.packets));
    const notes = {
      loading: 'Checking capture reports…', waiting: 'No report from this sensor yet.',
      baseline: 'Waiting for two consecutive samples.', unavailable: 'Capture counters unavailable.',
      offline: 'Could not refresh capture data.', stale: 'No fresh report for 30 seconds.',
      revoked: 'Reporting disabled for this key.', idle: 'No packets in this interval.'
    };
    const detail = node('div', undefined, 'capture-detail');
    if (notes[state]) detail.append(node('span', notes[state]));
    if (interval && Number.isFinite(row.totalPercent)) {
      detail.append(node('span', 'Since start · ' + percent(row.totalPercent) + ' (' +
        number.format(row.totalDrops) + ' of ' + number.format(row.totalPackets) + ')'));
    }
    if (row?.received && state !== 'revoked') detail.append(node('span', 'Received · ' + date(row.received)));
    if (measured) detail.append(node('span', 'Warning ≥ ' + row.warning + '%  ·  Critical ≥ ' + row.critical + '%'));
    box.replaceChildren(head, metrics, detail);
  }
  function stopCapture() {
    clearTimeout(captureTimer); clearTimeout(expiry);
    captureRequest?.abort(); captureRequest = null; readings.clear(); fallback = 'loading';
  }
  async function refreshCapture() {
    if (document.hidden || captureRequest) return;
    clearTimeout(captureTimer);
    const request = new AbortController(), started = performance.now();
    captureRequest = request;
    const timeout = setTimeout(() => request.abort(), 8000);
    try {
      const response = await fetch('/api/honeypot/meercata/capture', {
        credentials: 'same-origin', cache: 'no-store', signal: request.signal
      });
      if (response.status === 401 || response.status === 403) {
        if (captureRequest === request) clearSensitive();
        throw new Error('Sign-in required');
      }
      if (!response.ok) throw new Error('Capture service unavailable');
      const data = await response.json();
      if (captureRequest !== request || document.hidden) return;
      readings = new Map(data.sensors.map(row => [row.id, {...row, until: started + row.validForMs}]));
      fallback = 'waiting';
    } catch {
      if (captureRequest !== request) return;
      readings.clear(); fallback = 'offline';
    } finally {
      clearTimeout(timeout);
      if (captureRequest === request) {
        captureRequest = null;
        if (!document.hidden) {
          paintCapture();
          captureTimer = setTimeout(refreshCapture, Math.max(0, 10000 - (performance.now() - started)));
        }
      }
    }
  }
  function render(payload) {
    if (!Array.isArray(payload.events) || !Array.isArray(payload.sensors)) throw new Error('Incomplete receiver response.');
    find('login').hidden = true;
    const archived = payload.archivedSensorIds || [];
    find('state').textContent = payload.storageFull ? 'Storage needs attention' : payload.configured ? 'Receiver configured' : archived.length ? 'History only' : 'Awaiting connection';
    find('message').textContent = payload.storageFull ? 'Receiver storage is full. New delivery attempts will retry until storage is available.' : payload.configured ? 'Showing accepted sensor events. Reported health may be older than the latest received alert.' : archived.length ? 'All sensors have been removed. Saved events remain available below.' : 'Add a sensor to start receiving alerts.';
    find('total').textContent = String(payload.total) + ' / ' + String(payload.maximum);
    const connection = payload.connection;
    for (const [name, value] of [['endpoint', connection?.endpoint], ['hostname', connection?.hostname],
                                 ['server-hostname', connection?.server_hostname]]) {
      const field = find(name); if (field) field.textContent = value || 'Not reported';
    }
    find('updated').textContent = date(new Date().toISOString());
    const filter = find('sensor'), selected = filter.value;
    filter.replaceChildren(new Option('All sensors', ''), ...payload.sensors.map(({id}) => new Option(id, id)));
    if (payload.sensors.some(sensor => sensor.id === selected)) filter.value = selected;
    updateTopology(payload.sensors, connection);
    renderHistory(payload.events);
    nextBefore = payload.nextBefore; find('older').hidden = !nextBefore;
    find('page').textContent = before ? 'Earlier events · select Latest events to return to current activity' : 'Latest events · refreshes every 15 seconds';
  }
  async function refresh() {
    if (historyRequest || document.hidden) return;
    const request = new AbortController();
    historyRequest = request;
    clearTimeout(timer); find('refresh').disabled = true;
    try {
      const query = new URLSearchParams(new FormData(form));
      query.set('limit', '50'); if (before) query.set('before', before);
      const response = await fetch('/api/honeypot/meercata/events?' + query.toString(), {credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.any([request.signal, AbortSignal.timeout(10000)])});
      if (request.signal.aborted) return;
      if (response.status === 401 || response.status === 403) {
        clearSensitive(); find('login').hidden = false; find('state').textContent = 'Administrator sign-in required';
        find('message').textContent = 'Sign in to view sensor addresses and event history.'; return;
      }
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message || 'Receiver unavailable.');
      if (document.hidden || request.signal.aborted) return;
      const requested = query.get('sensor');
      if (requested && Array.isArray(payload.sensors) && !payload.sensors.some(sensor => sensor.id === requested)) {
        // Discard both the removed sensor's results and its pagination cursor.
        if (find('sensor').value === requested) find('sensor').value = '';
        before = '';
        historyRequest = null;
        return refresh();
      }
      render(payload);
    } catch (error) {
      if (request.signal.aborted) return;
      clearSensitive(); find('state').textContent = 'Receiver unavailable'; find('message').textContent = error.message || 'Unable to refresh sensor events.';
    } finally {
      if (historyRequest === request) {
        historyRequest = null;
        find('refresh').disabled = false;
        if (!document.hidden) timer = setTimeout(refresh, 15000);
      }
    }
  }
  form.addEventListener('submit', (event) => {event.preventDefault(); before = ''; void refresh();});
  find('refresh').addEventListener('click', () => { void refresh(); void refreshCapture(); });
  find('latest').addEventListener('click', () => {before = ''; void refresh();});
  find('older').addEventListener('click', () => {before = nextBefore || ''; void refresh();});
  function hide() { clearTimeout(timer); stopCapture(); clearSensitive(); historyRequest = null; }
  function show() { void refreshCapture(); void refresh(); }
  document.addEventListener('visibilitychange', () => document.hidden ? hide() : show());
  window.addEventListener('pagehide', hide);
  window.addEventListener('pageshow', event => { if (event.persisted) show(); });
  show();
})();
