const fs = require('fs');
const path = require('path');
const vm = require('vm');

const apiSource = fs.readFileSync(
  path.join(__dirname, '../../frontend/js/api-client.js'),
  'utf8',
);
const dashSource = fs.readFileSync(
  path.join(__dirname, '../../frontend/dashboard/app.js'),
  'utf8',
);

function createMockElement(tagName = 'div') {
  const classes = new Set();
  const listeners = {};
  let _textContent = '';
  return {
    tagName: tagName.toUpperCase(),
    children: [],
    style: {},
    value: 'all',
    checked: true,
    get textContent() { return _textContent; },
    set textContent(val) {
      _textContent = val == null ? '' : String(val);
      if (_textContent === '') this.children = [];
    },
    title: '',
    colSpan: 1,
    lastChild: { textContent: '' },
    classList: {
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      toggle: (c, force) => (force ? classes.add(c) : classes.delete(c)),
    },
    set className(val) {
      classes.clear();
      if (val) val.split(' ').filter(Boolean).forEach(x => classes.add(x));
    },
    get className() {
      return Array.from(classes).join(' ');
    },
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    querySelector: () => createMockElement('span'),
    getAttribute: () => 'dashboard',
    addEventListener(type, fn) {
      listeners[type] = listeners[type] || [];
      listeners[type].push(fn);
    },
    async trigger(type) {
      for (const fn of listeners[type] || []) {
        await fn();
      }
    },
  };
}

function loadDashboard(fetchMock) {
  const storage = new Map([['tokenline.collectorApiKey', 'read-secret']]);
  const sessionStorage = {
    getItem: key => storage.get(key) ?? null,
    setItem: (key, val) => storage.set(key, String(val)),
    removeItem: key => storage.delete(key),
  };
  const elements = new Map();
  const getEl = id => {
    if (!elements.has(id)) elements.set(id, createMockElement());
    return elements.get(id);
  };
  ['dashboard-event-feed', 'alerts-table-body'].forEach(id => elements.set(id, createMockElement('tbody')));
  const docListeners = {};
  const document = {
    addEventListener: (type, fn) => {
      docListeners[type] = docListeners[type] || [];
      docListeners[type].push(fn);
    },
    querySelectorAll: () => [],
    getElementById: getEl,
    createElement: tag => createMockElement(tag),
    createTextNode: text => ({ textContent: text }),
  };
  const window = {
    location: { origin: 'http://127.0.0.1:5000', href: 'http://127.0.0.1:5000/dashboard/index.html' },
    sessionStorage,
    fetch: fetchMock,
  };
  const context = vm.createContext({
    window,
    document,
    sessionStorage,
    URL,
    Headers,
    console,
    setInterval: () => 1,
    clearInterval: () => {},
  });
  vm.runInContext(apiSource, context);
  context.TokenLineApi = window.TokenLineApi;
  vm.runInContext(dashSource, context);
  return { context, elements, docListeners };
}

describe('Dashboard live refresh and persisted alert triage', () => {
  test('in-session Refresh button loads newly ingested events without page reload', async () => {
    let eventCalls = 0;
    const fetchMock = jest.fn(async url => {
      if (url.includes('/api/events')) {
        eventCalls += 1;
        return {
          ok: true,
          json: async () => (eventCalls === 1
            ? []
            : [{ event_id: 'evt-new-1', event_type: 'token_issued', time: '2026-08-16T10:00:00Z', user_id: 'u1', token_hash: 'hash_1234567890', token_family: 'fam-1', ip_hash: 'ip_1', result: 'accepted' }]),
        };
      }
      if (url.includes('/api/families')) return { ok: true, json: async () => ({}) };
      if (url.includes('/api/alerts')) return { ok: true, json: async () => [] };
      return { ok: true, json: async () => ({}) };
    });

    const { elements, docListeners } = loadDashboard(fetchMock);
    for (const fn of docListeners.DOMContentLoaded || []) await fn();
    await new Promise(r => setTimeout(r, 20));
    expect(elements.get('dashboard-event-feed').children[0].children[0].textContent).toContain('No events');

    await elements.get('refresh-dashboard-btn').trigger('click');
    await new Promise(r => setTimeout(r, 20));
    expect(elements.get('dashboard-event-feed').children.length).toBe(1);
    expect(elements.get('dashboard-event-feed').children[0].children[0].children[0].textContent).toBe('token issued');
  });

  test('renders persisted alerts and handles 403 vs 200 acknowledgement', async () => {
    let patchCount = 0;
    const alertRow = {
      id: 'alert-uuid-42',
      rule_id: 'RULE-TOKEN-REUSE',
      severity: 'critical',
      status: 'open',
      timestamp: '2026-08-16T10:35:00Z',
      token_family_id: 'family-refresh-42',
      event_refs: ['evt-reuse-005'],
      explanation: 'Refresh token reused after rotation.',
    };
    const fetchMock = jest.fn(async (url, opts = {}) => {
      if (url.includes('/api/alerts/alert-uuid-42') && opts.method === 'PATCH') {
        patchCount += 1;
        if (patchCount === 1) {
          return { ok: false, status: 403, json: async () => ({ message: 'Admin API key required.' }) };
        }
        alertRow.status = 'acknowledged';
        return { ok: true, json: async () => ({ ...alertRow }) };
      }
      if (url.includes('/api/alerts')) return { ok: true, json: async () => [alertRow] };
      return { ok: true, json: async () => [] };
    });

    const { context, elements } = loadDashboard(fetchMock);
    await context.renderAlerts();
    const tbody = elements.get('alerts-table-body');
    expect(tbody.children.length).toBe(1);
    const ruleCellText = tbody.children[0].children[1].children.map(c => c.textContent).join(' ');
    expect(ruleCellText).toContain('RULE-TOKEN-REUSE');
    expect(ruleCellText).toContain('alert-uuid-42');
    expect(ruleCellText).toContain('Refresh token reused after rotation.');

    const actionWrap = tbody.children[0].children[5].children[0];
    const ackBtn = actionWrap.children[1];
    expect(ackBtn.textContent).toBe('Acknowledge');

    await ackBtn.trigger('click');
    expect(elements.get('alerts-feedback').textContent).toContain('Admin API key required');

    await ackBtn.trigger('click');
    expect(elements.get('alerts-feedback').textContent).toContain('acknowledged');
  });
});
