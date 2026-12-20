const staticDemo = document.documentElement.dataset.demo === 'static';
const byId = (id) => document.getElementById(id);
const scenario = byId('scenario');
const enforce = byId('enforce');
const runButton = byId('run');
const tableBody = byId('events');
const edges = byId('edges');
const descriptions = {
  gateway: 'Ca hợp lệ · 6 người dùng chung một IP, mỗi người nhập sai một lần.',
  workstations: 'Ca hợp lệ · 3 tài khoản dùng chung 3 máy. Kiểm tra yêu cầu TOTP nhầm.',
  spray: 'Log mẫu Web và API có 7 IP. Mỗi IP và mỗi tài khoản có 3 lượt sai.',
  control: 'Cùng số lượt sai như ca spray. Mỗi cặp IP chỉ trùng một tài khoản.',
  single: 'Log mẫu có 6 lần sai qua Web và API từ một IP trên cùng một tài khoản.',
};
const surfaceLabel = { web: 'Web', api: 'API' };
const timeFormat = new Intl.NumberFormat('vi-VN', { maximumFractionDigits: 2 });
const nodeButtons = { ip: new Map(), account: new Map() };
let config;
let filter;
let attempts = [];
let campaigns = [];
let lastResult;
let live = false;
let generation = 0;
let timer;
let audit = [];
let mfaCount = 0;
let probes = 0;
const labels = {
  profile_allowed: 'Mở hồ sơ', profile_denied: 'Từ chối mở hồ sơ',
  login_failed: 'Sai thông tin · 401', campaign_detected: 'Phát hiện cụm',
  mfa_required: 'Yêu cầu TOTP', otp_verified: 'TOTP hợp lệ', otp_denied: 'Từ chối TOTP',
  session_issued: 'Cấp phiên', session_expired: 'Phiên hết hạn', session_revoked: 'Đăng xuất',
};

function syncNodes(field, id, names) {
  const nodes = nodeButtons[field];
  const group = byId(id);
  if (nodes.size === names.length && names.every(name => nodes.has(name))) return;
  nodes.clear();
  group.replaceChildren();
  group.style.setProperty('--rows', Math.max(1, names.length));
  addNodes(group, field, names);
}

function overview() {
  const logins = audit.filter(e => ['login_failed', 'mfa_required'].includes(e.event)
    || (e.event === 'session_issued' && e.method === 'password'));
  byId('total').textContent = live ? logins.length : attempts.length + probes;
  byId('failed').textContent = live ? logins.filter(e => e.event === 'login_failed').length : attempts.length;
  byId('clusters').textContent = campaigns.length;
  byId('at-risk').textContent = new Set(campaigns.flatMap(c => c.targets)).size;
  byId('mfa').textContent = mfaCount;
  const detail = byId('details');
  detail.replaceChildren();
  for (const c of campaigns) {
    const row = element('div', 'finding');
    const text = element('div', '', c.reason);
    text.append(element('p', '', 'Tài khoản rủi ro · ' + c.targets.join(', ')));
    row.append(element('strong', '', 'Rủi ro ' + c.risk_score + '/100'), text);
    detail.append(row);
  }
  const bins = Array(30).fill(0);
  const step = live ? 2000 : 250;
  const end = live ? config.now * 1000 : Math.max(7500, (attempts.at(-1)?.ms || 0) + step);
  for (const e of (live ? logins : attempts)) {
    const t = live ? e.timestamp * 1000 : e.ms;
    const i = 29 - Math.max(0, Math.ceil((end - t) / step) - 1);
    if (i >= 0) bins[i]++;
  }
  byId('traffic-label').textContent = live ? 'Đăng nhập · 60 giây qua' : 'Lượt sai · mỗi cột 0,25 giây';
  const peak = Math.max(...bins, 1);
  byId('traffic').replaceChildren(...bins.map((n, i) => {
    const bar = element('i', n ? '' : 'empty');
    bar.style.height = (n / peak * 100) + '%';
    bar.title = (live ? (30-i)*2 + ' giây trước' : '+' + (end - (30-i)*step)/1000 + ' s') + ' · ' + n + ' lượt';
    return bar;
  }));
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setStatus(text, state = 'ready') {
  byId('run-state').dataset.state = state;
  byId('status-text').textContent = text;
}

function setSignal(id, text, tone = '') {
  const signal = byId(id);
  signal.textContent = text;
  signal.dataset.tone = tone;
}

function addNodes(group, field, names) {
  for (const name of names) {
    const button = element('button', 'node');
    const count = element('span', 'node-count', '0');
    button.type = 'button';
    button.title = name;
    button.append(element('span', '', name), count);
    button.addEventListener('click', () => {
      filter = filter?.field === field && filter.name === name ? undefined : { field, name };
      renderGraph();
      renderLog();
    });
    nodeButtons[field].set(name, { button, count });
    group.append(button);
  }
}

function matchesFilter(attempt) {
  return !filter || attempt[filter.field] === filter.name;
}

function inCampaign(attempt) {
  return campaigns.some(({ sources, targets }) => sources.includes(attempt.ip) && targets.includes(attempt.account));
}

function renderGraph() {
  const counts = { ip: new Map(), account: new Map() };
  const unique = new Map();
  for (const event of attempts) {
    for (const field of Object.keys(counts)) {
      counts[field].set(event[field], (counts[field].get(event[field]) || 0) + 1);
    }
    unique.set(`${event.ip}/${event.account}/${event.surface}`, event);
  }
  for (const [field, key, id] of [['ip','sources','source-nodes'], ['account','accounts','account-nodes']]) {
    config[key] = [...counts[field].keys()].sort();
    syncNodes(field, id, config[key]);
  }
  if (filter && !nodeButtons[filter.field].has(filter.name)) filter = undefined;
  overview();
  const involved = {
    ip: new Set(campaigns.flatMap((campaign) => campaign.sources)),
    account: new Set(campaigns.flatMap((campaign) => campaign.targets)),
  };
  for (const [field, nodes] of Object.entries(nodeButtons)) {
    for (const [name, { button, count }] of nodes) {
      const total = counts[field].get(name) || 0;
      count.textContent = total;
      button.setAttribute('aria-label', `${name}, ${total} lượt sai. Lọc nhật ký`);
      button.setAttribute('aria-pressed', filter?.field === field && filter.name === name);
      button.classList.toggle('has-attempt', total > 0);
      button.classList.toggle('in-campaign', involved[field].has(name));
    }
  }

  const paths = document.createDocumentFragment();
  for (const event of unique.values()) {
    const start = (config.sources.indexOf(event.ip) + 0.5) * 700 / config.sources.length;
    const end = (config.accounts.indexOf(event.account) + 0.5) * 700 / config.accounts.length;
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', `M 0 ${start} C 415 ${start}, 585 ${end}, 1000 ${end}`);
    path.classList.add('edge', event.surface);
    if (inCampaign(event)) path.classList.add('alert');
    if (filter) path.classList.add(matchesFilter(event) ? 'selected' : 'dim');
    paths.append(path);
  }
  edges.replaceChildren(paths);
  byId('graph-empty').hidden = attempts.length > 0;
  byId('graph-selection').textContent = filter ? `Đang lọc: ${filter.name}` : 'Chọn một IP hoặc tài khoản để lọc nhật ký.';
  byId('clear-filter').hidden = !filter;
}

function renderLog() {
  const all = live ? audit : attempts;
  const filtered = all.filter(matchesFilter);
  byId('event-count').textContent = (filter ? filtered.length + '/' : '') + all.length + ' sự kiện';
  if (!filtered.length) {
    const cell = element('td', 'empty-row', filter ? 'Chưa có lượt sai cho mục đang lọc.' : 'Chưa có lượt đăng nhập nào.');
    cell.colSpan = 6;
    const row = element('tr');
    row.append(cell);
    tableBody.replaceChildren(row);
    return;
  }
  const rows = document.createDocumentFragment();
  for (const event of filtered.reverse()) {
    const row = element('tr', inCampaign(event) ? 'alert-row' : '');
    const values = live ? [event.index, new Date(event.timestamp * 1000).toLocaleTimeString('vi-VN'),
      event.ip || '—', event.account || '—', surfaceLabel[event.surface] || '—',
      (event.synthetic ? 'Lượt sai · log mẫu' : labels[event.event] || event.event) + (event.reason ? ' · ' + event.reason : '')] : [event.index, `+${timeFormat.format(event.ms / 1000)} s`, event.ip, event.account, surfaceLabel[event.surface], 'HTTP 401'];
    for (const value of values) row.append(element('td', '', value));
    rows.append(row);
  }
  tableBody.replaceChildren(rows);
}

function receipt(label, status) {
  const list = byId('session-list');
  list.querySelector('.session-empty')?.remove();
  const line = element('li');
  const code = element('span', 'receipt', `HTTP ${status}`);
  code.dataset.status = status;
  line.append(element('span', '', label), code);
  list.append(line);
}

function readEvent(event, options) {
  switch (event.type) {
    case 'attempt':
      attempts.push(event);
      campaigns = event.campaigns;
      renderGraph();
      renderLog();
      setSignal('ip-result', event.ip_alert ? 'Cảnh báo' : 'Dưới ngưỡng', event.ip_alert ? 'alert' : '');
      setSignal('account-result', event.account_alert ? 'Cảnh báo' : 'Dưới ngưỡng', event.account_alert ? 'alert' : '');
      if (options.enforce) {
        setSignal('graph-result', campaigns.length ? 'Phát hiện cụm' : 'Chưa thấy cụm', campaigns.length ? 'alert' : '');
      }
      setStatus(`Đang phát lại · ${event.index}/${config.attempts[options.scenario]} lượt sai`, 'running');
      break;
    case 'login':
      probes++;
      if (event.status === 202) mfaCount++;
      overview();
      setStatus('Đang kiểm tra đăng nhập từ IP mới…', 'running');
      receipt(`${surfaceLabel[event.surface]} · ${event.status === 202 ? 'Yêu cầu TOTP' : 'Đã cấp phiên'}`, event.status);
      break;
    case 'protected': {
      const label = event.after_otp ? 'Truy cập sau TOTP' : event.status === 401 ? 'Từ chối khi chưa có TOTP' : 'Truy cập bằng phiên';
      receipt(label, event.status);
      break;
    }
    case 'otp':
      receipt(event.valid ? 'Mã TOTP hợp lệ' : 'Mã TOTP sai', event.status);
      break;
    case 'done': {
      lastResult = options;
      const mode = options.enforce ? 'IPS bật' : 'IPS tắt';
      const firstAlert = attempts.find((attempt) => attempt.campaigns.length);
      const alert = firstAlert ? ` · Cảnh báo ở lượt ${firstAlert.index} (+${timeFormat.format(event.alert_ms / 1000)} s)` : '';
      let note = '';
      if (options.scenario === 'gateway' && attempts.some(e => e.ip_alert)) {
        note = ' · Bộ đếm IP cảnh báo nhầm';
      } else if (options.scenario === 'workstations' && firstAlert) {
        note = ' · Đồ thị yêu cầu TOTP nhầm';
      }
      setStatus(`Hoàn tất · ${mode}${alert}${note}`, 'done');
      break;
    }
  }
}

async function streamScenario(options) {
  const response = staticDemo
    ? await fetch('/' + options.scenario + '-' + (options.enforce ? 'on' : 'off') + '.ndjson')
    : await fetch('/api/run', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(options),
  });
  if (response.status === 409) throw new Error('Lab đang chạy ở một tab khác. Đợi lượt đó kết thúc rồi thử lại.');
  if (!response.ok || !response.body) throw new Error('Không chạy được kịch bản. Kiểm tra máy chủ lab rồi thử lại.');

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = '';
  let finished = false;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line) continue;
        const event = JSON.parse(line);
        readEvent(event, options);
        if (event.type === 'attempt' && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
          await new Promise(resolve => setTimeout(resolve, 85));
        }
        if (event.type === 'done') finished = true;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  if (!finished) throw new Error('Kết nối dừng trước khi có kết quả. Hãy chạy lại kịch bản.');
}

byId('controls').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!config || live || runButton.disabled) return;
  const options = { scenario: scenario.value, enforce: enforce.checked };
  for (const control of [runButton, scenario, enforce, byId('live')]) control.disabled = true;
  byId('run-label').textContent = 'Đang chạy…';
  setStatus('Đang chuẩn bị dữ liệu mẫu…', 'running');
  mfaCount = 0;
  probes = 0;
  attempts = [];
  campaigns = [];
  filter = undefined;
  lastResult = undefined;
  setSignal('ip-result', 'Đang theo dõi');
  setSignal('account-result', 'Đang theo dõi');
  setSignal('graph-result', options.enforce ? 'Đang theo dõi' : 'Đã tắt');
  byId('session-list').replaceChildren(element('li', 'session-empty', 'Đang phát lại các sự kiện đăng nhập sai.'));
  renderGraph();
  renderLog();
  try {
    await streamScenario(options);
  } catch (error) {
    setStatus(error.message, 'error');
  } finally {
    for (const control of [runButton, scenario, enforce, byId('live')]) control.disabled = false;
    byId('run-label').textContent = 'Phát lại log';
  }
});

function updateControls() {
  byId('scenario-description').textContent = descriptions[scenario.value];
  if (!lastResult) return;
  setStatus('Kết quả thuộc lần chạy trước. Bấm chạy để áp dụng cấu hình đang chọn.');
}

scenario.addEventListener('change', updateControls);
enforce.addEventListener('change', updateControls);
byId('clear-filter').addEventListener('click', () => {
  const { button } = nodeButtons[filter.field].get(filter.name);
  filter = undefined;
  renderGraph();
  renderLog();
  button.focus();
});

async function poll(version) {
  try {
    const response = await fetch('/api/live', {signal: AbortSignal.timeout(5000)});
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (version !== generation) return;
    const samples = data.events.filter(e => e.synthetic).length;
    byId('live-info').textContent = samples
      ? `Có ${samples} lượt sai từ log mẫu · Đăng nhập qua HTTP cục bộ`
      : 'Cửa sổ 60 giây · Cập nhật mỗi giây';
    config.now = data.now;
    audit = data.events.map((e, i) => ({...e, index: i + 1}));
    attempts = data.failures;
    campaigns = data.campaigns;
    mfaCount = audit.filter(e => e.event === 'mfa_required').length;
    renderGraph();
    renderLog();
    for (const [id, alert] of [['ip-result',data.ip_alert], ['account-result',data.account_alert]]) {
      setSignal(id, alert ? 'Cảnh báo' : 'Dưới ngưỡng', alert ? 'alert' : '');
    }
    setSignal('graph-result', campaigns.length ? 'Phát hiện cụm' : 'Chưa thấy cụm', campaigns.length ? 'alert' : '');
    const list = byId('session-list');
    list.replaceChildren();
    for (const e of audit.filter(e => !['login_failed','campaign_detected'].includes(e.event)).slice(-6).reverse()) {
      const li = element('li');
      li.append(element('span', '', e.account || '—'), element('span', 'signal', labels[e.event] || e.event));
      list.append(li);
    }
    if (!list.children.length) list.append(element('li', 'session-empty', 'Chưa có quyết định cấp phiên.'));
    const limit = data.truncated || attempts.length >= 512 ? ' · Đã chạm giới hạn bộ nhớ log' : '';
    setStatus('Cập nhật lúc ' + new Date(data.now * 1000).toLocaleTimeString('vi-VN') + limit);
  } catch {
    if (version === generation) setStatus('Mất kết nối. Dữ liệu có thể đã cũ, đang thử lại…', 'error');
  }
  if (version === generation) timer = setTimeout(() => poll(version), 1000);
}

function selectMode(value) {
  if (staticDemo || value === live || !config) return;
  live = value;
  generation++;
  clearTimeout(timer);
  byId('sample').setAttribute('aria-pressed', !live);
  byId('live').setAttribute('aria-pressed', live);
  byId('controls').hidden = live;
  byId('livebar').hidden = !live;
  byId('footer').textContent = live ? 'Sự kiện Web/API cục bộ · Nhóm 6' : 'Log tổng hợp · Thời gian mô phỏng · Nhóm 6';
  byId('graph-empty').textContent = live ? 'Chưa có lượt sai trong cửa sổ hiện tại.' : 'Phát lại log để xem các kết nối.';
  byId('probe').hidden = live;
  byId('recent').hidden = !live;
  byId('session-list').replaceChildren();
  filter = lastResult = undefined;
  attempts = [];
  campaigns = [];
  audit = [];
  mfaCount = 0;
  probes = 0;
  renderGraph();
  renderLog();
  for (const key of ['ip','account','graph']) setSignal(key + '-result', 'Chờ dữ liệu');
  if (!live) return byId('controls').requestSubmit();
  byId('portal-link').hidden = !config.live_port;
  if (!config.live_port) {
    byId('live-info').textContent = 'Đặt IPS_LAB_PASSWORD rồi chạy python dashboard.py --live-port 8000';
    return setStatus('Chế độ trực tiếp chưa được khởi động.');
  }
  byId('live-info').textContent = 'Cửa sổ 60 giây · Cập nhật mỗi giây';
  byId('portal-link').href = 'http://127.0.0.1:' + config.live_port + '/';
  setStatus('Đang kết nối Web/API…');
  poll(generation);
}

byId('sample').onclick = () => selectMode(false);
byId('live').onclick = () => selectMode(true);

async function initialize() {
  try {
    const response = await fetch(staticDemo ? '/config.json' : '/api/config');
    if (!response.ok) throw new Error();
    config = await response.json();
    byId('probe-account').textContent = config.probe_account;
    byId('probe-ip').textContent = config.probe_ip;
    renderGraph();
    runButton.disabled = false;
    if (config.live_port) selectMode(true);
    else byId('controls').requestSubmit();
  } catch {
    setStatus('Không kết nối được với lab. Kiểm tra máy chủ rồi tải lại trang.', 'error');
  }
}

initialize();
