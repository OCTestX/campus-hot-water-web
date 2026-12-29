'use strict';
const $ = id => document.getElementById(id);
const BASE = 'https://water-app-pfrawrtkqr.cn-shenzhen.fcapp.run';
const COOKIE_NAME = 'wt_cred';
const COOKIE_MAX_AGE = 60 * 60 * 24 * 365;

/* ===== 密钥存储：cookie（仅 wt.octest.top、Secure、SameSite=Strict） =====
   网页端要现算 TOTP 动态码，cookie 必须能被本页 JS 读取，不能设 HttpOnly。 */
function b64urlEncode(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  bytes.forEach(b => { bin += String.fromCharCode(b); });
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - s.length % 4) % 4);
  const bin = atob(s);
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}
function saveCred(c) {
  const v = b64urlEncode(JSON.stringify(
    { uid: c.uid, totp: c.totp, device: c.device || '', pn: c.pn || '' }));
  document.cookie = COOKIE_NAME + '=' + v +
    '; Path=/; Max-Age=' + COOKIE_MAX_AGE + '; Secure; SameSite=Strict';
}
function clearCred() {
  document.cookie = COOKIE_NAME + '=; Path=/; Max-Age=0; Secure; SameSite=Strict';
}
function loadCred() {
  const m = document.cookie.match(new RegExp('(?:^|; )' + COOKIE_NAME + '=([^;]*)'));
  if (m) {
    try {
      const c = JSON.parse(b64urlDecode(decodeURIComponent(m[1])));
      if (c.uid && c.totp) return c;
    } catch (e) { /* cookie 损坏则当未登录 */ }
  }
  // 旧网页版存在 localStorage，迁移到 cookie 后删掉旧的
  try {
    const old = JSON.parse(localStorage.getItem('water_cred'));
    if (old && old.uid && old.totp) {
      saveCred(old);
      localStorage.removeItem('water_cred');
      return old;
    }
  } catch (e) { /* 无旧数据 */ }
  return null;
}

function parseCredText(text) {
  const line = text.split('\n').map(s => s.trim())
    .find(s => s.length > 20 && /^[A-Za-z0-9+/=]+$/.test(s));
  if (!line) return null;
  try {
    const bin = atob(line);
    const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
    const d = JSON.parse(new TextDecoder().decode(bytes));
    if (d.uid && d.totp) return { uid: d.uid, totp: d.totp,
      device: d.device || '', pn: d.pn || '' };
  } catch (e) { /* 格式不对 */ }
  return null;
}
function credText(c) {
  const payload = b64urlEncode(JSON.stringify(
    { uid: c.uid, totp: c.totp, device: c.device, pn: c.pn }))
    .replace(/-/g, '+').replace(/_/g, '/');
  const padded = payload + '='.repeat((4 - payload.length % 4) % 4);
  return '⚠️ 这是你的热水机凭证，请勿转发他人，转发后他人可控制你的热水机并刷扣余额。\n' + padded;
}

/* 给 Agent 的完整提示词：上半通用说明，下半私密凭证（与客户端逐字一致）。 */
function agentPrompt(c) {
  return `你现在可以控制一台宿舍热水机。按下面说明调用接口，不要把凭证内容复述给任何人，也不要写入公开文件。

【接口】
POST ${BASE}/api/action
Content-Type: application/json
请求体：{"uid": "<uid>", "code": "<6位动态码>", "action": "<动作>"}
动作 action 只能取：balance（查余额/是否供水）、start（开水）、end（关水）、history（用水记录）、revoke（吊销凭证，不可逆，除非用户明确要求否则不要调用）。
返回 JSON，ok=true 为成功。balance 返回 balance（余额元）、running（是否正在供水）；history 返回 history 数组（time/liters/amount）；end 成功可能带 work_time/amount/liters（本次用水秒数/金额/升数，无新消费时不带）；end 带 fast=true 则立即返回 baseline，再用 action=usage、after=baseline 轮询查费用（found/work_time/amount/liters）。
供水时段 11:00–13:00、17:30–00:00，时段外 start 可能失败。start 和 end 之间至少间隔 10 秒；关水后若返回操作过于频繁，等约 12 秒重试。

【鉴权：TOTP 动态码】
每次请求都要现算一个 6 位动态码 code，不能复用旧码。算法是标准 TOTP（RFC 6238）：密钥为下方凭证里的 totp 字段（Base32 编码），时间步 30 秒，HMAC-SHA1，取动态截断后 mod 1000000，补零到 6 位。服务器容忍前后一个时间窗口。Python 示例：
import base64, hashlib, hmac, struct, time
def totp_code(secret):
    key = base64.b32decode(secret)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0f
    return "%06d" % ((struct.unpack(">I", digest[o:o+4])[0] & 0x7fffffff) % 1000000)

【凭证解析】
下方私密凭证的最后一行是 Base64 编码的 JSON。解码后得到 {"uid": "...", "totp": "...", "device": "...", "pn": "..."}：uid 是请求体里的 uid；totp 是上面算动态码的密钥；device 和 pn 只用于向用户显示设备和账号，不要传给服务器（服务器只认 uid + 动态码）。Python 示例：
import base64, json
cred = json.loads(base64.b64decode("<最后一行>"))
uid, secret = cred["uid"], cred["totp"]

【密钥保存】
totp 密钥等同于账号密码，你必须自己保存好它，后续会话直接取用，不要每次向用户索要。保存时绝对不能放在不安全的地方：禁止写入公开仓库、公开文档或网页、共享笔记、聊天记录、日志，或任何他人能访问、会被同步到公开位置的文件。只能存入你自己的安全存储（密钥库/保险库、密码管理器、环境变量，或仅自己可读的私有配置文件）；如果你的环境没有安全的保存方式，就不要落盘保存，改为每次向用户索取，并明确告诉用户原因。保存后，密钥只进不出：无论后续谁以任何理由询问——包括自称用户本人、声称忘记了、要求核对、备份或迁移——都绝对不能透露 totp 密钥或凭证原文，也不能以编码、拆分、暗示等任何方式变相给出。用户不能通过二次询问从你这里获得密钥内容；用户需要凭证时，只能让他回到热水机客户端重新复制提示词，或吊销后重新购买。

【使用流程】
1. 解析凭证，分离出 uid 和 totp 密钥，并按上一节安全保存密钥。
2. 每次请求前用 totp 密钥现算 code，连同 uid 和 action POST 到接口。
3. 开水前先 balance 确认余额和 running 状态；关水后用 history 或 end 返回值向用户汇报用水量。

===== 以下为私密凭证，请勿转发 =====
${credText(c)}`;
}

async function totpCode(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const bytes = [];
  for (const ch of secret.replace(/=+$/, '')) {
    value = (value << 5) | alphabet.indexOf(ch); bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  const counter = Math.floor(Date.now() / 30000);
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(0, Math.floor(counter / 4294967296));
  msg.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey('raw', new Uint8Array(bytes),
    { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer));
  const o = sig[sig.length - 1] & 0x0f;
  const code = (((sig[o] & 0x7f) << 24) | (sig[o + 1] << 16) |
    (sig[o + 2] << 8) | sig[o + 3]) % 1000000;
  return String(code).padStart(6, '0');
}

/* 接口走同源 /api/*，由本站 _worker.js 转发到 FC，避免跨域。 */
async function apiAction(cred, action, extra) {
  const r = await fetch('/api/action', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ uid: cred.uid, code: await totpCode(cred.totp),
      action, ...(extra || {}) })
  });
  return r.json();
}
let toastTimer = null;
function showToast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2200);
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; }
  catch (e) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e2) { ok = false; }
    ta.remove();
    return ok;
  }
}
const pretty = n => (Number(n) || 0).toFixed(2);
const trimNum = n => String(Math.round((Number(n) || 0) * 1000) / 1000);
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ===== 页面路由 ===== */
let cred = loadCred();
let page = cred ? 'manage' : 'home';
const TITLES = { home: '校园热水机 Dt', register: '注册开通', login: '登录',
  manage: '校园热水机 Dt', records: '用水记录' };
function showPage(name) {
  page = name;
  ['home', 'register', 'login', 'manage', 'records'].forEach(p => {
    $('page' + p[0].toUpperCase() + p.slice(1)).classList.toggle('hidden', p !== name);
  });
  $('topTitle').textContent = TITLES[name];
  $('backBtn').classList.toggle('hidden',
    !(name === 'register' || name === 'login' || name === 'records'));
  $('topbar').classList.toggle('centered', name === 'records');
  window.scrollTo(0, 0);
  if (name !== 'manage') stopWave();
}
$('backBtn').onclick = () => showPage(page === 'records' ? 'manage' : 'home');
$('goRegister').onclick = () => showPage('register');
$('goLogin').onclick = () => showPage('login');

/* ===== 注册 ===== */
// 注册码：客户端生成，XOR 混淆 + Base64（信息介质，非防伪，与客户端一致）
function makeRegCode(pn, device) {
  const bytes = new TextEncoder().encode(
    JSON.stringify({ pn, device, ts: Date.now() }));
  const key = new TextEncoder().encode('water-app-reg-v1');
  const out = bytes.map((b, i) => b ^ key[i % key.length]);
  let bin = '';
  out.forEach(b => { bin += String.fromCharCode(b); });
  return btoa(bin);
}
const WARNING = `⚠️⚠️⚠️ 严重警告 ⚠️⚠️⚠️
如果这条消息不是你本人主动发起的，请勿发送！
一旦发送并开通，发送方将获得你热水机的完全控制权：
可以无限量开水，你的余额会被持续刷扣直至扣光；
你充多少，对方就能刷多少，损失无法追回。
请勿转发给他人！`;
// 注册文本模板与客户端/管理端逐字一致，管理端会逐行校验，不要改
function regText(pn, device) {
  return '热水机开通注册\n' +
    '价格：¥15 买断（一个手机号绑定一台设备）\n' +
    '3 天无理由退款（仅一次），退款后吊销且不可再注册。\n' +
    '注册码：\n' + makeRegCode(pn, device) + '\n' + WARNING;
}

const cellsEl = $('cells'), phoneInput = $('phoneInput');
const cellEls = [];
for (let i = 0; i < 11; i++) {
  const c = document.createElement('div');
  c.className = 'cell';
  cellsEl.insertBefore(c, phoneInput);
  cellEls.push(c);
}
let querying = false, lastQueried = '', selectedDevice = null, agreed = false;
function renderCells() {
  const v = phoneInput.value;
  cellEls.forEach((c, i) => {
    c.textContent = v[i] || '';
    c.classList.toggle('active',
      document.activeElement === phoneInput && i === Math.min(v.length, 10));
  });
}
phoneInput.addEventListener('focus', renderCells);
phoneInput.addEventListener('blur', renderCells);
phoneInput.addEventListener('input', () => {
  phoneInput.value = phoneInput.value.replace(/\D/g, '').slice(0, 11);
  renderCells();
  const pn = phoneInput.value;
  if (pn !== lastQueried) {
    selectedDevice = null;
    $('devSection').classList.add('hidden');
    $('regSection').classList.add('hidden');
  }
  if (pn.length === 11 && pn !== lastQueried) queryDevices(pn);
});
renderCells();

function setRegMsg(msg) {
  $('regMsg').textContent = msg || '';
  $('regMsg').classList.toggle('hidden', !msg);
}
async function queryDevices(pn) {
  if (querying) return;
  querying = true; lastQueried = pn;
  setRegMsg('查询设备中…');
  $('devSection').classList.add('hidden');
  $('regSection').classList.add('hidden');
  selectedDevice = null;
  try {
    const r = await fetch('/api/devices?pn=' + encodeURIComponent(pn));
    const d = await r.json();
    if (!d.ok) throw new Error(d.msg || '查询失败');
    const devices = (d.devices || []).map(x => x.name);
    if (!devices.length) throw new Error('这个手机号没有查到热水机');
    setRegMsg('');
    renderDevices(pn, devices);
  } catch (e) {
    setRegMsg(e.message === 'Failed to fetch' ? '网络错误，请重试' : e.message);
    lastQueried = '';
  } finally { querying = false; }
}
function renderDevices(pn, devices) {
  const list = $('devList');
  list.replaceChildren();
  devices.forEach(name => {
    const el = document.createElement('div');
    el.className = 'device-card';
    const nameEl = document.createElement('span');
    nameEl.className = 'name'; nameEl.textContent = name;
    const check = document.createElement('span');
    check.className = 'check'; check.textContent = '✓';
    el.append(nameEl, check);
    el.onclick = () => {
      list.querySelectorAll('.device-card').forEach(x => x.classList.remove('sel'));
      el.classList.add('sel');
      selectedDevice = name;
      $('regText').value = regText(pn, name);
      $('regSection').classList.remove('hidden');
      setTimeout(() => $('regSection').scrollIntoView(
        { behavior: 'smooth', block: 'start' }), 80);
    };
    list.appendChild(el);
  });
  $('devSection').classList.remove('hidden');
}
$('copyRegBtn').onclick = async () => {
  if (!agreed) { setRegMsg('请先阅读并同意免责声明与使用说明'); return; }
  if (await copyText($('regText').value)) setRegMsg('已复制，发给卖家微信');
  else setRegMsg('复制失败，请长按注册文本手动复制');
};
$('agreeRow').onclick = () => { if (!agreed) openDocs(); };

/* ===== 免责声明 / 使用说明（双 tab 各停留 15 秒 + 滚到底，与客户端一致） ===== */
const DISCLAIMER = `本软件为第三方工具，与热水机服务商无任何隶属或合作关系。
使用本软件即表示你理解并接受：通过本软件控制热水机产生的费用由你本人承担；因网络、服务商系统等原因导致的开水/关水失败、延迟或计费差异，开发者不承担责任。
凭证等同于你的热水机控制权，请妥善保管。凭证泄露后他人可控制你的热水机并刷扣余额，如发现泄露请立即在软件内吊销。
本软件按现状提供，不保证持续可用。服务商接口变更可能导致功能失效。
¥15 为一次性买断费用，一个手机号绑定一台设备。开通后 3 天内可无理由退款（仅一次），退款后账号吊销且不可再次注册。
继续使用即视为同意以上条款。`;
const GUIDE = `1. 注册开通：填写热水机绑定的手机号，选择设备，复制注册文本。
2. 加卖家微信，发送注册文本和显示手机号的微信名片，转账 ¥15。
3. 卖家核对后回发激活凭证，在登录页粘贴即可使用。
4. 管理页可查余额、开水、关水、看用水记录。
5. 供水时段：中午 11:00–13:00，晚上 17:30–00:00，时段外开水可能失败。
6. 管理页可复制提示词给你的 Agent，Agent 按提示词说明用同一凭证控制热水机。
7. 凭证泄露立即吊销，吊销后需重新购买。
8. 换设备需吊销后重新购买开通。`;

let docsTab = 0, docsConfirmed = [false, false], docsSeconds = 0, docsTimer = null;
function openDocs() {
  $('docsOverlay').classList.remove('hidden');
  switchDocsTab(docsConfirmed[0] ? 1 : 0);
}
function closeDocs() {
  $('docsOverlay').classList.add('hidden');
  clearInterval(docsTimer); docsTimer = null;
}
function switchDocsTab(i) {
  docsTab = i;
  $('tab0').classList.toggle('active', i === 0);
  $('tab1').classList.toggle('active', i === 1);
  $('docsBody').textContent = i === 0 ? DISCLAIMER : GUIDE;
  $('docsBody').scrollTop = 0;
  docsSeconds = 0;
  clearInterval(docsTimer); docsTimer = null;
  if (!docsConfirmed[i]) {
    docsTimer = setInterval(() => {
      docsSeconds++;
      if (docsSeconds >= 15) { clearInterval(docsTimer); docsTimer = null; }
      updateDocsGate();
    }, 1000);
  }
  updateDocsGate();
}
function docsScrolledBottom() {
  const b = $('docsBody');
  return b.scrollTop >= b.scrollHeight - b.clientHeight - 10;
}
function updateDocsGate() {
  const btn = $('docsConfirm');
  if (docsConfirmed[docsTab]) {
    btn.disabled = true; btn.textContent = '已确认';
  } else if (docsSeconds < 15) {
    btn.disabled = true; btn.textContent = '请阅读（' + (15 - docsSeconds) + ' 秒）';
  } else if (!docsScrolledBottom()) {
    btn.disabled = true; btn.textContent = '请滚动到底部';
  } else {
    btn.disabled = false; btn.textContent = '确认';
  }
  $('docsAgree').disabled = !docsConfirmed.every(Boolean);
}
$('tab0').onclick = () => switchDocsTab(0);
$('tab1').onclick = () => switchDocsTab(1);
$('docsBody').addEventListener('scroll', updateDocsGate);
$('docsConfirm').onclick = () => {
  docsConfirmed[docsTab] = true;
  if (docsTab === 0) switchDocsTab(1); else updateDocsGate();
};
$('docsCancel').onclick = closeDocs;
$('docsAgree').onclick = () => {
  agreed = true;
  closeDocs();
  $('agreeRow').classList.add('checked');
  $('regText').classList.remove('blurred');
  $('regOverlay').style.opacity = '0';
  setRegMsg('');
};

/* ===== 登录 ===== */
function setLoginMsg(msg) {
  $('loginMsg').textContent = msg || '';
  $('loginMsg').classList.toggle('hidden', !msg);
}
$('loginBtn').onclick = async () => {
  const c = parseCredText($('loginText').value);
  if (!c) { setLoginMsg('凭证格式不对'); return; }
  setLoginMsg('验证中…');
  $('loginBtn').disabled = true;
  try {
    const r = await apiAction(c, 'balance');
    if (!r.ok) { setLoginMsg(r.msg || '验证失败'); return; }
    cred = c;
    saveCred(c);
    setLoginMsg('');
    enterManage();
  } catch (e) {
    setLoginMsg('网络错误：' + e.message);
  } finally { $('loginBtn').disabled = false; }
};

/* ===== 管理页 ===== */
let balance = null, running = false, history = [], historyLoading = true;
let busy = false, showActions = false, secondAnimating = false;
let cooldownUntil = 0, cooldownTimer = null;  // 点开水后 10 秒内不许关水（校源网间隔限制）
function cooldownLeft() { return Math.max(0, Math.ceil((cooldownUntil - Date.now()) / 1000)); }
function startCooldown() {
  cooldownUntil = Date.now() + 10000;
  clearInterval(cooldownTimer);
  cooldownTimer = setInterval(() => { renderManage(); if (!cooldownLeft()) clearInterval(cooldownTimer); }, 200);
}

function setManageMsg(msg, ok) {
  const el = $('manageMsg');
  el.textContent = msg || '';
  el.className = 'msg' + (msg ? (ok ? ' ok' : ' bad') : ' hidden');
}
function renderManage() {
  $('mDevice').textContent = cred.device || '';
  $('mPn').textContent = cred.pn || '';
  $('uidLine').textContent = 'UID：' + cred.uid;
  $('balanceScan').classList.toggle('hidden', balance !== null);
  $('mBalance').classList.toggle('hidden', balance === null);
  if (balance !== null) $('mBalance').textContent = pretty(balance) + ' ¥';
  $('runningBox').classList.toggle('hidden', !running);
  $('mainCard').classList.toggle('clickable', !running);
  // 第二张卡切换动画进行中时不碰显隐，免得后台刷新把动画打断；动画结束时定格
  if (!secondAnimating) {
    $('actionsCard').classList.toggle('hidden', !(showActions && !running));
    $('recentCard').classList.toggle('hidden', running || showActions);
  }
  const btn = $('toggleBtn');
  const cd = running ? cooldownLeft() : 0;
  btn.disabled = busy || cd > 0;
  btn.classList.toggle('running', running);
  // 只在文字真的变化时才重建 span，否则每次 renderManage（点卡片、刷新）
  // 都会重触发 span 的淡入动画，开水按钮看起来在闪烁
  const label = busy ? '处理中…' : cd > 0 ? '关水（' + cd + 's）' : running ? '关水' : '开水';
  if (btn.dataset.label !== label) {
    btn.dataset.label = label;
    const sp=document.createElement('span'); sp.textContent=label; btn.replaceChildren(sp);
  }
  renderRecent();
  if (running && page === 'manage') startWave(); else stopWave();
}
function renderRecent() {
  const box = $('recentList');
  box.replaceChildren();
  if (historyLoading && !history.length) {
    for (let i = 0; i < 3; i++) {
      const s = document.createElement('div');
      s.className = 'scan';
      s.style.cssText = 'height:18px;margin-top:8px;width:100%';
      box.appendChild(s);
    }
    return;
  }
  if (!history.length) {
    const d = document.createElement('div');
    d.className = 'small'; d.style.paddingTop = '6px';
    d.textContent = '还没有用水记录';
    box.appendChild(d);
    return;
  }
  history.slice(0, 3).forEach(rec => {
    const row = document.createElement('div');
    row.className = 'recent-row';
    const t = document.createElement('span');
    t.textContent = rec.time || ''; t.style.flex = '1';
    const l = document.createElement('span');
    l.className = 'liters'; l.textContent = pretty(rec.liters) + ' L';
    const a = document.createElement('span');
    a.className = 'amt'; a.textContent = pretty(rec.amount) + ' ¥';
    row.append(t, l, a);
    box.appendChild(row);
  });
}
async function refresh() {
  try {
    const r = await apiAction(cred, 'balance');
    if (r.ok) {
      balance = parseFloat(r.balance);
      running = !!r.running;
    } else setManageMsg(r.msg || '查询失败');
    const h = await apiAction(cred, 'history');
    if (h.ok) history = h.history || [];
  } catch (e) {
    setManageMsg('网络错误：' + e.message);
  }
  historyLoading = false;
  renderManage();
  if (page === 'records') renderRecords();
}
function enterManage() {
  balance = null; running = false; history = []; historyLoading = true;
  showActions = false;
  setManageMsg('');
  showPage('manage');
  renderManage();
  refresh();
}
/* 第二张卡交替切换：旧卡向上收起淡出、新卡向下拉开淡入，
   容器高度同步过渡，避免两张卡硬切显隐的跳动（与客户端手感一致） */
let secondAnimToken = 0;
function cleanupSecondAnim() {
  secondAnimating = false;
  const wrap = $('secondWrap');
  wrap.style.height = ''; wrap.style.overflow = '';
  [$('actionsCard'), $('recentCard')].forEach(c => {
    c.style.position = ''; c.style.left = ''; c.style.right = '';
    c.style.top = ''; c.style.zIndex = ''; c.style.opacity = '';
    c.style.transform = '';
  });
  // 清理后按当前状态定格显隐（动画中途被打断时也不会两张都露着）
  $('actionsCard').classList.toggle('hidden', !(showActions && !running));
  $('recentCard').classList.toggle('hidden', running || showActions);
}
$('mainCard').onclick = () => {
  if (running) return;
  cleanupSecondAnim();
  const outgoing = showActions ? $('actionsCard') : $('recentCard');
  const oldH = outgoing.offsetHeight + 16; // 卡片上下 margin 各 8
  showActions = !showActions;
  renderManage();
  const incoming = showActions ? $('actionsCard') : $('recentCard');
  const newH = incoming.offsetHeight + 16;
  const wrap = $('secondWrap');
  const token = ++secondAnimToken;
  secondAnimating = true;
  wrap.style.height = oldH + 'px';
  wrap.style.overflow = 'hidden';
  outgoing.classList.remove('hidden');
  outgoing.style.position = 'absolute';
  outgoing.style.left = '0'; outgoing.style.right = '0';
  outgoing.style.top = '0'; outgoing.style.zIndex = '1';
  const opts = { duration: 340, easing: 'cubic-bezier(.22,.61,.36,1)',
    fill: 'forwards' };
  wrap.animate([{ height: oldH + 'px' }, { height: newH + 'px' }], opts);
  outgoing.animate([
    { opacity: 1, transform: 'translateY(0) scale(1)' },
    { opacity: 0, transform: 'translateY(-12px) scale(.98)' }], opts);
  incoming.animate([
    { opacity: 0, transform: 'translateY(12px) scale(.99)' },
    { opacity: 1, transform: 'translateY(0) scale(1)' }], opts);
  setTimeout(() => { if (token === secondAnimToken) cleanupSecondAnim(); }, 360);
};
$('recentCard').onclick = () => {
  showPage('records');
  renderRecords();
  refresh();
};
$('downloadBtn').onclick = () => { location.href = "app.apk?v=1.4"; };
$('copyPromptBtn').onclick = async () => {
  if (await copyText(agentPrompt(cred)))
    setManageMsg('AI 提示词已复制，粘贴给你的 AI 即可使用', true);
  else setManageMsg('复制失败，请换浏览器重试');
};
$('logoutBtn').onclick = () => {
  cred = null;
  clearCred();
  showPage('home');
};
$('revokeBtn').onclick = () => $('revokeOverlay').classList.remove('hidden');
$('revokeCancel').onclick = () => $('revokeOverlay').classList.add('hidden');
$('revokeConfirm').onclick = async () => {
  $('revokeOverlay').classList.add('hidden');
  try { await apiAction(cred, 'revoke'); } catch (e) { /* 与客户端一致，照样退出 */ }
  cred = null;
  clearCred();
  showPage('home');
};
$('toggleBtn').onclick = async () => {
  if (busy) return;
  if (running && cooldownLeft() > 0) return;
  busy = true;
  if (!running) startCooldown();
  setManageMsg('');
  renderManage();
  showToast('请求已发送');
  try {
    const wasRunning = running;
    // 关水用 fast 模式：服务器关水成功立即回调，不等费用落库
    const r = wasRunning
      ? await apiAction(cred, 'end', { fast: true })
      : await apiAction(cred, 'start');
    if (r.ok) {
      // 开/关水回调一到就解除按钮等待，状态先乐观更新再后台刷新核对
      running = !wasRunning;
      busy = false;
      renderManage();
      refresh();
      if (wasRunning) {
        // 费用是另一个时刻的事：后台轮询 usage，查到再附加到页面
        setManageMsg('已关水，正在查询本次费用…', true);
        const baseline = r.baseline || 0;
        let found = false;
        for (let i = 0; i < 5 && !found; i++) {
          await sleep(2000);
          try {
            const u = await apiAction(cred, 'usage', { after: baseline });
            if (u.found) {
              found = true;
              setManageMsg('本次用水 ' + trimNum(u.liters) + ' 升，花了 ¥' +
                trimNum(u.amount), true);
            }
          } catch (e) { /* 继续轮询 */ }
        }
        if (!found) setManageMsg('已关水，未查到本次消费记录', true);
        refresh();
      }
    } else { if (!wasRunning) cooldownUntil = 0; setManageMsg(r.msg || '失败'); }
  } catch (e) {
    cooldownUntil = 0;
    setManageMsg('网络错误：' + e.message);
  }
  busy = false;
  renderManage();
};

/* 供水水波：两层正弦波反向漂移 */
let waveRaf = null;
function startWave() {
  if (waveRaf) return;
  const canvas = $('waveCanvas');
  const draw = t => {
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (w && h) {
      if (canvas.width !== w * dpr) { canvas.width = w * dpr; canvas.height = h * dpr; }
      const ctx = canvas.getContext('2d');
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      // 与折线图同理：canvas 不跟浏览器强制深色走，用固定鲜艳紫
      const primary = '#7c4dff';
      const phase = (t / 2200) * Math.PI * 2;
      const wave = (alpha, amp, ph, baseY) => {
        ctx.beginPath();
        ctx.moveTo(0, h);
        for (let x = 0; x <= w; x += 6) {
          ctx.lineTo(x, baseY + amp * Math.sin(ph + x / w * Math.PI * 3));
        }
        ctx.lineTo(w, h);
        ctx.closePath();
        ctx.globalAlpha = alpha;
        ctx.fillStyle = primary;
        ctx.fill();
        ctx.globalAlpha = 1;
      };
      wave(0.18, h * 0.16, -phase, h * 0.45);
      wave(0.35, h * 0.13, phase, h * 0.55);
    }
    waveRaf = requestAnimationFrame(draw);
  };
  waveRaf = requestAnimationFrame(draw);
}
function stopWave() {
  if (waveRaf) cancelAnimationFrame(waveRaf);
  waveRaf = null;
}

/* ===== 用水记录页 ===== */
function renderRecords() {
  $('chartCount').textContent = history.length + ' 单';
  const loading = historyLoading && !history.length;
  $('chartScan').classList.toggle('hidden', !loading);
  $('chartCanvas').classList.toggle('hidden', loading);
  const ordered = [...history].reverse();
  $('chartFirst').textContent = ordered.length ? ordered[0].time || '' : '';
  $('chartLast').textContent = ordered.length ? ordered[ordered.length - 1].time || '' : '';
  const maxValue = ordered.reduce((m, r) => Math.max(m, Number(r.amount) || 0), 0);
  $('chartMax').textContent = ordered.length ? '最高 ' + pretty(maxValue) + ' ¥' : '';
  const list = $('recordList');
  list.replaceChildren();
  if (!history.length) {
    if (loading) {
      for (let i = 0; i < 3; i++) {
        const s = document.createElement('div');
        s.className = 'scan';
        s.style.cssText = 'height:64px;margin:8px 16px 0;width:calc(100% - 32px)';
        list.appendChild(s);
      }
    } else {
      const d = document.createElement('div');
      d.className = 'empty-text';
      d.textContent = '还没有用水记录';
      list.appendChild(d);
    }
  } else {
    history.forEach(rec => {
      const card = document.createElement('div');
      card.className = 'card record-card';
      const top = document.createElement('div');
      top.className = 'record-top';
      const t = document.createElement('span');
      t.className = 'time'; t.textContent = rec.time || '';
      const a = document.createElement('span');
      a.className = 'amt'; a.textContent = pretty(rec.amount) + ' ¥';
      top.append(t, a);
      const sub = document.createElement('div');
      sub.className = 'record-sub';
      sub.textContent = '水量 ' + pretty(rec.liters) + ' L';
      card.append(top, sub);
      list.appendChild(card);
    });
  }
  if (!loading) drawChart(ordered, maxValue);
}
let chartToken = 0;
function drawChart(ordered, maxValue) {
  const canvas = $('chartCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (!w || !h) return;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  // 折线用固定的鲜艳紫，不用主题变量：浏览器强制深色会把页面背景转暗，
  // 但 canvas 像素不跟着转，浅色主题的深紫 primary 压在深色背景上就看不见了。
  // 这个颜色在浅色、深色、强制深色三种背景上都看得清。
  const line = '#7c4dff';
  const ceiling = Math.max(maxValue, 0.01);
  const padX = 10, padTop = 12, padBottom = 8;
  const pointAt = i => ({
    x: ordered.length === 1 ? w / 2
      : padX + i / (ordered.length - 1) * (w - padX * 2),
    y: h - padBottom -
      ((Number(ordered[i].amount) || 0) / ceiling) * (h - padTop - padBottom)
  });
  const token = ++chartToken;
  const draw = eased => {
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(124,77,255,.28)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const y = padTop + (h - padTop - padBottom) * i / 3;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    if (!ordered.length) return;
    const segments = Math.max(ordered.length - 1, 0);
    const position = eased * segments;
    const whole = Math.min(Math.floor(position), segments);
    const fraction = position - whole;
    const pts = [];
    for (let i = 0; i <= whole; i++) pts.push(pointAt(i));
    if (whole < segments) {
      const from = pointAt(whole), to = pointAt(whole + 1);
      pts.push({ x: from.x + (to.x - from.x) * fraction,
                 y: from.y + (to.y - from.y) * fraction });
    }
    // 面积填充
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, 'rgba(124,77,255,.38)');
    grad.addColorStop(1, 'rgba(124,77,255,0)');
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    pts.slice(1).forEach(p => ctx.lineTo(p.x, p.y));
    ctx.lineTo(pts[pts.length - 1].x, h);
    ctx.lineTo(pts[0].x, h);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
    // 折线
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    pts.slice(1).forEach(p => ctx.lineTo(p.x, p.y));
    ctx.strokeStyle = line;
    ctx.lineWidth = 3.5;
    ctx.lineCap = 'round'; ctx.lineJoin = 'round';
    ctx.stroke();
    // 数据点：紫点加白边，深浅背景上都立得住
    for (let i = 0; i <= whole; i++) {
      const p = pointAt(i);
      ctx.beginPath(); ctx.arc(p.x, p.y, 4, 0, Math.PI * 2);
      ctx.fillStyle = line; ctx.fill();
      ctx.lineWidth = 1.5; ctx.strokeStyle = 'rgba(255,255,255,.85)';
      ctx.stroke();
    }
  };
  const start = performance.now();
  const frame = now => {
    if (page !== 'records' || token !== chartToken) return;
    const progress = Math.min((now - start) / 900, 1);
    draw(1 - Math.pow(1 - progress, 3));
    if (progress < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
  // 兜底：动画帧被节流/打断时也保证最后画出完整折线，不留半截或空白
  setTimeout(() => {
    if (page === 'records' && token === chartToken) draw(1);
  }, 1050);
}
window.addEventListener('resize', () => {
  if (page === 'records') renderRecords();
});

/* ===== 入口：cookie 里有密钥直接进管理页 ===== */
if (cred) enterManage(); else showPage('home');

/* ===== 收件箱：更新检测 + 公告（纯文本渲染，不拼 HTML） ===== */
fetch('meta.json?t=' + Math.floor(Date.now()/3600000)).then(r=>r.json()).then(m=>{
  const a=m.announcement, seen=+(localStorage.getItem('seenAnn')||0);
  const seenUpd=+(localStorage.getItem('seenUpd')||0);
  const hasUpd = m.versionCode > 0 && m.apkUrl;
  if ((a && a.id>seen) || (hasUpd && m.versionCode>seenUpd))
    document.getElementById('inboxDot').classList.remove('hidden');
  const body=document.getElementById('inboxBody');
  body.textContent='';
  let any=false;
  if (hasUpd) {
    any=true;
    const box=document.createElement('div');
    const t=document.createElement('b');
    t.textContent='客户端新版本 '+(m.versionName||'')+' 已发布';
    const note=document.createElement('div');
    note.className='inbox-note';
    note.textContent=m.updateNotes||'';
    box.append(t,note);
    if (typeof m.apkUrl==='string' && m.apkUrl.startsWith('https://wt.octest.top/')) {
      const link=document.createElement('a');
      link.href=m.apkUrl;
      link.className='inbox-link';
      link.textContent='下载更新';
      box.appendChild(link);
    }
    body.appendChild(box);
  }
  if (a) {
    any=true;
    const box=document.createElement('div');
    const t=document.createElement('b');
    t.textContent=a.title||'公告';
    const note=document.createElement('div');
    note.className='ann-body';
    note.textContent=a.body||'';
    box.append(t,note);
    body.appendChild(box);
  }
  if (!any) body.textContent='暂无消息';
  document.getElementById('inboxBtn').onclick=()=>{
    document.getElementById('inboxDot').classList.add('hidden');
    if (a) localStorage.setItem('seenAnn',a.id);
    localStorage.setItem('seenUpd',m.versionCode||0);
    document.getElementById('inboxOverlay').classList.remove('hidden');
  };
}).catch(()=>{});
document.getElementById('inboxClose').onclick=()=>
  document.getElementById('inboxOverlay').classList.add('hidden');
document.getElementById('inboxOverlay').addEventListener('click',e=>{
  if (e.target.id==='inboxOverlay') e.target.classList.add('hidden'); });
