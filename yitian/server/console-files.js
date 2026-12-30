// 倚天剑控制台 · 文件浏览面板（自 console.js 拆分，1.1.1）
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
