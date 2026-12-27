// F1/F4/F5/F7/F9 运维面板：热更新、PTY 终端、分块传输、画像、热配置。
const OPS = { pty: null, updateTimer: null, xferTimer: null };
const b64utf8 = s => btoa(unescape(encodeURIComponent(s)));
const unb64 = s => { try { return new TextDecoder("utf-8").decode(Uint8Array.from(atob(s), c => c.charCodeAt(0))); } catch (e) { return ""; } };
function opsLog(id, s) { const e = $(id); if (e) { e.textContent += s; e.scrollTop = e.scrollHeight; } }
function opsStatus(id, s) { const e = $(id); if (e) e.textContent = s || ""; }

async function ptyOpen() {
  if (!S.cur) return toast("先选择会话", true);
  try {
    const j = await api("/api/term/open", {method:"POST", body:{session:S.cur, shell:$("pty-shell").value, cols:100, rows:30}});
    OPS.pty = j.stream || j.stream_id || j.id;
    opsLog("pty-out", "\n[PTY] opened " + OPS.pty + "\n");
  } catch (e) { toast("PTY 打开失败: " + e.message, true); }
}
async function ptyClose() {
  if (!OPS.pty) return;
  try { await api("/api/term/close", {method:"POST", body:{stream:OPS.pty}}); } catch (e) {}
  OPS.pty = null;
}
async function ptySend() {
  if (!OPS.pty) return toast("先打开 PTY", true);
  const i = $("pty-input"), s = i.value + "\r"; i.value = "";
  try { await api("/api/term/input", {method:"POST", body:{stream:OPS.pty, data_b64:b64utf8(s)}}); }
  catch (e) { toast("PTY 输入失败: " + e.message, true); }
}
async function opsLoadCfg() {
  if (!S.cur) return;
  try {
    const j = await api("/api/sessions/" + S.cur + "/config");
    $("ops-sleep").value = j.sleep; $("ops-jitter").value = j.jitter;
    opsStatus("ops-cfg-st", JSON.stringify(j.runtime_config || j, null, 2));
  } catch (e) { toast("读取配置失败: " + e.message, true); }
}
async function opsApplyCfg() {
  if (!S.cur) return;
  const patch = {sleep:Number($("ops-sleep").value), jitter:Number($("ops-jitter").value)};
  try { const j = await api("/api/sessions/" + S.cur + "/config", {method:"PATCH", body:{patch}});
    opsStatus("ops-cfg-st", JSON.stringify(j, null, 2)); }
  catch (e) { toast("应用配置失败: " + e.message, true); }
}
async function opsProfile() {
  if (!S.cur) return;
  try { const j = await api("/api/sessions/" + S.cur + "/profile");
    opsStatus("ops-profile-out", JSON.stringify(j, null, 2)); }
  catch (e) { toast("读取画像失败: " + e.message, true); }
}
async function opsUpdate() {
  if (!S.cur) return;
  const body = {session:S.cur, payload_name:$("ops-payload").value.trim(), inband:$("ops-inband").checked};
  if ($("ops-url").value.trim()) body.url_base = $("ops-url").value.trim();
  try {
    const j = await api("/api/update", {method:"POST", body});
    const uid = j.update_id; opsStatus("ops-upd-st", "更新 " + uid + " 已下发，等待…");
    clearInterval(OPS.updateTimer);
    OPS.updateTimer = setInterval(async () => {
      try { const u = await api("/api/update/" + uid);
        opsStatus("ops-upd-st", u.status + " / " + u.stage + (u.error ? " / " + u.error : ""));
        if (u.status === "done" || u.status === "failed") clearInterval(OPS.updateTimer);
      } catch (e) { clearInterval(OPS.updateTimer); }
    }, 1000);
  } catch (e) { toast("热更新失败: " + e.message, true); }
}
function opsXferPoll(id, out, isPut) {
  clearInterval(OPS.xferTimer);
  OPS.xferTimer = setInterval(async () => {
    try { const x = await api("/api/xfer/" + id);
      opsStatus(out, x.state + " " + x.offset + "/" + x.size + (x.saved_path ? " → " + x.saved_path : "") + (x.error ? " / " + x.error : ""));
      if (["done", "failed", "cancelled"].includes(x.state)) clearInterval(OPS.xferTimer);
    } catch (e) { clearInterval(OPS.xferTimer); }
  }, 500);
}
async function xferGet() {
  if (!S.cur) return;
  try { const j = await api("/api/xfer/get", {method:"POST", body:{session:S.cur,
      path:$("xfer-rpath").value.trim(), name:$("xfer-lname").value.trim(), enc:$("xfer-enc").value}});
    opsXferPoll(j.xfer_id, "xfer-get-st", false);
  } catch (e) { toast("下载失败: " + e.message, true); }
}
async function xferPut() {
  if (!S.cur) return;
  try { const j = await api("/api/xfer/put", {method:"POST", body:{session:S.cur,
      local_path:$("xfer-lname").value.trim(), remote_path:$("xfer-rpath").value.trim(), enc:$("xfer-enc").value}});
    opsXferPoll(j.xfer_id, "xfer-put-st", true);
  } catch (e) { toast("上传失败: " + e.message, true); }
}
function opsOnEvent(k, d) {
  if (!OPS.pty || d.stream !== OPS.pty) return;
  if (k === "term_data" && d.data) opsLog("pty-out", unb64(d.data));
  else if (k === "term_exit") { opsLog("pty-out", "\n[exit " + d.code + "]\n"); OPS.pty = null; }
  else if (k === "term_error") { opsLog("pty-out", "\n[error] " + (d.error || "") + "\n"); }
}
document.addEventListener("DOMContentLoaded", () => {
  if (!$("p-ops")) return;
  $("pty-open").onclick = ptyOpen; $("pty-close").onclick = ptyClose;
  $("pty-send").onclick = ptySend;
  $("pty-input").onkeydown = e => { if (e.key === "Enter") { e.preventDefault(); ptySend(); } };
  $("ops-cfg-load").onclick = opsLoadCfg; $("ops-cfg-apply").onclick = opsApplyCfg;
  $("ops-profile-btn").onclick = opsProfile; $("ops-upd-btn").onclick = opsUpdate;
  $("xfer-get-btn").onclick = xferGet; $("xfer-put-btn").onclick = xferPut;
});
