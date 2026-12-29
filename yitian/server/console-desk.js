// 控制台实时桌面：WS desk_frame 渲染、鼠标/键盘/文本输入、tune。
const DESK = { stream: null, session: null, info: null, lastMove: 0, lastPos: [0.5, 0.5] };

function deskSetState(t) { const e = $("dk-state"); if (e) e.textContent = t || ""; }
function deskPos(ev) {
  const img = $("dk-img"), r = img.getBoundingClientRect();
  return [Math.max(0, Math.min(1, (ev.clientX - r.left) / Math.max(1, r.width))),
          Math.max(0, Math.min(1, (ev.clientY - r.top) / Math.max(1, r.height)))];
}
function deskMods(ev) {
  const m = [];
  if (ev.ctrlKey) m.push("ctrl");
  if (ev.altKey) m.push("alt");
  if (ev.shiftKey) m.push("shift");
  if (ev.metaKey) m.push("win");
  return m;
}
async function deskInput(events) {
  if (!DESK.stream || !events || !events.length) return;
  try { await api("/api/desk/input", {method: "POST", body: {stream: DESK.stream, events}}); }
  catch (e) { toast("桌面输入失败: " + e.message, true); }
}
async function deskStart() {
  if (!S.cur) { toast("先选择一条在线会话", true); return; }
  if (typeof capReason === "function") {
    const why = capReason(curSession(), "desktop", true);
    if (why) { toast(why, true); deskSetState(why); return; }
  }
  if (DESK.stream) await deskStop();
  try {
    const fps = Number(($("dk-fps") || {}).value || 2);
    const quality = Number(($("dk-quality") || {}).value || 60);
    const max_width = Number(($("dk-width") || {}).value || 1280);
    const j = await api("/api/desk/open", {method: "POST", body: {
      session: S.cur, fps, quality, max_width, monitor: 0, input: true}});
    DESK.stream = j.stream; DESK.session = S.cur; DESK.info = null;
    const img = $("dk-img");
    img.removeAttribute("src");
    $("dk-view") .style.display = "block";
    deskSetState("流 " + j.stream + " 已建立，等待首帧…");
  } catch (e) { toast("开始实时桌面失败: " + e.message, true); deskSetState(e.message); }
}
async function deskStop() {
  const sid = DESK.stream;
  DESK.stream = null; DESK.session = null;
  const img = $("dk-img"); if (img) img.removeAttribute("src");
  const v = $("dk-view"); if (v) v.style.display = "none";
  deskSetState("");
  if (!sid) return;
  try { await api("/api/desk/close", {method: "POST", body: {stream: sid}}); } catch (e) {}
}
let _deskTuneTimer = null;
function deskScheduleTune() {
  if (!DESK.stream) return;
  clearTimeout(_deskTuneTimer);
  _deskTuneTimer = setTimeout(async () => {
    if (!DESK.stream) return;
    try {
      await api("/api/desk/tune", {method: "POST", body: {
        stream: DESK.stream, fps: Number($("dk-fps").value),
        quality: Number($("dk-quality").value), max_width: Number($("dk-width").value)}});
    } catch (e) { toast("调整桌面参数失败: " + e.message, true); }
  }, 250);
}
function deskOnEvent(k, d) {
  if (!DESK.stream || d.stream !== DESK.stream) return;
  if (k === "desk_frame") {
    const img = $("dk-img");
    img.src = "data:image/" + (d.format || "jpeg") + ";base64," + d.data;
    $("dk-view").style.display = "block";
    deskSetState("流 " + DESK.stream + " · " + d.w + "×" + d.h + " · #" + d.seq + " · " + Math.round((d.ts || 0) % 86400000) + "ms");
  } else if (k === "desk_info") {
    DESK.info = d.info || {};
  } else if (k === "desk_error") {
    toast("桌面流错误: " + (d.error || ""), true);
    deskSetState("错误: " + (d.error || ""));
    DESK.stream = null;
  } else if (k === "desk_close") {
    if (DESK.stream === d.stream) { DESK.stream = null; $("dk-view").style.display = "none"; deskSetState("桌面流已关闭"); }
  }
}
function deskTabChange(name) {
  if (name === "desk") {
    if (!S.cur) return;
    const why = (typeof capReason === "function") ? capReason(curSession(), "desktop", true) : "";
    if (why) { deskSetState(why); return; }
    if (!DESK.stream) deskStart();
  } else if (DESK.stream) deskStop();
}
function deskSessionChange(id) {
  if (DESK.stream && DESK.session !== id) deskStop();
  if (S.tab === "desk" && id) {
    const why = (typeof capReason === "function") ? capReason(curSession(), "desktop", true) : "";
    if (why) deskSetState(why); else deskStart();
  }
}
document.addEventListener("DOMContentLoaded", () => {
  const start = $("dk-start"), stop = $("dk-stop");
  if (!start || !stop) return;
  start.onclick = deskStart;
  stop.onclick = deskStop;
  ["dk-fps", "dk-quality", "dk-width"].forEach(id => { const e = $(id); if (e) e.onchange = deskScheduleTune; });
  const img = $("dk-img");
  img.onmousemove = ev => {
    const now = Date.now(); if (now - DESK.lastMove < 45) return; DESK.lastMove = now;
    const p = deskPos(ev); DESK.lastPos = p;
    deskInput([{type: "mouse_move", x: p[0], y: p[1]}]);
  };
  img.onmousedown = ev => { ev.preventDefault(); const p = deskPos(ev);
    deskInput([{type: "mouse_button", button: ev.button === 2 ? "right" : (ev.button === 1 ? "middle" : "left"), down: true, x: p[0], y: p[1]}]); };
  img.onmouseup = ev => { ev.preventDefault(); const p = deskPos(ev);
    deskInput([{type: "mouse_button", button: ev.button === 2 ? "right" : (ev.button === 1 ? "middle" : "left"), down: false, x: p[0], y: p[1]}]); };
  img.oncontextmenu = ev => ev.preventDefault();
  img.onwheel = ev => { ev.preventDefault(); const p = deskPos(ev);
    deskInput([{type: "mouse_wheel", delta: ev.deltaY > 0 ? -120 : 120, x: p[0], y: p[1]}]); };
  img.tabIndex = 0;
  img.onkeydown = ev => {
    if (!DESK.stream) return;
    ev.preventDefault();
    deskInput([{type: "key", vk: ev.keyCode, down: true, mods: deskMods(ev)}]);
  };
  img.onkeyup = ev => {
    if (!DESK.stream) return;
    ev.preventDefault();
    deskInput([{type: "key", vk: ev.keyCode, down: false, mods: deskMods(ev)}]);
  };
  const text = $("dk-text");
  if (text) {
    text.onkeydown = ev => {
      if (ev.key !== "Enter") return;
      ev.preventDefault();
      const s = text.value; text.value = "";
      if (s) deskInput([{type: "text", text: s}]);
    };
  }
});
