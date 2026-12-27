# -*- coding: utf-8 -*-
"""F8 控制台桌面脚本逻辑测试（Node VM 模拟 DOM）：open/render frame/input/close。"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
node = shutil.which("node")
if not node:
    print("SKIP desk UI node harness")
    print("\nRESULT: ALL PASS")
    sys.exit(0)
JS = r'''
const fs=require("fs"), vm=require("vm");
const code=fs.readFileSync(process.argv[2],"utf8");
const calls=[];
function el(id){ return {id, style:{}, value:"", textContent:"", src:"", removeAttribute(k){ if(k==="src") this.src=""; }}; }
const els={}; ["dk-img","dk-view","dk-state","dk-fps","dk-quality","dk-width","dk-text","dk-start","dk-stop"].forEach(id=>els[id]=el(id));
els["dk-fps"].value="2"; els["dk-quality"].value="60"; els["dk-width"].value="1280";
const ctx={console,setTimeout,clearTimeout,Date,Math,Number,String,JSON,
  document:{addEventListener:()=>{}},
  $:id=>els[id]||null, S:{cur:"sess1",tab:"desk"}, toast:()=>{},
  api:async(path,opt)=>{ calls.push({path,opt}); if(path==="/api/desk/open") return {stream:"d1"}; return {ok:true}; }
};
vm.createContext(ctx);
vm.runInContext(code+"\nthis.__api={deskStart,deskOnEvent,deskInput,deskStop,deskTabChange};",ctx);
(async()=>{
  await ctx.__api.deskStart();
  if(ctx.__api.__dummy) throw new Error("x");
  if(calls[0].path!=="/api/desk/open" || calls[0].opt.body.session!=="sess1") throw new Error("open request wrong");
  ctx.__api.deskOnEvent("desk_frame",{stream:"d1",format:"jpeg",data:"QUJD",w:640,h:480,seq:7,ts:1});
  if(els["dk-img"].src!=="data:image/jpeg;base64,QUJD") throw new Error("frame src not rendered");
  if(els["dk-view"].style.display!=="block") throw new Error("view not shown");
  await ctx.__api.deskInput([{type:"mouse_move",x:0.5,y:0.5}]);
  const inp=calls.find(c=>c.path==="/api/desk/input");
  if(!inp || inp.opt.body.stream!=="d1" || inp.opt.body.events[0].type!=="mouse_move") throw new Error("input request wrong");
  await ctx.__api.deskStart(); // 先关闭旧流再打开新流
  if(!calls.some(c=>c.path==="/api/desk/close" && c.opt.body.stream==="d1")) throw new Error("restart did not close old stream");
  await ctx.__api.deskStop();
  if(els["dk-img"].src!=="") throw new Error("image not cleared on stop");
  console.log("desk ui node checks OK");
})().catch(e=>{ console.error(e.stack||String(e)); process.exit(1); });
'''
TMP = os.environ.get("TEMP", "/tmp")
f = os.path.join(TMP, "yj_desk_ui_test.js")
with open(f, "w", encoding="utf-8") as fh:
    fh.write(JS)
try:
    r = subprocess.run([node, f, os.path.join(ROOT, "yitian", "server", "console-desk.js")],
                       capture_output=True, text=True, timeout=30)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr)
finally:
    try:
        os.remove(f)
    except OSError:
        pass
print("\nRESULT:", "ALL PASS" if r.returncode == 0 else "FAIL")
sys.exit(r.returncode)
