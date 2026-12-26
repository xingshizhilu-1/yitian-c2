import os,sys,time,tempfile,threading,asyncio,socket,subprocess
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0,ROOT); sys.path.insert(0,os.path.join(ROOT,"tests","helpers"))
ok=True
def chk(n,c,e=""):
    global ok
    ok=ok and bool(c); print(("PASS " if c else "FAIL ")+n+(("  "+str(e)) if not c else ""))
from yitian.implant.endpoints import EndpointPool
from yitian.common.endpoints import normalize_endpoints
now=[100.0]
pool=EndpointPool(normalize_endpoints([{"id":"a","priority":1,"host":"1.1.1.1","port":1,"transport":"tcp"},{"id":"b","priority":2,"host":"2.2.2.2","port":2,"transport":"tcp"}],{"host":"x","port":3}),clock=lambda:now[0])
s1=pool.select(); chk("首选按优先级 e1",s1["cfg"]["id"]=="a")
cd=pool.failure(s1); chk("失败冷却基数 2s",cd==2.0 and pool.select()["cfg"]["id"]=="b",(cd,pool.current))
pool.failure(pool.select()); chk("全部冷却返回 None 且 wait>0",pool.select() is None and pool.wait_seconds()>0)
now[0]+=3.0; chk("冷却结束后恢复可选",pool.select() is not None)
chk("无效端点回退单端点",len(normalize_endpoints([{"transport":"bad"}],{"transport":"tcp","mode":"session","host":"h","port":1}))==1)
# E2E failover
from yitian.common.config import Config
from yitian.server.core import TeamServer
from yitian.server.listeners import TcpListener
from mkpayload import make_payload
tmp=tempfile.mkdtemp(prefix="yjep_"); live=18661; dead=18662
cfg=Config(os.path.join(tmp,"s.json")); cfg.data.update({"db_path":os.path.join(tmp,"t.db"),"loot_dir":os.path.join(tmp,"loot"),"tcp_port":live,"api_port":15161,"api_host":"127.0.0.1"}); cfg.data["api_token"]="X"*40; cfg.save()
srv=TeamServer(cfg); loop=asyncio.new_event_loop(); tl=TcpListener(srv,"127.0.0.1",live); loop.create_task(tl.start()); threading.Thread(target=loop.run_forever,daemon=True).start(); time.sleep(0.3)
res=make_payload(srv,{"name":"ep","host":"127.0.0.1","port":dead,"transport":"tcp","mode":"session","sleep":1,"jitter":0,"endpoints":[{"id":"e1","priority":1,"host":"127.0.0.1","port":dead,"transport":"tcp","mode":"session","enabled":True},{"id":"e2","priority":2,"host":"127.0.0.1","port":live,"transport":"tcp","mode":"session","enabled":True}]})
env=dict(os.environ); env["YJ_NO_LOCK"]="1"; proc=subprocess.Popen([sys.executable,res["path"]],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
sess=None; end=time.time()+25
while time.time()<end:
    for s in srv.registry.all():
        if s.alive and s.hostname: sess=s; break
    if sess: break
    time.sleep(0.1)
if not sess:
    proc.kill(); chk("E2E 端点故障切换上线",False,"25s 未上线")
else:
    chk("E2E 跳过死端点并从 e2 上线",sess.meta.get("active_endpoint",{}).get("id")=="e2",sess.meta.get("active_endpoint"))
    tid=srv.task(sess.id,"shell",{"cmd":"echo EP_OK"}); out=""
    for _ in range(80):
        t=srv.store.get_task(tid)
        if t and t["status"] in (2,3):
            o=t.get("output") or b""; out=o.decode("utf-8","replace") if isinstance(o,(bytes,bytearray)) else str(o); break
        time.sleep(0.1)
    chk("切换后任务正常", "EP_OK" in out, out[:100]); proc.kill()
print("\nRESULT:","ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
