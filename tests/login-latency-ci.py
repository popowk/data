#!/usr/bin/env python3
"""CI-only paired baseline/candidate benchmark. No production network or data.
Each request uses a new TCP/TLS connection through a loopback HTTPS relay.
Cold means a new PHP built-in server process, not cold DB/OS or real Windows.
Only aggregate numeric metrics are emitted; no identities, requests or tokens.
"""
import contextlib, hashlib, http.client, http.server, json, math, os, pathlib, re, socket, ssl, statistics, subprocess, tempfile, threading, time

assert os.environ.get("CI") == "true", "CI-only benchmark"
ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "085c142345011eedccd9f5ba0ea5a6fcbfc51d29"
PHP_PORT, TLS_PORT = 18769, 18770
CONFIG = "<?php return ['db_host'=>'127.0.0.1','db_port'=>3306,'db_name'=>'phonehub_ci','db_user'=>'root','db_pass'=>'ci_password'];\n"
NAME, PASS = "ci_latency_fixture", "Synthetic-fixture-82!"
DEVICE = hashlib.sha256(b"ci-only-latency-computer").hexdigest()
PATTERN = re.compile(r"PhoneHub heartbeat_perf status=(\d+) action=(\w+) total_ms=([\d.]+) connect_ms=([\d.]+) auth_ms=([\d.]+) db_ms=([\d.]+) package_ms=([\d.]+) response_ms=([\d.]+) queries=(\d+) password_ms=([\d.]+) transaction_ms=([\d.]+)")
KEYS = ["php", "db_connect", "auth", "db_timed", "package", "serialize", "queries", "password", "transaction"]

class Relay(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_POST(self):
        conn = http.client.HTTPConnection("127.0.0.1", PHP_PORT, timeout=15)
        try:
            headers = {"Content-Type":"application/json"}
            if self.headers.get("Authorization"): headers["Authorization"] = self.headers["Authorization"]
            conn.request("POST", self.path, self.rfile.read(int(self.headers["Content-Length"])), headers)
            res = conn.getresponse()
            data = res.read()
            self.send_response(res.status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        finally: conn.close()

def ms(start): return (time.perf_counter()-start)*1000
def request(ctx, action, body, token=None):
    t = time.perf_counter()
    raw = socket.create_connection(("127.0.0.1", TLS_PORT), timeout=15)
    tcp = ms(t); ts = time.perf_counter()
    wrapped = ctx.wrap_socket(raw, server_hostname="localhost")
    tls = ms(ts)
    conn = http.client.HTTPSConnection("localhost", TLS_PORT, context=ctx, timeout=15)
    conn.sock = wrapped
    try:
        headers = {"Content-Type":"application/json"}
        if token: headers["Authorization"]="Bearer "+token
        sent = time.perf_counter()
        conn.request("POST","/api/phonehub.php?action="+action,json.dumps(body),headers)
        res = conn.getresponse()
        first = ms(sent)
        data=json.loads(res.read())
        if res.status!=200 or data.get("ok") is not True:
            raise RuntimeError("benchmark request failed: "+action+" HTTP "+str(res.status))
        return data, {"tcp":tcp,"tls":tls,"request_headers":first,"total":ms(t)}
    finally: conn.close()

@contextlib.contextmanager
def php_server(path, logfile):
    with logfile.open("wb") as out:
        proc = subprocess.Popen(["php","-S",f"127.0.0.1:{PHP_PORT}","-t",str(path)],cwd=path,stdout=out,stderr=out,
            env={**os.environ,"PHONEHUB_PERF_SAMPLE_PERCENT":"100"})
        try:
            for _ in range(200):
                if proc.poll() is not None: raise RuntimeError("PHP test server exited")
                try:
                    with socket.create_connection(("127.0.0.1",PHP_PORT),timeout=.2): break
                except OSError: time.sleep(.02)
            else: raise RuntimeError("PHP test server did not start")
            yield
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except subprocess.TimeoutExpired: proc.kill();proc.wait()

def read_samples(path):
    return [(m.group(2),dict(zip(KEYS,map(float,m.groups()[2:])))) for m in PATTERN.finditer(path.read_text(errors="replace")) if m.group(1)=="200"]

def run_cycle(ctx):
    start=time.perf_counter()
    result,login=request(ctx,"login",{"username":NAME,"password":PASS,"device_id":DEVICE})
    token=result["token"]
    body={"device_id":DEVICE}
    _,heartbeat=request(ctx,"client_heartbeat",body,token)
    pair=ms(start)
    # Model a redundant serialized initialization sequence, not observed Windows behavior.
    t=time.perf_counter()
    for action in ("license_status","capabilities","client_config"): request(ctx,action,body,token)
    return {"login":login,"heartbeat":heartbeat,"login_plus_heartbeat":pair,"extra_serial_init":ms(t)}

def percentile(values,p): return sorted(values)[math.ceil(len(values)*p)-1]
def report(label,mode,cycles,samples):
    assert len(samples)==len(cycles)*5, "missing PHP phase telemetry"
    for action in ("login","client_heartbeat"):
        net=[c["login" if action=="login" else "heartbeat"] for c in cycles]
        php=[v for a,v in samples if a==action]
        assert len(php)==len(cycles)
        merged=[{**x,**y} for x,y in zip(net,php)]
        metrics={k:{"p50":round(statistics.median([r[k] for r in merged]),2),
                    "p95":round(percentile([r[k] for r in merged],.95),2)}
                 for k in merged[0]}
        print("BENCH "+json.dumps({"version":label,"mode":mode,"action":action,"n":len(merged),"metrics":metrics},separators=(",",":")),flush=True)
    print("BENCH "+json.dumps({"version":label,"mode":mode,"action":"serial_model","n":len(cycles),
        "metrics":{k:{"p50":round(statistics.median([c[k] for c in cycles]),2),"p95":round(percentile([c[k] for c in cycles],.95),2)}
        for k in ("login_plus_heartbeat","extra_serial_init")}},separators=(",",":")),flush=True)

def main():
    with tempfile.TemporaryDirectory(prefix="ph-ci-bench-") as tmp:
        tmp=pathlib.Path(tmp);baseline=tmp/"baseline";cert=tmp/"cert.pem";key=tmp/"key.pem"
        subprocess.run(["git","worktree","add","--detach",str(baseline),BASE],cwd=ROOT,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for path in (ROOT,baseline):
                storage=path/"storage";storage.mkdir(exist_ok=True)
                config=storage/"config.php"
                assert not config.exists(), "refuse existing configuration"
                config.write_text(CONFIG)
            # Same stored password hash, same DB and fixed synthetic account for both versions.
            subprocess.run(["php","-r",'''
require "app/core.php";
sql("INSERT INTO phonehub_users(username,password_hash,entitlements,enabled,device_limit) VALUES(?,?,?,1,1)",["ci_latency_fixture",password_hash_safe("Synthetic-fixture-82!"),"[]"]);
'''],cwd=ROOT,check=True,stdout=subprocess.DEVNULL)
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            server=http.server.ThreadingHTTPServer(("127.0.0.1",TLS_PORT),Relay)
            server_ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server_ctx.load_cert_chain(cert,key)
            server.socket=server_ctx.wrap_socket(server.socket,server_side=True)
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            ctx=ssl.create_default_context(cafile=str(cert))
            # Warm: 60 measured cycles after 3 warmup cycles, per version.
            for label,path in (("0.5.71",baseline),("candidate",ROOT)):
                logfile=tmp/"warm.log"
                with php_server(path,logfile):
                    for _ in range(3):run_cycle(ctx)
                    cycles=[run_cycle(ctx) for _ in range(60)]
                report(label,"warm_process",cycles,read_samples(logfile)[15:])
            # Cold PHP-process pairs alternate baseline and candidate, same DB.
            grouped={"0.5.71":([],[]),"candidate":([],[])}
            for i in range(40):
                pair=[("0.5.71",baseline),("candidate",ROOT)]
                if i%2:pair.reverse()
                for label,path in pair:
                    logfile=tmp/"cold.log"
                    with php_server(path,logfile): cycle=run_cycle(ctx)
                    grouped[label][0].append(cycle);grouped[label][1].extend(read_samples(logfile))
            for label,(cycles,samples) in grouped.items():report(label,"cold_php_process",cycles,samples)
            server.shutdown();server.server_close()
        finally:
            (ROOT/"storage/config.php").unlink(missing_ok=True)
            subprocess.run(["git","worktree","remove","--force",str(baseline)],cwd=ROOT,check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if __name__=="__main__":main()
