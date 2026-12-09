#!/usr/bin/env python3
"""Run only the Ghidra child process group with bounded output and memory-pressure protection."""
import json,os,pathlib,re,shutil,signal,subprocess,sys,time

root=pathlib.Path(sys.argv[1]);root.mkdir(parents=True,exist_ok=True)
budget=int(sys.argv[2])*60
assert sys.argv[3]=="--"
def mem_available():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemAvailable:"):return int(line.split()[1])*1024
    raise RuntimeError("MemAvailable missing")
def stop(p):
    if p.poll() is not None:return
    try:os.killpg(p.pid,signal.SIGTERM)
    except ProcessLookupError:return
    try:p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        p.wait()
def note_status(status):
    (root/"guard-status.json").write_text(json.dumps(status,indent=2)+"\n")
def log_tail(path,n=65536):
    with path.open("rb") as f:
        f.seek(max(0,path.stat().st_size-n))
        return f.read().decode("utf-8","replace")
path=root/"ghidra-run.log"
started=time.monotonic();last=0;low=0;reason="completed";p=None
try:
    with path.open("wb") as out:
        p=subprocess.Popen(sys.argv[4:],stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
        note_status({"state":"running","pid":p.pid})
        while p.poll() is None:
            now=time.monotonic();available=mem_available()
            # Protect the hosted runner instead of letting native decompiler memory exhaust it.
            low=low+1 if available<1536*1024**2 else 0
            if low>=3:
                reason="low_host_memory";stop(p);break
            if now-started>=budget:
                reason="wall_time_budget";stop(p);break
            if shutil.disk_usage(root).free<2*1024**3:
                reason="low_disk_space";stop(p);break
            if now-last>=30:
                last=now
                print(f"Ghidra elapsed={int(now-started)}s available_RAM={available//1024**2}MiB log_bytes={path.stat().st_size}",flush=True)
                lines=[x for x in log_tail(path).splitlines() if "RecoverControlFlow.java>" in x or "REPORT: Analysis succeeded" in x or "REPORT: Execute script" in x]
                for line in lines[-3:]:print(line[:500],flush=True)
            time.sleep(5)
    code=p.wait()
except BaseException:
    reason="guard_exception"
    if p is not None:stop(p)
    raise
finally:
    note_status({"state":reason,"exit_code":None if p is None else p.poll(),"elapsed_seconds":int(time.monotonic()-started)})
if reason!="completed" or code:
    print("Ghidra stopped:",reason,code,flush=True)
    for line in log_tail(path).splitlines()[-25:]:print(line[:500],flush=True)
    sys.exit(1)
print("Ghidra completed; full raw log stays in the shard artifact.",flush=True)
