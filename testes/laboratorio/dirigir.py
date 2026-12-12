#!/usr/bin/env python3
"""Dirige uma sessão SSH interativa real (com pty) para gerar atividade auditável."""
import os, pty, sys, time, select, json
def run(user, steps, log):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("ssh", ["ssh", "-tt", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", f"{user}@127.0.0.1"])
    out = b""
    def drain(t=0.6):
        nonlocal out
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                try: d = os.read(fd, 4096)
                except OSError: return
                if not d: return
                out += d
    drain(1.5)
    for s in steps:
        if isinstance(s, (list, tuple)) and s[0] == "wait":
            drain(s[1]); continue
        if s.startswith("$SENHA_"):
            # senhas de laboratório vêm do ambiente, nunca do roteiro
            s = os.environ[s[1:]]
        os.write(fd, s.encode() + b"\r"); drain(0.8)
    drain(1.0)
    try: os.waitpid(pid, 0)
    except ChildProcessError: pass
    open(log, "ab").write(out)
if __name__ == "__main__":
    cfg = json.load(open(sys.argv[1]))
    for sess in cfg:
        run(sess["user"], sess["steps"], sys.argv[2])
