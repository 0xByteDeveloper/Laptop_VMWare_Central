#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
zbxctl4.py — ZBX v4 MQTT kontrolcu (sandbox -> PC)
Kullanim:
  python3 zbxctl4.py ping
  python3 zbxctl4.py sh "dir C:\\ZaiBridgeFolder"
  python3 zbxctl4.py call ps.list '{"filter":"vmware"}'
  python3 zbxctl4.py call vm.list '{}'
  python3 zbxctl4.py call vm.mem.scan '{"pid":1234,"mode":"ascii","pattern":"Windows 10"}'
Protokol: zbx4/<sess>/pc_cmd (AI->PC), pc_evt (PC->AI), presence; payload
"ZBX4." + b64(nonce12 || AESGCM_ct || tag16), AAD="ZBX4", zarf JSON: v/id/ts/
from/token/type/cmd/args veya ret/err.
"""
import json, sys, time, base64, secrets, threading, os

CFG_PATH = os.environ.get("ZBX_CONFIG", "/home/z/my-project/work/zbx4_extract/zbx4_kit/zbx_config.json")
CFG = json.load(open(CFG_PATH, encoding="utf-8"))
SESS  = CFG["session_id"]
KEY   = bytes.fromhex(CFG["encryption_key"])
TOKEN = CFG["auth_token"]
BROKER = CFG["broker"]
PORT   = int(CFG.get("port", 1883))
T_CMD = "zbx4/%s/pc_cmd" % SESS
T_EVT = "zbx4/%s/pc_evt" % SESS
T_PRES = "zbx4/%s/presence" % SESS

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import paho.mqtt.client as mqtt

def seal(obj):
    nonce = secrets.token_bytes(12)
    ct = AESGCM(KEY).encrypt(nonce, json.dumps(obj, ensure_ascii=False,
                        separators=(",", ":")).encode("utf-8"), b"ZBX4")
    return b"ZBX4." + base64.b64encode(nonce + ct)

def open_env(payload):
    try:
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8", "replace")
        if not payload.startswith("ZBX4."):
            return None
        sealed = base64.b64decode(payload[5:])
        plain = AESGCM(KEY).decrypt(sealed[:12], sealed[12:], b"ZBX4")
        d = json.loads(plain)
        if d.get("token") != TOKEN:
            return None
        return d
    except Exception:
        return None

_replies = {}
_pres = [None]
_mq = None

def _on_msg(c, u, m):
    d = open_env(m.payload)
    if d and d.get("type") == "ret" and d.get("id"):
        _replies[d["id"]] = d
    elif m.topic == T_PRES:
        try:
            p = json.loads(m.payload.decode("utf-8", "replace"))
            _pres[0] = p
        except Exception:
            pass

def _mkclient():
    global _mq
    try:
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1,
                        client_id="zbxctl-%s-%d" % (SESS, time.time() % 100000),
                        clean_session=True)
    except Exception:
        c = mqtt.Client(client_id="zbxctl-%s-%d" % (SESS, time.time() % 100000))
    c.on_message = _on_msg
    c.connect(BROKER, PORT, keepalive=45)
    c.subscribe(T_EVT, qos=1)
    c.subscribe(T_PRES, qos=1)
    c.loop_start()
    _mq = c
    time.sleep(1.0)
    return c

def call(cmd, args, timeout=90):
    mid = secrets.token_hex(8)
    env = {"v": 4, "id": mid, "ts": time.time(), "from": "ai", "token": TOKEN,
           "type": "cmd", "cmd": cmd, "args": args or {}}
    _mkclient()
    info = _mq.publish(T_CMD, seal(env), qos=1)
    info.wait_for_publish(timeout=10)
    t0 = time.time()
    while time.time() - t0 < timeout:
        if mid in _replies:
            return _replies[mid]
        time.sleep(0.4)
    return {"type": "ret", "err": "ZAMAN ASIMI (%ds) — agent cevap vermedi" % timeout}

def show(d):
    if d.get("err"):
        print("ERR:", d["err"])
        return 1
    ret = d.get("ret")
    cap = int(os.environ.get("ZBXCTL_CAP", "12000"))
    print(json.dumps(ret, ensure_ascii=False, indent=1)[:cap] if ret is not None else json.dumps(d, ensure_ascii=False)[:cap])
    return 0

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    a = sys.argv[1]
    if a == "ping":
        return show(call("sys.info", {}))
    if a == "sh":
        if len(sys.argv) < 3:
            print("HATA: sh \"komut\""); return 1
        args = {"cmd": sys.argv[2]}
        if len(sys.argv) > 3:
            args["timeout_ms"] = int(sys.argv[3])
        else:
            args["timeout_ms"] = 120000
        return show(call("sh", args, timeout=max(60, (args.get("timeout_ms", 120000)) / 1000 + 30)))
    if a == "ps":
        f = {"filter": sys.argv[2]} if len(sys.argv) > 2 else {}
        return show(call("ps.list", f))
    if a == "call":
        if len(sys.argv) < 3:
            print("HATA: call <cmd> '<json>'"); return 1
        args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
        d = call(sys.argv[2], args, timeout=180)
        if os.environ.get("ZBXCTL_SAVE"):
            ret = d.get("ret") or {}
            png_b64 = ret.get("png") or ret.get("b64") or ret.get("image") or ""
            if png_b64:
                import base64
                open(os.environ["ZBXCTL_SAVE"], "wb").write(base64.b64decode(png_b64))
                print("saved:", os.environ["ZBXCTL_SAVE"], "ret keys:", list(ret.keys()))
                return 0
        return show(d)
    if a == "presence":
        _mkclient()
        time.sleep(2)
        print(json.dumps(_pres[0], ensure_ascii=False) if _pres[0] else "presence yok")
        return 0
    print("bilinmeyen: %s" % a)
    return 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        if _mq:
            try:
                _mq.loop_stop()
                _mq.disconnect()
            except Exception:
                pass
