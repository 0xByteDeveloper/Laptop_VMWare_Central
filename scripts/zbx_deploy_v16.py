#!/usr/bin/env python3
"""zbx_deploy_v16.py — tek MQTT bağlantısıyla PC'ye ControlManager v1.6 dağıtımı.

Neden var: ./zbx istemcisi HER çağrıda YENİ broker bağlantısı açıyor;
test.mosquitto.org bağlantı limitine takılınca ("CONNACK yok") dağıtım
yarıda kalıyordu. Bu istemci TEK kalıcı bağlantıyla tüm RPC'leri yürütür.

Protokol (zbx4_kit/src/common/zb_proto.cpp ile birebir):
  topic  : zbx4/<sess>/pc_cmd (AI→PC), zbx4/<sess>/pc_evt (PC→AI)
  payload: "ZBX4." + base64(nonce12 || AESGCM_ct || tag16), AAD="ZBX4"
  zarf   : {v:4,id,ts,from:"ai",token,type:"cmd",cmd,args} → yanıt {type:"ret",...}
"""
import socket, time, json, base64, secrets, hashlib, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST, PORT = "test.mosquitto.org", 1883
CFG_PATH = "/home/z/my-project/work/bridge_test/zbx_config.json"
PC_DIR = r"C:\ZaiBridgeFolder\ControlManager"
LOCAL_DIR = "/home/z/my-project/work/repo_latest/ControlManager"
CHUNK = 110000
AES_KEY = b""
AUTH = ""
SESS = ""
TOPIC_CMD = TOPIC_EVT = ""

# ---------- raw MQTT 3.1.1 ----------
def enc_varint(n):
    out = b""
    while True:
        b = n % 128; n //= 128
        if n: out += bytes([b | 0x80])
        else: out += bytes([b]); break
    return out

class Mqtt:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=15)
        self.s.settimeout(150)
        self.buf = b""
        cid = "aidep" + secrets.token_hex(6)
        self._send(0x10, b"\x00\x04MQTT\x04\x02\x00\x3c" + enc_varint(len(cid)) + cid.encode())
        h, b = self._recv()                       # CONNACK
        if h != 0x20 or b[1] != 0:
            raise ConnectionError("CONNACK gelmedi/red: %02X" % h)
        sub = b"\x00\x01" + enc_varint(len(TOPIC_EVT)) + TOPIC_EVT.encode() + b"\x00"
        self._send(0x82, sub)
        h, b = self._recv()                       # SUBACK
        if h != 0x90:
            raise ConnectionError("SUBACK gelmedi: %02X" % h)

    def _send(self, header, body):
        self.s.sendall(bytes([header]) + enc_varint(len(body)) + body)

    def _readn(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d: raise ConnectionError("soket kapandi")
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _recv(self):
        h = self._readn(1)[0]
        rem, mult, first = 0, 1, True
        while True:
            b = self._readn(1)[0]
            rem += (b & 0x7F) * mult
            if not (b & 0x80): break
            mult *= 128
        return h, self._readn(rem)

    def publish(self, topic, payload):
        body = enc_varint(len(topic)) + topic.encode() + payload
        self._send(0x30, body)                    # PUBLISH qos0

    def recv_publish(self, timeout):
        self.s.settimeout(max(1, timeout))
        deadline = time.time() + timeout
        while time.time() < deadline:
            h, body = self._recv()
            if h != 0x30: continue                # yalnız PUBLISH
            # konu adı uzunluğu: MQTT string (varint) — kısa topicler tek bayt
            tl, i, mult = 0, 0, 1
            while True:
                b = body[i]; i += 1
                tl += (b & 0x7F) * mult
                if not (b & 0x80): break
                mult *= 128
            topic = body[i:i + tl].decode(errors="replace")
            return topic, body[i + tl:]
        raise TimeoutError("publish beklemesi asti")

# ---------- zbx4 zarfı ----------
def seal(env):
    nonce = secrets.token_bytes(12)
    ct = AESGCM(AES_KEY).encrypt(nonce, json.dumps(env).encode(), b"ZBX4")
    return b"ZBX4." + base64.b64encode(nonce + ct)

def open_envelope(payload):
    if not payload.startswith(b"ZBX4."): return None
    sealed = base64.b64decode(payload[5:])
    plain = AESGCM(AES_KEY).decrypt(sealed[:12], sealed[12:], b"ZBX4")
    return json.loads(plain)

def rpc(mq, cmd, args, timeout=90):
    mid = secrets.token_hex(6)
    env = {"v": 4, "id": mid, "ts": int(time.time()), "from": "ai",
           "token": AUTH, "type": "cmd", "cmd": cmd, "args": args}
    mq.publish(TOPIC_CMD, seal(env))
    deadline = time.time() + timeout
    while time.time() < deadline:
        topic, payload = mq.recv_publish(max(1, deadline - time.time()))
        if topic != TOPIC_EVT: continue
        e = open_envelope(payload)
        if not e or e.get("id") != mid or e.get("type") != "ret": continue
        if e.get("err"): raise RuntimeError("ajan hatasi: " + str(e["err"]))
        return e.get("ret", {})
    raise TimeoutError(f"RPC yaniti yok: {cmd}")

def sh(mq, cmd, timeout_ms=60000):
    r = rpc(mq, "sh", {"cmd": cmd, "timeout_ms": timeout_ms, "max_out": 180000})
    return r.get("exit"), r.get("out", "")

def fs_write(mq, path, data: bytes):
    r = rpc(mq, "fs.write", {"path": path, "b64": base64.b64encode(data).decode()})
    if r.get("bytes") != len(data):
        raise RuntimeError(f"bayt uyusmazligi {path}: {r}")

def deploy_file(mq, local, pc_path):
    data = open(local, "rb").read()
    md5 = hashlib.md5(data).hexdigest()
    base = pc_path
    n = (len(data) + CHUNK - 1) // CHUNK
    for i in range(n):
        part = data[i * CHUNK:(i + 1) * CHUNK]
        fs_write(mq, f"{base}.p{i + 1}", part)
        print(f"  [{i + 1}/{n}] {len(part)} bayt OK")
    if n == 1:
        fs_write(mq, base, data)   # tek parça: doğrudan (join'e gerek yok)
    else:
        ec, out = sh(mq, f'cmd /c copy /b "' + "+".join(f"{base}.p{i + 1}" for i in range(n)) + f'" "{base}"', 30000)
        if ec != 0: raise RuntimeError(f"copy /b hatasi: {out}")
    sh(mq, f'cmd /c del "' + '" "'.join(f"{base}.p{i + 1}" for i in range(n)) + '"', 15000)
    ec, out = sh(mq, f'cmd /c certutil -hashfile "{base}" MD5', 20000)
    pc_md5 = ""
    for line in out.splitlines():
        l = line.strip().replace(" ", "").lower()
        if len(l) == 32 and all(c in "0123456789abcdef" for c in l): pc_md5 = l
    if pc_md5 != md5:
        raise RuntimeError(f"MD5 uyusmazligi {base}: pc={pc_md5} lokal={md5}")
    print(f"  MD5 OK: {os.path.basename(pc_path)} ({len(data)} bayt)")

def main():
    global AES_KEY, AUTH, SESS, TOPIC_CMD, TOPIC_EVT
    cfg = json.load(open(CFG_PATH))
    SESS = cfg["session_id"]
    AES_KEY = bytes.fromhex(cfg["encryption_key"])
    AUTH = cfg["auth_token"]
    TOPIC_CMD = f"zbx4/{SESS}/pc_cmd"
    TOPIC_EVT = f"zbx4/{SESS}/pc_evt"

    print(f"[1] broker {HOST}:{PORT} ...")
    mq = None
    for attempt in range(60):                     # broker bağlantı limitine takılırsa bekle-tekrar
        try:
            mq = Mqtt(); break
        except (ConnectionError, OSError, socket.timeout) as e:
            print(f"    baglanti denemesi {attempt+1} basarisiz ({e}) — 60 sn bekle...")
            time.sleep(60)
    if not mq:
        sys.exit("broker'a baglanilamadi — dagitim yarim; sonra tekrar dene")
    print("    baglanti OK (tek baglanti, tum islemler bunda)")
    r = rpc(mq, "sys.info", {})
    print(f"    ajan: {r.get('host')} {r.get('os')} user={r.get('user')}")

    print("[2] eski ControlManagerUI.exe kapatiliyor (calisiyorsa)...")
    ec, out = sh(mq, r'cmd /c taskkill /f /im ControlManagerUI.exe & exit /b 0', 20000)
    print("   ", (out or "").strip().splitlines()[-1] if (out or "").strip() else "zaten kapali")

    files = [
        ("bin/ControlManagerUI.exe",  f"{PC_DIR}\\ControlManagerUI.exe"),
        ("vmxgate3.dll",              f"{PC_DIR}\\vmxgate3.dll"),
        ("ui.html",                   f"{PC_DIR}\\ui.html"),
        ("KURULUM.md",                f"{PC_DIR}\\KURULUM.md"),
        ("bin/ControlManager.exe",    f"{PC_DIR}\\ControlManager.exe"),
        ("",                          f"{PC_DIR}\\ControlManager_v2.1_paket.zip"),
    ]
    zip_local = "/home/z/my-project/download/ControlManager_v2.1_paket.zip"
    for local, pc in files:
        lp = os.path.join(LOCAL_DIR, local) if local else zip_local
        print(f"[3] dagitim: {os.path.basename(pc)}")
        deploy_file(mq, lp, pc)

    print("[4] yeni ControlManagerUI.exe baslatiliyor...")
    ec, out = sh(mq, f'cmd /c cd /d "{PC_DIR}" && start "" ControlManagerUI.exe', 20000)
    if ec != 0: raise RuntimeError("baslatma hatasi: " + out)
    time.sleep(8)

    print("[5] dogrulama: 8767 port + HTTP ping...")
    ec, out = sh(mq, r'cmd /c netstat -ano | findstr :8767 | findstr LISTENING', 20000)
    print("   ", (out or "").strip() or "PORT GORUNMEDI!")
    ec, out = sh(mq, r'cmd /c powershell -NoProfile -Command "(Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8767/api/ping).Content"', 30000)
    print("    ping:", (out or "").strip()[:200])
    print("[OK] v1.6 dağıtımı tamam")

if __name__ == "__main__":
    main()
