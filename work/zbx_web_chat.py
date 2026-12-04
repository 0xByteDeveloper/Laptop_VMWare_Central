# -*- coding: utf-8 -*-
"""
zbx_web_chat.py — ZBX v4 Web Sohbet Köprüsü (PC tarafı)
=======================================================
Laptop'ta (host) çalışır; zbx_config.json ile AYNI MQTT oturumuna bağlanır ve
http://127.0.0.1:<port>/ üzerinde AI ile konuşabileceğin bir sohbet sayfası açar.
AI tarafı (sandbox) chat/in ve chat/out kanallarından aynı oturuma bağlanır.

Çalıştırma:  python zbx_web_chat.py [zbx_config.json yolu]
Port:        8765 dolu olduğu için 8766'dan başlayıp ilk boş portu açar.
Güvenlik:    Mesajlar auth_token ile HMAC doğrulanır; anahtar asla iletilmez.
Geçmiş:      chat_history.jsonl dosyasına yazılır, açılışta geri yüklenir.
"""
import json, os, sys, time, threading, hmac, hashlib, socket, webbrowser

BASE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(BASE, 'zbx_config.json')
CFG = json.load(open(CFG_PATH, encoding='utf-8'))
SESSION = CFG['session_id']
AUTH = CFG['auth_token']
BROKER = CFG['broker']
PORT = int(CFG.get('port', 1883))
TOPIC_IN = 'zbx4/%s/chat/in'    # SESSION — kullanıcı → AI
TOPIC_OUT = 'zbx4/%s/chat/out'  # SESSION — AI → kullanıcı (retain)
TOPIC_IN = TOPIC_IN % SESSION
TOPIC_OUT = TOPIC_OUT % SESSION
HIST = os.path.join(BASE, 'chat_history.jsonl')

def mac_of(d):
    raw = '%s|%s|%s|%s' % (d.get('id', ''), d.get('ts', ''), d.get('who', ''), d.get('text', ''))
    return hmac.new(AUTH.encode(), raw.encode('utf-8'), hashlib.sha256).hexdigest()[:16]

# ------------------------------------------------------------------ geçmiş
msgs = []
lock = threading.Lock()
def load_hist():
    try:
        with open(HIST, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    m = json.loads(line)
                    if all(k in m for k in ('id', 'ts', 'who', 'text')):
                        msgs.append(m)
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    if not msgs:
        msgs.append({'id': 1, 'ts': time.time(), 'who': 'sys',
                     'text': 'Sohbet köprüsü ilk kez açıldı. AI tarafının mesajları burada görünecek.'})

def append_hist(m):
    try:
        with open(HIST, 'a', encoding='utf-8') as f:
            f.write(json.dumps(m, ensure_ascii=False) + '\n')
    except Exception:
        pass

load_hist()

# ------------------------------------------------------------------ MQTT
import paho.mqtt.client as mqtt

def on_connect(c, u, f, rc):
    c.subscribe(TOPIC_OUT, qos=1)

def on_message(c, u, m):
    try:
        d = json.loads(m.payload.decode('utf-8', 'replace'))
        if not hmac.compare_digest(str(d.get('mac', '')), mac_of(d)):
            return  # doğrulanamayan mesaj: yok say
        with lock:
            msgs.append({'id': int(d['id']), 'ts': float(d['ts']),
                         'who': str(d.get('who', 'ai'))[:8], 'text': str(d['text'])[:4000]})
            append_hist(msgs[-1])
    except Exception:
        pass

mc = mqtt.Client(client_id='zbxweb-%s-%d' % (SESSION, int(time.time()) % 100000),
                 clean_session=True)
mc.on_connect = on_connect
mc.on_message = on_message
try:
    mc.connect(BROKER, PORT, keepalive=45)
    mc.loop_start()
except Exception as e:
    print('[web] MQTT baglanti hatasi:', e)

# ------------------------------------------------------------------ Flask
from flask import Flask, request, jsonify, Response
app = Flask(__name__)

HTML = """<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ZBX Sohbet</title>
<style>
:root{--bg:#0f1420;--pan:#1a2232;--me:#2563eb;--ai:#334155;--txt:#e5e7eb}
*{box-sizing:border-box;margin:0}
body{background:var(--bg);color:var(--txt);font:15px/1.5 system-ui,Segoe UI,sans-serif;
display:flex;flex-direction:column;height:100vh;max-width:860px;margin:0 auto}
header{padding:12px 16px;background:var(--pan);border-bottom:1px solid #2c3a52;position:sticky;top:0}
header b{color:#60a5fa} header small{color:#94a3b8;display:block}
#log{flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:10px}
.b{max-width:82%;padding:9px 13px;border-radius:14px;white-space:pre-wrap;word-break:break-word}
.u{background:var(--me);align-self:flex-end;border-bottom-right-radius:4px}
.a{background:var(--ai);align-self:flex-start;border-bottom-left-radius:4px}
.s{align-self:center;color:#94a3b8;font-size:13px;background:none}
.b .w{font-size:11px;opacity:.7;display:block;margin-bottom:2px}
form{display:flex;gap:8px;padding:12px;background:var(--pan);border-top:1px solid #2c3a52}
input{flex:1;background:#0d1320;border:1px solid #2c3a52;color:var(--txt);
border-radius:10px;padding:11px 14px;font-size:15px;outline:none;min-width:0}
button{background:var(--me);color:#fff;border:0;border-radius:10px;padding:11px 18px;font-size:15px}
button:disabled{opacity:.5}
#bar{height:3px;background:var(--me);width:0;transition:width .3s}
</style></head><body>
<header><b>ZBX Sohbet Köprüsü</b><small>AI ile konuş — uyarıların anında ona ulaşır</small></header>
<div id="bar"></div>
<div id="log"></div>
<form id="f"><input id="t" placeholder="AI'ya yaz..." autocomplete="off"><button>Gönder</button></form>
<script>
let last=0;
const log=document.getElementById('log');
function add(m,scroll){
  if(document.getElementById('m'+m.id))return;
  const d=document.createElement('div');
  d.className='b '+(m.who==='user'?'u':m.who==='sys'?'s':'a');
  d.id='m'+m.id;
  d.innerHTML='<span class="w">'+(m.who==='user'?'sen':m.who==='sys'?'sistem':'AI')+
    ' · '+new Date(m.ts*1000).toLocaleTimeString()+'</span>'+
    m.text.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
  log.appendChild(d);
  if(scroll)log.scrollTop=log.scrollHeight;
}
async function poll(){
  try{
    const r=await fetch('/api/messages?after='+last);
    const j=await r.json();
    const at=log.scrollTop+log.clientHeight>=log.scrollHeight-80;
    (j.messages||[]).forEach(m=>{last=Math.max(last,m.id);add(m,at)});
    document.getElementById('bar').style.width=(((Date.now()/60000)%1)*100)+'%';
  }catch(e){}
}
document.getElementById('f').onsubmit=async e=>{
  e.preventDefault();
  const t=document.getElementById('t');const v=t.value.trim();if(!v)return;
  t.value='';t.disabled=true;
  try{
    const r=await fetch('/api/send',{method:'POST',
      headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:'text='+encodeURIComponent(v)});
    const j=await r.json();
    if(j.id){last=Math.max(last,j.id);add(j,true)}
    else alert(j.error||'gonderilemedi');
  }catch(err){alert('baglanti hatasi')}
  t.disabled=false;t.focus();
};
poll();setInterval(poll,1500);
</script></body></html>"""

@app.get('/')
def index():
    return Response(HTML, mimetype='text/html')

@app.get('/api/messages')
def api_messages():
    after = int(request.args.get('after', 0))
    with lock:
        out = [m for m in msgs if m['id'] > after]
    return jsonify({'messages': out, 'ok': True})

@app.post('/api/send')
def api_send():
    text = (request.form.get('text') or (request.get_json(silent=True) or {}).get('text') or '').strip()
    if not text:
        return jsonify({'error': 'bos mesaj'}), 400
    with lock:
        nid = max((m['id'] for m in msgs), default=0) + 1
        m = {'id': nid, 'ts': time.time(), 'who': 'user', 'text': text[:4000]}
        d = dict(m); d['mac'] = mac_of(d)
        msgs.append(m)
        append_hist(m)
    info = mc.publish(TOPIC_IN, json.dumps(d, ensure_ascii=False), qos=1)
    info.wait_for_publish(timeout=5)
    return jsonify(m)

def first_free_port(start=8766, end=8799):
    for p in range(start, end + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', p)); return p
            except OSError:
                continue
    return None

if __name__ == '__main__':
    port = first_free_port()
    if not port:
        print('[web] 8766-8799 arasi bos port yok'); sys.exit(1)
    with open(os.path.join(BASE, 'zbx_web_chat.port'), 'w') as f:
        f.write(str(port))
    print('[web] http://127.0.0.1:%d/  (oturum: %s, broker: %s)' % (port, SESSION, BROKER))
    try:
        webbrowser.open('http://127.0.0.1:%d/' % port)
    except Exception:
        pass
    app.run(host='127.0.0.1', port=port, threaded=True, debug=False)
