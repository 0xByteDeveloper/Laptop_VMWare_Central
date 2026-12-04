#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pc_chat.py — ZBX v4 Web Sohbet Köprüsü (AI/sandbox tarafı)
AI (ben), kullanıcının http://127.0.0.1:<port>/ sayfasından yazdıklarıyla
konuşmak için bunu kullanır:
  pc_chat.py read [sn]        — chat/in kanalını <sn> saniye dinle (kullanıcının mesajları)
  pc_chat.py post "metin"     — chat/out kanalına mesaj yaz (sayfada AI balonu görünür, retain'li)
"""
import json, sys, time, hmac, hashlib, threading

CFG = json.load(open('/home/z/my-project/work/bridge_test/zbx_config.json'))
SESSION = CFG['session_id']
AUTH = CFG['auth_token']
BROKER = CFG['broker']
PORT = int(CFG.get('port', 1883))
TOPIC_IN = 'zbx4/%s/chat/in' % SESSION    # kullanıcı → AI
TOPIC_OUT = 'zbx4/%s/chat/out' % SESSION  # AI → kullanıcı

def mac_of(d):
    raw = '%s|%s|%s|%s' % (d.get('id', ''), d.get('ts', ''), d.get('who', ''), d.get('text', ''))
    return hmac.new(AUTH.encode(), raw.encode(), hashlib.sha256).hexdigest()[:16]

import paho.mqtt.client as mqtt

def connect(client_id):
    c = mqtt.Client(client_id=client_id, clean_session=True)
    c.connect(BROKER, PORT, keepalive=45)
    return c

def read(seconds=8):
    got = []
    ev = threading.Event()
    def on_msg(cl, u, m):
        try:
            d = json.loads(m.payload.decode('utf-8', 'replace'))
            ok = hmac.compare_digest(str(d.get('mac', '')), mac_of(d))
            got.append((d, ok))
        except Exception as e:
            got.append(({'text': 'PARSE HATA', 'id': -1}, False))
    c = connect('zbxai-read-%d' % int(time.time()))
    c.on_message = on_msg
    c.subscribe(TOPIC_IN, qos=1)
    c.loop_start()
    for _ in range(int(seconds)):
        time.sleep(1)
    c.loop_stop(); c.disconnect()
    return got

def post(text, who='ai'):
    c = connect('zbxai-post-%d' % int(time.time()))
    c.loop_start()
    d = {'id': int(time.time() * 1000) % 1000000000, 'ts': time.time(), 'who': who, 'text': text}
    d['mac'] = mac_of(d)
    c.publish(TOPIC_OUT, json.dumps(d, ensure_ascii=False), qos=1, retain=True)
    time.sleep(1.5)  # teslim için bekle
    c.loop_stop(); c.disconnect()
    return d

if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'read'
    if cmd == 'post':
        text = ' '.join(sys.argv[2:]) or '(bos)'
        d = post(text)
        print('[OK] gonderildi -> chat/out (retain):', d['id'])
    elif cmd == 'read':
        sn = int(sys.argv[2]) if len(sys.argv) > 2 else 8
        print('[*] chat/in dinleniyor (%d sn)...' % sn)
        for d, ok in read(sn):
            tag = 'OK ' if ok else 'BAD'
            print('[%s] %s | %s | %s' % (tag, d.get('id'), d.get('who'), str(d.get('text'))[:300]))
        print('[*] bitti')
