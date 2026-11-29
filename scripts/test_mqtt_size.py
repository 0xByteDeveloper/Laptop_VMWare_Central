#!/usr/bin/env python3
"""test_mqtt_size.py — test.mosquitto.org'a buyuk mesaj geciyor mu testi.
Raw MQTT 3.1.1 (kutuphanesiz): subscribe et, N bayt publish et, geri gelirse OK.
"""
import socket, sys, time, threading

HOST, PORT = "test.mosquitto.org", 1883

def enc_varint(n):
    out = b""
    while True:
        b = n % 128; n //= 128
        if n: out += bytes([b | 0x80])
        else: out += bytes([b]); break
    return out

def pkt_remaining(header_byte, body):
    return bytes([header_byte]) + enc_varint(len(body)) + body

def connect_pkt(cid):
    payload = b"\x00\x04MQTT\x04\x02\x00\x3c" + enc_varint(len(cid)) + cid.encode()
    return pkt_remaining(0x10, payload)

def subscribe_pkt(mid, topic):
    payload = bytes([0, mid]) + enc_varint(len(topic)) + topic.encode() + b"\x00"
    return pkt_remaining(0x82, payload)

def publish_pkt(topic, data, pid=1):
    vh = enc_varint(len(topic)) + topic.encode() + bytes([0, pid >> 8, pid & 0xFF])
    return pkt_remaining(0x32, vh + data)   # QoS1

def read_pkt(sock, timeout=10):
    sock.settimeout(timeout)
    hdr = sock.recv(1)
    if not hdr: return None, b""
    mul, rl = 1, 0
    while True:
        c = sock.recv(1)
        rl += (c[0] & 127) * mul; mul *= 128
        if not (c[0] & 0x80): break
    body = b""
    while len(body) < rl:
        chunk = sock.recv(rl - len(body))
        if not chunk: break
        body += chunk
    return hdr[0] >> 4, body

def main():
    size = int(sys.argv[1]) if len(sys.argv) > 1 else 1200000
    topic = f"zbx4/size-test/{int(time.time())}"
    s = None
    for attempt in range(8):                       # egress filtresine karsi retry
        try:
            s = socket.create_connection((HOST, PORT), timeout=10)
            s.sendall(connect_pkt(f"sizetest-{attempt}-{int(time.time())}"))
            t, b = read_pkt(s, timeout=6)
            if t == 2:                             # CONNACK
                print(f"baglandi (deneme {attempt+1})"); break
            s.close(); s = None
        except (OSError, socket.timeout):
            try: s.close()
            except Exception: pass
            s = None
        time.sleep(1)
    if s is None:
        print("SONUC: baglanti kurulamadi (egress)"); return
    s.sendall(subscribe_pkt(1, topic))
    t, b = read_pkt(s); print("SUBACK:", hex(t) if t is not None else None)

    data = b"A" * size
    pub = publish_pkt(topic, data)
    print(f"publish paketi: {len(pub)} bayt gonderiliyor...")
    t0 = time.time()
    s.sendall(pub)

    # PUBACK bekle (QoS1) sonra kendi mesajimizi SUB tarafinda al
    got_puback = got_msg = False
    while time.time() - t0 < 25:
        try:
            t, b = read_pkt(s, timeout=5)
        except socket.timeout:
            break
        if t is None: break
        if t == 4: got_puback = True; print(f"PUBACK alindi ({time.time()-t0:.2f} sn)")
        elif t == 3:
            got_msg = True
            # topic + payload ayikla
            tl = (b[2] << 8) | b[3]
            payload = b[4+tl+2:] if len(b) > 4+tl+2 else b""
            print(f"Mesaj alindi ({time.time()-t0:.2f} sn): {len(payload)} bayt "
                  f"(dogru mu: {payload == data})")
            break
    s.close()
    print("SONUC:", "GECTI" if (got_puback and got_msg) else
          ("PUBACK-var-mesaj-yok" if got_puback else "BASARISIZ"))

main()
