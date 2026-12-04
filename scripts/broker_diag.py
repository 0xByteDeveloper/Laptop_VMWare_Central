#!/usr/bin/env python3
"""test.mosquitto.org'a IPv4/IPv6 ayrimiyla MQTT CONNECT gonderip CONNACK bekler.
Amaç: blok hangi adres ailesinde? (TCP aciliyor ama el sikismasi kapaniyor mu?)"""
import socket, struct, sys, time

HOST = "test.mosquitto.org"
PORT = 1883

def mqtt_connect_pkt():
    # MQTT 3.1.1 CONNECT: proto "MQTT", level 4, clean session, keepalive 120, client id
    cid = b"zbxdiag" + str(time.time()).encode()[-5:]
    payload = struct.pack(">H", 4) + b"MQTT" + bytes([4, 2]) + struct.pack(">H", 120)
    payload += struct.pack(">H", len(cid)) + cid
    vh = struct.pack(">H", len(payload)) + payload
    return bytes([0x10]) + b"\x10" + vh  # paket uzunlugu 16+... sabit degil ama kisa id icin <16

def try_family(fam, name):
    try:
        infos = socket.getaddrinfo(HOST, PORT, fam, socket.SOCK_STREAM)
        ai = infos[0]
        s = socket.socket(ai[0], ai[1], ai[2])
        s.settimeout(6)
        t0 = time.time()
        s.connect(ai[4])
        s.sendall(mqtt_connect_pkt())
        try:
            r = s.recv(4)
        except socket.timeout:
            print(f"{name}: TCP OK ama CONNACK yok (zaman asimi) — kapatiliyor")
            s.close(); return
        dt = (time.time() - t0) * 1000
        if r[:2] == b"\x20":
            rc = r[3] if len(r) > 3 else -1
            print(f"{name}: MQTT CONNACK OK ({dt:.0f} ms, rc={rc}) — ACIK!")
        else:
            print(f"{name}: TCP OK ama yanit CONNACK degil: {r!r} — blok")
        s.close()
    except Exception as e:
        print(f"{name}: HATA {type(e).__name__}: {e}")

try_family(socket.AF_INET, "IPv4")
try_family(socket.AF_INET6, "IPv6")
