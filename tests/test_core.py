import sys, socket, threading, struct, os, tempfile, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from toolkit import firewall, scanner, sniffer, monitor

# firewall: repo defaults behave like original
fw = firewall.FirewallSimulator()
assert fw.evaluate("192.168.1.5","203.0.113.10","TCP",80) == ("BLOCK",2)
assert fw.evaluate("1.1.1.1","2.2.2.2","TCP",22) == ("ALLOW",1)
assert fw.evaluate("1.1.1.1","2.2.2.2","ICMP",None) == ("ALLOW",None)
print("\n".join(fw.send_packet("192.168.1.5","203.0.113.10","TCP",80)))
fw.add(firewall.Rule("BLOCK","ANY",None,"10.0.0.0/8")); fw.add(firewall.Rule("ALLOW","ICMP"),0)
fw.default_policy="BLOCK"
assert fw.evaluate("10.1.2.3","9.9.9.9","UDP",5)==("BLOCK",6)
assert fw.move(0,2)==2
fw2 = firewall.FirewallSimulator.from_json(fw.to_json()); assert fw2.to_json()==fw.to_json()
print(fw.export_iptables()); print(fw.export_nft())
for bad in [dict(port=70000),dict(protocol="ICMP",port=5),dict(src="nope"),dict(action="x")]:
    try: firewall.Rule(**bad).validate(); raise SystemExit("should fail "+str(bad))
    except ValueError: pass

# scanner against a local listener
srv=socket.socket(); srv.bind(("127.0.0.1",0)); srv.listen(5); port=srv.getsockname()[1]
def serve():
    while True:
        try: c,_=srv.accept(); c.sendall(b"SSH-2.0-Test\r\n"); c.close()
        except OSError: break
threading.Thread(target=serve,daemon=True).start()
r=scanner.scan("127.0.0.1", scanner.parse_ports(f"{port-2}-{port+2}"), 0.5)
print(r); assert [o["port"] for o in r["open"]]==[port] and r["open"][0]["banner"].startswith("SSH-2.0")
assert scanner.parse_ports("80,22,20-22")==[20,21,22,80]
ev=threading.Event(); ev.set(); assert scanner.scan("127.0.0.1",[port],0.5,stop=ev)["scanned"]==0

# sniffer parsing + pcap
eth=bytes.fromhex("aabbccddeeff112233445566")+b"\x08\x00"
ip=bytes([0x45,0,0,40,0,0,0,0,64,6,0,0])+socket.inet_aton("1.1.1.1")+socket.inet_aton("2.2.2.2")
tcp=struct.pack("!HHIIBBHHH",12345,443,0,0,0x50,0x12,0,0,0)
p=sniffer.parse_packet(eth+ip+tcp); print(p["proto"],p["src"],p["dst"],p["info"]); print(sniffer.describe(p))
assert p["info"]=="12345 -> 443 [SA]" and sniffer.matches(p,"TCP","443") and not sniffer.matches(p,"UDP")
arp=bytes(6)+bytes(6)+b"\x08\x06"+struct.pack("!HHBBH",1,0x800,6,4,1)+bytes(6)+socket.inet_aton("1.2.3.4")+bytes(6)+socket.inet_aton("1.2.3.5")
assert sniffer.parse_packet(arp)["proto"]=="ARP"
assert sniffer.parse_packet(b"short") is None and sniffer.parse_packet(eth+b"\x45")  is not None
f=tempfile.mktemp(); sniffer.write_pcap(f,[(1.5,eth+ip+tcp)]); assert os.path.getsize(f)==24+16+len(eth+ip+tcp)
if os.geteuid() == 0 and hasattr(socket, "AF_PACKET"):   # live capture needs root + Linux
    got=[]; s=sniffer.PacketSniffer("lo",got.append,print); s.start()
    time.sleep(0.5); socket.create_connection(("127.0.0.1",port)).close(); time.sleep(1); s.stop(); s.join(2)
    print("live packets on lo:",len(got)); assert got
else:
    print("skipping live capture (needs root on Linux)")

# monitor
m=monitor.BandwidthMonitor(); time.sleep(0.3); print(m.sample(), monitor.list_interfaces(), monitor.tcp_states())
print("ALL CORE TESTS PASSED")
