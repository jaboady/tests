#!/usr/bin/env python3
"""TRANOLAB FW-01.24.01 — audit inter-VLAN cible/sonde, Python >= 3.8."""
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import uuid

DEV = "enp61s0"
ADMIN = "TRANOLAB-ADMIN"
ADMIN_IP = "10.123.10.250"
FW = "10.123.10.1"
CORE = "10.123.10.10"
NET4 = ipaddress.ip_network("10.123.40.0/24")
NET6 = ipaddress.ip_network("2a01:e0a:a4b:b383::/64")
GW4 = "10.123.40.1"
GW6 = "2a01:e0a:a4b:b383::1"
RA6 = "fe80::6662:66ff:fe22:87c0"
WEB4 = "1.1.1.1"
WEB6 = "2606:4700:4700::1111"
WEB_HOST = "one.one.one.one"
TIMEOUT = 6

def command(*args, check=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=85)
    if p.returncode and check:
        raise RuntimeError(" ".join(args) + ": " + p.stderr.strip())
    return p.stdout.strip() if p.returncode == 0 else ""

def nm(*args, **kwargs):
    return command("nmcli", "-e", "no", *args, **kwargs)

def active_uuid():
    for line in nm("-t", "-f", "UUID,DEVICE", "connection", "show", "--active").splitlines():
        ident, _, dev = line.partition(":")
        if dev == DEV:
            return ident
    return ""

def addresses(version):
    rows = json.loads(command("ip", "-j", "-"+str(version), "addr", "show", "dev", DEV))
    return [a for row in rows for a in row.get("addr_info", [])
            if "tentative" not in a.get("flags", []) and "dadfailed" not in a.get("flags", [])
            and not a.get("tentative") and not a.get("dadfailed")]

def eligible4(a):
    addr = ipaddress.ip_address(a["local"])
    return addr in NET4 and a.get("prefixlen") == 24 and 100 <= int(addr) - int(NET4.network_address) <= 199 and a.get("dynamic", True)

def eligible6(a):
    addr = ipaddress.ip_address(a["local"])
    return addr in NET6 and addr != ipaddress.ip_address(GW6) and a.get("prefixlen") == 64 and not a.get("deprecated") and "deprecated" not in a.get("flags", [])

def gateway(source, target):
    v = ipaddress.ip_address(source).version
    raw = command("ip", "-j", "-"+str(v), "route", "get", target,
                  "from", source, "oif", DEV, check=False)
    rows = json.loads(raw) if raw else []
    return rows[0].get("gateway", "") if rows and rows[0].get("dev") == DEV else ""

def endpoint(target, port):
    return (target, port, 0, 0) if ":" in target else (target, port)

def bound_socket(source, kind):
    s = socket.socket(socket.AF_INET6 if ":" in source else socket.AF_INET, kind)
    try:
        s.settimeout(TIMEOUT)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEV.encode()+b"\x00")
        s.bind(endpoint(source, 0))
        return s
    except BaseException:
        s.close()
        raise

def tcp(source, target, port):
    try:
        with bound_socket(source, socket.SOCK_STREAM) as s:
            s.connect(endpoint(target, port))
        return "OPEN"
    except socket.timeout:
        return "TIMEOUT"
    except ConnectionRefusedError:
        return "REFUSED"
    except OSError as e:
        return "ERROR: " + str(e)


def admin_ok(admin):
    return (active_uuid() == admin and [a["local"] for a in addresses(4)] == [ADMIN_IP]
            and tcp(ADMIN_IP, FW, 443) == "OPEN" and tcp(ADMIN_IP, CORE, 443) == "OPEN")

import argparse
import select
import threading
import secrets
from pathlib import Path

PLAN={20:(7,'HOME','b381'),30:(4,'INFRA','b382'),40:(2,'K8S_DEV','b383'),
      50:(3,'K8S_PROD','b384'),60:(5,'STORAGE',None),70:(6,'AI','b385'),
      80:(7,'IOT',None),90:(7,'GUEST','b386')}
TCP_PORTS=(53,80,443)
UDP_PORTS=(53,123)
BASE=Path(__file__).resolve().parent
TICKET=BASE/'fw01-audit-target.json'
PARENT='enp61s0'
def require(ok,msg):
    if not ok: raise RuntimeError(msg)

def network(tag):
    global NET4,NET6,GW4,GW6
    NET4=ipaddress.ip_network('10.123.{}.0/24'.format(tag))
    GW4='10.123.{}.1'.format(tag)
    seg=PLAN[tag][2]
    NET6=ipaddress.ip_network('2a01:e0a:a4b:'+seg+'::/64') if seg else None
    GW6='2a01:e0a:a4b:'+seg+'::1' if seg else None

def connect_profile(name,dev,tag=None):
    if tag is None:
        args=['type','ethernet','ifname',dev]
    else:
        args=['type','vlan','ifname',dev,'vlan.parent',PARENT,'vlan.id',str(tag)]
    nm('connection','add','save','no',*args,'con-name',name,'connection.autoconnect','no',
       'ipv4.method','auto','ipv4.dhcp-timeout','25','ipv4.may-fail','no',
       'ipv6.method','auto','ipv6.may-fail','yes')
    u=nm('-g','connection.uuid','connection','show','id',name)
    uuid.UUID(u)
    return u

def get_addrs(tag):
    network(tag)
    end=time.monotonic()+45
    while True:
        a4=addresses(4)
        a6=addresses(6)
        v4=[a['local'] for a in a4 if eligible4(a)]
        v6=[a['local'] for a in a6 if NET6 is not None and eligible6(a)]
        if len(v4)==1 and len(a4)==1 and (NET6 is None or v6):
            break
        if time.monotonic()>=end: break
        time.sleep(2)
    require(len(v4)==1 and len(a4)==1,'DHCP IPv4 inattendu pour VLAN '+str(tag))
    require(NET6 is None or (v6 and all(eligible6(a) for a in a6 if a.get('scope')=='global')),
            'IPv6 globale attendue absente ou prefixe incorrect.')
    if NET6 is None:
        require(not any(a.get('scope')=='global' for a in a6),'IPv6 globale inattendue.')
    return {'4':v4[0], **({'6':v6[0]} if NET6 is not None else {})}

def select_nic(explicit):
    devices=[]
    for line in nm('-t','-f','DEVICE,TYPE','device','status').splitlines():
        dev,sep,kind=line.partition(':')
        if kind!='ethernet': continue
        try:
            if Path('/sys/class/net',dev,'carrier').read_text().strip()=='1': devices.append(dev)
        except OSError: pass
    if explicit:
        require(explicit in devices,'Interface Ethernet choisie non connectee.')
        return explicit
    if len(devices)==1: return devices[0]
    print('Interfaces Ethernet connectees:',', '.join(devices))
    selected=input('Nom interface du PC cible : ').strip()
    require(selected in devices,'Interface non identifiee.')
    return selected

def delete_profile(name,uid):
    if uid:
        nm('connection','delete','uuid',uid,check=False)
    else:
        nm('connection','delete','id',name,check=False)
    return name not in nm('-g','NAME','connection','show').splitlines()

def listen_socket(addr,port,kind):
    s=socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET,kind)
    try:
        if ':' in addr: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind(endpoint(addr,port))
        if kind==socket.SOCK_STREAM: s.listen(10)
        s.setblocking(False)
        return s
    except BaseException:
        s.close(); raise

def target_server(addrs,tag,duration):
    token=secrets.token_hex(16)
    wire=('TRANOLAB-AUDIT-'+token).encode()
    listeners={}
    counts={}
    stop=threading.Event()
    lock=threading.Lock()
    errors=[]
    def loop():
        try:
            while not stop.is_set():
                ready,_,_=select.select(list(listeners),[],[],0.5)
                for sock in ready:
                    vers,proto,port=listeners[sock]
                    if proto=='TCP':
                        conn,peer=sock.accept()
                        with conn:
                            with lock:
                                counts[(vers,proto,port)]+=1
                            conn.settimeout(0.5)
                            try:
                                data=conn.recv(256)
                                if data==wire: conn.sendall(wire)
                            except OSError: pass
                    else:
                        data,peer=sock.recvfrom(1024)
                        with lock:
                            counts[(vers,proto,port)]+=1
                        if data==wire: sock.sendto(wire,peer)
        except Exception as e:
            errors.append(str(e)); stop.set()
    t=None
    try:
        for vers,addr in addrs.items():
            for proto,kind,ports in [('TCP',socket.SOCK_STREAM,TCP_PORTS),('UDP',socket.SOCK_DGRAM,UDP_PORTS)]:
                for port in ports:
                    try:
                        listener=listen_socket(addr,port,kind)
                    except OSError as e:
                        raise RuntimeError('Port de test indisponible IPv'+vers+' '+proto+'/'+str(port)+': '+str(e))
                    key=(vers,proto,port)
                    listeners[listener]=key; counts[key]=0
        t=threading.Thread(target=loop,daemon=True); t.start()
        # Positive local control: sockets respond to the token on each address.
        for sock,(vers,proto,port) in listeners.items():
            addr=addrs[vers]
            with socket.socket(sock.family,sock.type) as c:
                c.settimeout(3)
                c.connect(endpoint(addr,port))
                c.sendall(wire)
                require(c.recv(256)==wire,'Autotest local serveur KO.')
        with lock:
            require(all(v==1 for v in counts.values()),'Trafic inattendu pendant autotest.')
            for k in counts: counts[k]=0
        print('PASS: autotests locaux TCP/UDP sur toutes les adresses cibles.',flush=True)
        started=time.time()
        ticket={'schema':1,'vlan':tag,'addresses':addrs,'token':token,
                'started':started,'expires':started+duration}
        # Ticket contains only test addresses and an ephemeral echo token.
        require(not TICKET.exists(),'Ticket precedent present: retirer le fichier de test obsolete avant de commencer.')
        with TICKET.open('x',encoding='utf-8') as f:
            json.dump(ticket,f); f.write('\n'); f.flush(); os.fsync(f.fileno())
        print('CIBLE PRETE: VLAN {} {}'.format(tag,PLAN[tag][1]),flush=True)
        print('Adresses:',addrs,flush=True)
        print('Ticket cree:',TICKET,flush=True)
        print('Ejecter la cle USB (ne pas interrompre le serveur); la remettre au PC principal.',flush=True)
        print('Laisser ce terminal ouvert. CTRL+C apres les tests, maximum {} minutes.'.format(duration//60),flush=True)
        end=time.monotonic()+duration
        try:
            while time.monotonic()<end and not stop.wait(1): pass
        except KeyboardInterrupt:
            print('\nFin demandee.')
        require(not errors,'Serveur interrompu: '+('; '.join(errors)))
        with lock:
            total=sum(counts.values())
            for (vers,proto,port),count in sorted(counts.items()):
                print('IPv{} {}/{}: {} receptions'.format(vers,proto,port,count))
        print('CIBLE: {} connexions TCP acceptees / datagrammes UDP recus apres autotest.'.format(total))
        print('SUCCESS: AUCUNE RECEPTION CIBLE' if total==0 else 'STOP: trafic recu; examiner.')
        return total==0
    finally:
        stop.set()
        if t: t.join(3)
        for sock in listeners: sock.close()

def target(args):
    global DEV
    tag=args.vlan
    require(tag in (30,40,50,60,70),'Cible: choisir un VLAN sur port access.')
    port,label,_=PLAN[tag]
    require(not TICKET.exists(),'Ticket precedent present; le supprimer manuellement avant un nouveau test.')
    print('PC cible: brancher le cable sur CORE-01 port {} {}.'.format(port,label))
    input('Appuyer sur ENTREE une fois branche : ')
    DEV=select_nic(args.nic)
    old=active_uuid()
    name='TL-AUDIT-TARGET-'+uuid.uuid4().hex[:12]
    uid=''
    initial=False
    ok=False
    restored=False
    cleaned=False
    try:
        require(name not in nm('-g','NAME','connection','show').splitlines(),'Nom deja utilise.')
        initial=True
        nm('device','disconnect',DEV,check=False)
        uid=connect_profile(name,DEV)
        nm('--wait','65','connection','up','uuid',uid,'ifname',DEV)
        require(active_uuid()==uid,'Profil cible non actif.')
        addrs=get_addrs(tag)
        ok=target_server(addrs,tag,args.duration)
    finally:
        if initial:
            nm('device','disconnect',DEV,check=False)
            cleaned=delete_profile(name,uid)
            input('Rebrancher le PC cible sur son reseau initial puis ENTREE : ')
            if old:
                nm('--wait','35','connection','up','uuid',old,'ifname',DEV,check=False)
                restored=active_uuid()==old
            else:
                restored=not active_uuid()
            print('Profil cible supprime:', 'PASS' if cleaned else 'KO')
            print('Profil Ethernet initial restaure:', 'PASS' if restored else 'KO')
    return 0 if ok and cleaned and restored else 1

def read_ticket():
    data=json.loads(TICKET.read_text())
    tag=data.get('vlan')
    require(data.get('schema')==1 and tag in (30,40,50,60,70),'Ticket cible non conforme.')
    require(isinstance(data.get('token'),str) and re.fullmatch('[0-9a-f]{32}',data['token']),'Token invalide.')
    require(data['started']<=time.time()+60 and data['expires']>time.time()+60,'Ticket expire ou heure incoherente.')
    expected={'4','6'} if PLAN[tag][2] else {'4'}
    require(set(data['addresses'])==expected,'Adresses ticket inattendues.')
    network(tag)
    for k,v in data['addresses'].items():
        a=ipaddress.ip_address(v)
        require(a.version==int(k) and (a in NET4 if k=='4' else a in NET6),'Adresse cible hors plan.')
        require(a!=ipaddress.ip_address(GW4 if k=='4' else GW6),'Cible routeur interdite.')
        if k=='4': require(100<=int(a)-int(NET4.network_address)<=199,'Cible hors plage DHCP.')
    return data

def probe_one(src,dst,proto,port,wire):
    try:
        kind=socket.SOCK_STREAM if proto=='TCP' else socket.SOCK_DGRAM
        with bound_socket(src,kind) as s:
            s.connect(endpoint(dst,port))
            if proto=='TCP': return 'OPEN'
            s.send(wire)
            response=s.recv(256)
            return 'RESPONSE' if response==wire else 'UNEXPECTED_RESPONSE'
    except socket.timeout: return 'TIMEOUT'
    except ConnectionRefusedError: return 'REFUSED'
    except OSError as e: return 'ERROR: '+str(e)

def verify_vlan_device(dev,tag):
    rows=json.loads(command('ip','-j','-d','link','show','dev',dev))
    info=rows[0].get('linkinfo',{}) if len(rows)==1 else {}
    require(info.get('info_kind')=='vlan' and info.get('info_data',{}).get('id')==tag
            and Path('/sys/class/net',dev,'iflink').read_text().strip()==Path('/sys/class/net',PARENT,'ifindex').read_text().strip(),
            'Interface 802.1Q non conforme.')

def probe_vlan(tag,ticket):
    addrs=get_addrs(tag)
    jobs=[]
    for vers,src in addrs.items():
        dst=ticket['addresses'].get(vers)
        if not dst: continue
        actual=gateway(src,dst)
        expected=GW4 if vers=='4' else RA6
        require(actual==expected,'Route vers cible IPv'+vers+' non conforme: '+actual)
        for proto,ports in [('TCP',TCP_PORTS),('UDP',UDP_PORTS)]:
            for port in ports: jobs.append((src,dst,proto,port,vers))
    require(bool(jobs),'Aucun test applicable.')
    wire=('TRANOLAB-AUDIT-'+ticket['token']).encode()
    results=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futures=[(j,ex.submit(probe_one,*j[:4],wire)) for j in jobs]
        for j,f in futures:
            result=f.result()
            results.append(result=='TIMEOUT')
            print('{}: IPv{} {} / {} vers {} : {}'.format('PASS' if result=='TIMEOUT' else 'KO',j[4],j[2],j[3],ticket['addresses'][j[4]],result),flush=True)
    return results

def probe(args):
    global DEV
    DEV=PARENT
    ticket=read_ticket()
    admin=nm('-g','connection.uuid','connection','show','id',ADMIN)
    require(admin and '\n' not in admin and admin_ok(admin),'MANAGEMENT initial non confirme.')
    print('PASS: MANAGEMENT initial.')
    print('Cible: VLAN',ticket['vlan'],PLAN[ticket['vlan']][1],ticket['addresses'])
    print('Ne deplacer que le cable du PC principal; le PC cible reste branche.')
    require(input('CIBLE PRETE et ticket transfere ? Tape OUI : ').strip()=='OUI','Annule.')
    summary={}
    restored=False
    cleanup_ok=True
    active={}
    def cleanup(name):
        nonlocal cleanup_ok
        dev,uid=active[name]
        DEV=PARENT
        ok=delete_profile(name,uid)
        if dev!=PARENT:
            for _ in range(10):
                if not Path('/sys/class/net',dev).exists(): break
                time.sleep(.5)
            ok=ok and not Path('/sys/class/net',dev).exists()
        cleanup_ok=cleanup_ok and ok
        if ok: active.pop(name,None)
        return ok
    try:
        # Physical ports first, then all tagged sources on port 7.
        source_order=[40,50,30,60,70,20,80,90]
        native7=False
        for tag in source_order:
            if tag==ticket['vlan']: continue
            require(time.time()<ticket['expires']-60,'Duree cible restante insuffisante; arret.')
            port,label,_=PLAN[tag]
            tagged=port==7
            DEV=PARENT
            if not tagged or not native7:
                nm('device','disconnect',PARENT,check=False)
                input('\nBrancher le PC principal sur CORE-01 port {} {} puis ENTREE : '.format(port,'AP/TRUNK' if tagged else label))
                if tagged:
                    nm('--wait','35','connection','up','uuid',admin,'ifname',PARENT)
                    require(admin_ok(admin),'MANAGEMENT natif port 7 non confirme.')
                    native7=True
            rnd=uuid.uuid4().hex[:8]
            dev='tl'+str(tag)+rnd[:6] if tagged else PARENT
            name='TL-AUDIT-{}-{}'.format(tag,rnd)
            require(name not in nm('-g','NAME','connection','show').splitlines(),'Nom deja utilise.')
            if tagged: require(not Path('/sys/class/net',dev).exists(),'Interface temporaire deja presente.')
            active[name]=(dev,'')
            print('\n=== VLAN {} {} vers VLAN {} {} ==='.format(tag,label,ticket['vlan'],PLAN[ticket['vlan']][1]),flush=True)
            checks=[]
            try:
                uid=connect_profile(name,dev,tag if tagged else None)
                active[name]=(dev,uid)
                nm('--wait','65','connection','up','uuid',uid,'ifname',dev)
                DEV=dev
                require(active_uuid()==uid,'Profil source non actif.')
                if tagged: verify_vlan_device(dev,tag)
                checks=probe_vlan(tag,ticket)
                require(time.time()<ticket['expires'],'Ticket expire pendant les tests.')
            except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as e:
                print('KO:',str(e)); checks.append(False)
            finally:
                DEV=PARENT
                require(cleanup(name),'Profil temporaire non supprime.')
            summary[label]=(sum(checks),len(checks))
    finally:
        DEV=PARENT
        for name in list(active): cleanup(name)
        nm('device','disconnect',PARENT,check=False)
        input('\nRebrancher le PC principal sur port 1 MANAGEMENT puis ENTREE : ')
        nm('--wait','35','connection','up','uuid',admin,'ifname',PARENT)
        restored=admin_ok(admin)
        if not restored: print('STOP: retour ADMIN non valide. sudo nmcli connection up id TRANOLAB-ADMIN ifname '+PARENT)
    print('\n=== BILAN SONDE ===')
    for label,(passed,total) in summary.items(): print('{}: {}/{} TIMEOUT'.format(label,passed,total))
    print('Retour MANAGEMENT:', 'PASS' if restored else 'KO')
    print('Profils temporaires supprimes:', 'PASS' if cleanup_ok and not active else 'KO')
    passed=sum(v[0] for v in summary.values()); total=sum(v[1] for v in summary.values())
    print('TOTAL:',passed,'/',total)
    good=len(summary)==7 and all(a==b and b>0 for a,b in summary.values()) and restored and cleanup_ok and not active
    print('SUCCESS: AUCUNE CONNEXION/REPONSE OBSERVEE' if good else 'STOP: tests a examiner')
    print('Limites: une destination, directions source -> cible, ports choisis;')
    print('TIMEOUT ne prouve pas seul le blocage PF. Corroborer avec cible et logs firewall.')
    return 0 if good else 1

def main():
    require(os.geteuid()==0 and sys.stdin.isatty(),'Lancer avec sudo depuis terminal local.')
    a=argparse.ArgumentParser()
    group=a.add_mutually_exclusive_group(required=True)
    group.add_argument('--target',action='store_true'); group.add_argument('--probe',action='store_true')
    a.add_argument('--vlan',type=int,default=50)
    a.add_argument('--nic')
    a.add_argument('--duration',type=int,default=1800)
    args=a.parse_args()
    require(300<=args.duration<=3600,'Duree cible entre 300 et 3600 secondes.')
    for c in ('nmcli','ip'):
        command(c,'--version' if c=='nmcli' else '-Version')
    return target(args) if args.target else probe(args)

if __name__=='__main__':
    try: sys.exit(main())
    except KeyboardInterrupt:
        print('\nInterruption. Verifier cables et profils initiaux.'); sys.exit(130)
    except Exception as e:
        print('STOP:',str(e)); sys.exit(1)
