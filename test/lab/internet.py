#!/usr/bin/env python3
"""A pretend internet for the bind tests: the 13 root server addresses, a few
TLDs and a set of domains, good and broken. Runs in its own container; the
bind under test gets its default route through it, so it talks to the real
root server addresses and never reaches the real internet.

  internet start        make keys and zones, start the name servers
  internet root PHASE   re-sign the root zone:
                          old      only key A exists and signs
                          prepub   A signs, B is published (a key roll begins)
                          new      A and B are published, only B signs
                                   (the real root since 2026-10-11)
                          revoked  A is revoked, B signs
                          newonly  only B exists
  internet link up|drop|reject   the box's internet line: works, swallows
                                 every packet, or refuses them at once
  internet keys A|B|AB   the trust anchors file with these root keys, in the
                         style of BIND's own (first key full, second as DS)
"""
import os, re, socket, struct, subprocess, sys, threading, time

D = "/lab"
ROOTS = dict(a="198.41.0.4", b="170.247.170.2", c="192.33.4.12", d="199.7.91.13",
             e="192.203.230.10", f="192.5.5.241", g="192.112.36.4", h="198.97.190.53",
             i="192.36.148.17", j="192.58.128.30", k="193.0.14.129", l="199.7.83.42",
             m="202.12.27.33")
TLD, LEAF, SLOW, DEAD = "198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4"
SLOW_SECONDS = 3
TTL = 4  # short, so the resolver sees key and zone changes within seconds


def sh(cmd, **kw):
    r = subprocess.run(cmd, shell=True, cwd=D, text=True, capture_output=True, **kw)
    if r.returncode:
        sys.exit(f"{cmd}\n{r.stdout}{r.stderr}")
    return r.stdout


def keygen(zone, ksk, alg="ECDSAP256SHA256", tag=None):
    """Makes a key once and returns its file name (without .key/.private)."""
    mark = f"{D}/{tag or zone.strip('.') or 'root'}.{'ksk' if ksk else 'zsk'}.name"
    if not os.path.exists(mark):
        bits = "-b 2048 " if alg.startswith("RSA") else ""
        name = sh(f"dnssec-keygen -q -a {alg} {bits}{'-f KSK ' if ksk else ''}-L {TTL} {zone}").strip()
        open(mark, "w").write(name)
    return open(mark).read()


def zone_text(zone, ns, body):
    return (f"$ORIGIN {zone}\n$TTL {TTL}\n@ SOA ns.{zone.lstrip('.')} x. {int(time.time())} 3600 600 86400 {TTL}\n"
            + "".join(f"@ NS {n}\n" for n in ns) + body)


def sign(zone, text, out, alg="ECDSAP256SHA256", opts="", tag=None):
    ksk, zsk = keygen(zone, True, alg, tag), keygen(zone, False, alg, tag)
    open(f"{D}/{out}.plain", "w").write(
        text + "".join("$INCLUDE " + k + ".key\n" for k in (ksk, zsk)))
    sh(f"dnssec-signzone -q -x -o {zone} {opts} -f {out} -k {ksk} {out}.plain {zsk}")
    return sh(f"dnssec-dsfromkey -2 {ksk}.key")


def named(name, addresses, zones):
    conf = (f'options {{ directory "{D}"; pid-file "{D}/{name}.pid"; recursion no; '
            f'listen-on-v6 {{ none; }}; listen-on {{ {"".join(a + "; " for a in addresses)}}}; '
            'dnssec-validation no; notify no; minimal-responses no; max-udp-size 1232; '
            'session-keyfile none; };\ncontrols { };\n'
            + "".join(f'zone "{z}" {{ type primary; file "{f}"; }};\n' for z, f in zones))
    open(f"{D}/{name}.conf", "w").write(conf)
    log = open(f"{D}/{name}.log", "w")
    return subprocess.Popen(["named", "-g", "-n", "1", "-c", f"{D}/{name}.conf"], stdout=log, stderr=log)


def root(phase):
    """(Re)signs the root zone for one step of a key roll."""
    a, b = keygen(".", True, tag="rootA"), keygen(".", True, tag="rootB")
    zsk = keygen(".", False, tag="root")
    if phase == "revoked":
        a = sh(f"dnssec-revoke -f {a}.private 2>/dev/null").strip().split("/")[-1].replace(".private", "").replace(".key", "")
    published = dict(old=[a], prepub=[a, b], new=[a, b], revoked=[a, b], newonly=[b])[phase]
    signing = dict(old=[a], prepub=[a], new=[b], revoked=[a, b], newonly=[b])[phase]
    body = "".join(f"{x}.root-servers.net. A {ip}\n" for x, ip in ROOTS.items())
    for tld in ("test", "com", "do", "net"):
        body += f"{tld}. NS ns.{tld}.\nns.{tld}. A {TLD}\n"
    body += open(f"{D}/test.ds").read()
    text = zone_text(".", [f"{x}.root-servers.net." for x in ROOTS], body)
    text += "".join("$INCLUDE " + k + ".key\n" for k in published + [zsk])
    open(f"{D}/root.plain", "w").write(text)
    sh("dnssec-signzone -q -x -o . -f root.zone.new " + " ".join("-k " + k for k in signing) + f" root.plain {zsk}")
    os.replace(f"{D}/root.zone.new", f"{D}/root.zone")
    if os.path.exists(f"{D}/root.pid"):
        os.kill(int(open(f"{D}/root.pid").read()), 1)


def keys(which):
    out = "trust-anchors {\n"
    for i, k in enumerate(which):
        name = keygen(".", True, tag="root" + k)
        if i == 0:
            flags, proto, alg, data = re.search(r"DNSKEY (\d+) (\d+) (\d+) (.*)", open(f"{D}/{name}.key").read()).groups()
            out += f'\t. initial-key {flags} {proto} {alg} "{data}";\n'
        else:
            tag, alg, dig, data = sh(f"dnssec-dsfromkey -2 {name}.key").split(" DS ")[1].split(None, 3)
            out += f'\t. initial-ds {tag} {alg} {dig} "{data.strip()}";\n'
    print(out + "};")


def start():
    os.makedirs(D, exist_ok=True)
    for ip in list(ROOTS.values()) + [TLD, LEAF, SLOW, DEAD]:
        sh(f"ip addr replace {ip}/32 dev lo")
    sh(f"iptables -I INPUT -d {DEAD} -j DROP")

    www = "www A 203.0.113.10\nv6 AAAA 2001:db8::10\nv6 A 203.0.113.11\n"
    ns = f"ns A {LEAF}\n"
    leaf, com, ds = [], "", ""

    def add(name, body=www, signed=True, servers=("ns",), glue=ns, publish_ds=True, **kw):
        nonlocal com, ds
        z = name + "."
        text = zone_text(z, [s + "." + z for s in servers], glue + body)
        file = name + ".zone"
        if signed:
            d = sign(z, text, file, **kw)
            if publish_ds:
                ds += d
        else:
            open(f"{D}/{file}", "w").write(text)
        leaf.append((name, file))
        com += "".join(f"{s}.{z} {g}\n" for s, g in (l.split(" ", 1) for l in glue.strip().split("\n")))
        com += "".join(f"{z} NS {s}.{z}\n" for s in servers)
        return f"{D}/{file}"

    add("good.test", www + "*.wild A 203.0.113.12\nalias CNAME www.plain.test.\n"
        + "svc HTTPS 1 . alpn=h2\nmail MX 10 www\n"
        + "big TXT " + " ".join('"' + chr(97 + i) * 250 + '"' for i in range(14)) + "\n")
    add("nsec3.test", opts="-3 - -H 0")
    add("ed25519.test", alg="ED25519")
    add("rsa.test", alg="RSASHA256")
    add("rsasha1.test", alg="NSEC3RSASHA1", opts="-3 - -H 0")
    add("plain.test", signed=False)
    # Broken on purpose: a changed address under an unchanged signature, old
    # signatures, a DS for another key, a DS on a zone that is not signed
    f = add("badsig.test")
    t = open(f).read()
    open(f, "w").write(t.replace("203.0.113.10", "203.0.113.66"))
    old = [time.strftime("%Y%m%d%H%M%S", time.gmtime(time.time() - 86400 * n)) for n in (60, 30)]
    add("expired.test", opts=f"-P -s {old[0]} -e {old[1]}")
    add("wrongds.test", publish_ds=False)
    ds += sh(f"dnssec-dsfromkey -2 {keygen('good.test.', True)}.key").replace("good.test.", "wrongds.test.")
    add("nosig.test", signed=False)
    ds += sh(f"dnssec-dsfromkey -2 {keygen('good.test.', True)}.key").replace("good.test.", "nosig.test.")
    # Servers with problems
    add("slow.test", signed=False, glue=f"ns A {SLOW}\n")
    add("dead.test", signed=False, glue=f"ns A {DEAD}\n")
    add("halfdead.test", signed=False, servers=("ns", "ns2"), glue=f"ns A {DEAD}\nns2 A {LEAF}\n")
    add("v6only.test", signed=False, glue="ns AAAA 2001:db8::53\n")
    add("v6first.test", signed=False, servers=("ns", "ns2"), glue=f"ns AAAA 2001:db8::53\nns2 A {LEAF}\n")
    # Like many real domains, only more so: 60 IPv6 addresses and one IPv4. BIND
    # tries IPv6 first and gives up on a lookup after 50 queries
    add("v6many.test", signed=False, servers=[f"ns{i}" for i in range(13)],
        glue="".join(f"ns{i} AAAA 2001:db8:{i}::{j}\n" for i in range(12) for j in range(1, 6)) + f"ns12 A {LEAF}\n")
    add("flood.test", "* A 203.0.113.99\n", signed=False)
    add("floodsec.test", "a A 203.0.113.98\nz A 203.0.113.98\n")
    test_ds = sign("test.", zone_text("test.", ["ns.test."], f"ns A {TLD}\n" + com + ds), "test.zone")
    open(f"{D}/test.ds", "w").write(test_ds)

    # The public side of ava.do: my.ava.do must come from the box, the rest from here
    open(f"{D}/ava.do.zone", "w").write(zone_text("ava.do.", ["ns.ava.do."],
        ns + "rpc A 203.0.113.20\nmy A 203.0.113.200\ncare.my A 203.0.113.201\n"))
    leaf.append(("ava.do", "ava.do.zone"))
    open(f"{D}/apex.zone", "w").write(zone_text("avadopackage.com.", ["ns.avadopackage.com."],
        ns + "my A 203.0.113.202\n"))
    leaf.append(("avadopackage.com", "apex.zone"))
    tlds = [("test", "test.zone")]
    for tld, child in (("do", "ava.do"), ("com", "avadopackage.com"), ("net", None)):
        open(f"{D}/{tld}.zone", "w").write(zone_text(f"{tld}.", [f"ns.{tld}."], f"ns A {TLD}\n"
            + (f"{child}. NS ns.{child}.\nns.{child}. A {LEAF}\n" if child else "")
            + ("root-servers.net. NS a.root-servers.net.\na.root-servers.net. A 198.41.0.4\n" if tld == "net" else "")))
        tlds.append((tld, f"{tld}.zone"))
    open(f"{D}/rsn.zone", "w").write(zone_text("root-servers.net.", ["a.root-servers.net."],
        "".join(f"{x} A {ip}\n" for x, ip in ROOTS.items())))
    root("new")
    named("root", ROOTS.values(), [(".", "root.zone"), ("root-servers.net", "rsn.zone")])
    named("tld", [TLD], tlds)
    named("leaf", [LEAF, "127.0.0.1"], leaf)
    threading.Thread(target=slow_udp, daemon=True).start()
    for ip in ("198.41.0.4", TLD, LEAF):
        for _ in range(100):
            if subprocess.run(f"dig +time=1 +tries=1 @{ip} . SOA", shell=True, capture_output=True).returncode == 0:
                break
            time.sleep(0.2)
    open(f"{D}/ready", "w").write("1")
    while True:
        time.sleep(3600)


def slow_udp():
    """A name server that answers correctly, but only after SLOW_SECONDS."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((SLOW, 53))

    def reply(data, peer):
        time.sleep(SLOW_SECONDS)
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(2)
        c.sendto(data, ("127.0.0.1", 53))
        s.sendto(c.recv(4096), peer)

    while True:
        data, peer = s.recvfrom(4096)
        threading.Thread(target=reply, args=(data, peer), daemon=True).start()


def link(state):
    subprocess.run("iptables -F FORWARD; iptables -D INPUT -j LINE; iptables -F LINE; iptables -N LINE",
                   shell=True, capture_output=True)
    sh("iptables -F LINE")
    for proto in ("udp", "tcp"):
        if state != "up":
            sh(f"iptables -A LINE ! -i lo -p {proto} --dport 53 -j {'DROP' if state == 'drop' else 'REJECT'}")
    sh("iptables -I INPUT -j LINE")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "start"
    if cmd == "start":
        start()
    elif cmd == "root":
        root(sys.argv[2])
    elif cmd == "link":
        link(sys.argv[2])
    elif cmd == "keys":
        keys(sys.argv[2])
    else:
        sys.exit(__doc__)
