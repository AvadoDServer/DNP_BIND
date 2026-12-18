#!/usr/bin/env python3
"""Tests the bind image against a pretend internet, so every run is the same
and the bad cases (dead servers, broken signatures, a root key roll, no
internet, a wrong clock, files cut off by a power loss) can be made at will.

  python3 test/lab/run.py                       build ./build and test it
  python3 test/lab/run.py --image NAME:TAG      test this image instead
  python3 test/lab/run.py --from NAME:TAG       the released image, for the
                                                update and going-back tests
  python3 test/lab/run.py --only names,crash    only these groups
  python3 test/lab/run.py --online              also ask the real internet
  python3 test/lab/run.py --only soak --soak 60 steady questions for 60 minutes
  python3 test/lab/run.py --keep                leave the containers running

Needs Docker and Python 3, nothing else. It uses the box's own network
addresses (172.33.0.0/16), so never run it on an AVADO.
"""
import argparse, concurrent.futures, re, subprocess, sys, tempfile, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BIND, NET, POD = "DAppNodeCore-bind.dnp.dappnode.eth", "bindlab", "bindlab-pod"
WEB, DM, APP = "bindlab-internet", "bindlab-dappmanager", "bindlab-app"
VOL, TOOLS = "bindlab_data", "bindlab-tools"
ZONES = ["eth", "dappnode", "avado", "my.ava.do", "avadopackage.com"]

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"   [{detail}]" if detail != "" else ""), flush=True)
    return bool(ok)


def info(text):
    print(f"  info  {text}", flush=True)


def docker(*args, ok=True, input=None, timeout=180):
    r = subprocess.run(["docker", *map(str, args)], text=True, capture_output=True,
                       input=input, timeout=timeout, errors="replace")
    if ok and r.returncode:
        raise RuntimeError(f"docker {' '.join(map(str, args))}\n{r.stdout}{r.stderr}")
    return r


def web(*args):
    return docker("exec", WEB, "internet", *args).stdout


def until(seconds, fn, every=0.3):
    """Waits for fn() to be true; returns how long it took, or None."""
    start = time.time()
    while time.time() - start < seconds:
        if fn():
            return round(time.time() - start, 1)
        time.sleep(every)
    return None


class Answer:
    def __init__(self, text):
        self.text = text
        g = lambda rx: (re.search(rx, text) or [None, ""])[1]
        self.status, self.flags = g(r"status: (\w+)") or "NONE", g(r"flags: ([a-z ]*);").split()
        self.ms = int(g(r"Query time: (\d+)") or -1)
        self.records = [tuple(l.split(None, 4)) for l in text.split("\n") if l and l[0] != ";"]
        self.data = sorted(r[4] for r in self.records if len(r) == 5 and r[3] != "RRSIG")

    def __repr__(self):
        return f"{self.status} {' '.join(self.flags)} {', '.join(d[:40] for d in self.data)}".strip()


def dig(name, type="A", *opts, at="172.33.1.2", who=APP, wait=12):
    r = docker("exec", who, "dig", "+tries=1", f"+time={wait}", f"@{at}", name, type,
               "+noall", "+comments", "+answer", "+stats", *opts, ok=False)
    return Answer(r.stdout)


def digs(questions):
    """Asks many questions at once: [(name, type, option...)] -> [Answer]"""
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(lambda q: dig(*q), questions))


# ---------------------------------------------------------------- the lab

def lab_up():
    lab_down()
    docker("build", "-q", "-t", TOOLS, HERE, timeout=900)
    docker("network", "create", "--subnet", "172.33.0.0/16", NET)
    run = ["run", "-d", "--init", "--network", NET, "--cap-add", "NET_ADMIN"]
    docker(*run, "--name", WEB, "--ip", "172.33.9.1", TOOLS, "internet", "start")
    docker(*run, "--name", DM, "--ip", "172.33.1.7", "--dns", "172.33.1.2", TOOLS)
    docker(*run, "--name", APP, "--ip", "172.33.0.50", "--dns", "172.33.1.2", TOOLS)
    # The bind runs in this container's network, which keeps its address and
    # the route to the pretend internet while the bind stops and starts
    docker(*run, "--name", POD, "--ip", "172.33.1.2", TOOLS)
    docker("exec", POD, "ip", "route", "replace", "default", "via", "172.33.9.1")
    if until(90, lambda: docker("exec", WEB, "test", "-f", "/lab/ready", ok=False).returncode == 0) is None:
        sys.exit("the pretend internet did not start:\n" + docker("logs", WEB, ok=False).stderr[-2000:])


def lab_down():
    docker("rm", "-f", "-v", BIND, POD, WEB, DM, APP, ok=False)
    docker("volume", "rm", "-f", VOL, ok=False)
    docker("network", "rm", NET, ok=False)


def bind_create(image, keys="AB", opts="", volume=VOL, extra=(), env=True):
    """Creates the bind container the way the box does. Its own config plus
    one line: the trust anchors of the pretend root instead of the real ones."""
    docker("rm", "-f", "-v", BIND, ok=False)
    docker("create", "--name", BIND, "--restart", "always", "--network", f"container:{POD}",
           *(["-e", f"EXTRA_OPTS={opts}"] if env else []), "-v", f"{volume}:/etc/bind", *extra, image)
    if keys:
        conf = docker("run", "--rm", "--entrypoint", "cat", image, "/config/named.conf").stdout
        conf = conf.replace("dnssec-validation auto;", 'dnssec-validation auto; bindkeys-file "/config/lab.keys";')
        with tempfile.TemporaryDirectory() as d:
            Path(d, "named.conf").write_text(conf)
            Path(d, "lab.keys").write_text(web("keys", keys))
            docker("cp", f"{d}/named.conf", f"{BIND}:/config/named.conf")
            docker("cp", f"{d}/lab.keys", f"{BIND}:/config/lab.keys")


def answers(name="my.ava.do", want="172.33.1.9", wait=1):
    return want in dig(name, wait=wait).data


def bind_up(image, seconds=40, fresh=True, start=True, **kw):
    if fresh:
        docker("rm", "-f", "-v", BIND, ok=False)
        docker("volume", "rm", "-f", VOL, ok=False)
    bind_create(image, **kw)
    if start:
        docker("start", BIND)
        return until(seconds, answers)


def works(seconds=30):
    """Local and outside names, with validation on: the box is fine."""
    return until(seconds, lambda: answers() and "ad" in (a := dig("www.good.test", wait=5)).flags
                 and "203.0.113.10" in a.data and dig("www.badsig.test", wait=5).status == "SERVFAIL")


def named_rss():
    r = docker("exec", BIND, "sh", "-c", "grep VmRSS /proc/$(pidof named)/status", ok=False).stdout
    return int(r.split()[1]) // 1024 if r.split() else 0


def named_memory():
    """MB in use (also what is swapped out), and how much of it is in huge pages"""
    r = docker("exec", BIND, "sh", "-c", "P=$(pidof named); cat /proc/$P/status /proc/$P/smaps_rollup", ok=False).stdout
    kb = lambda field: int((re.search(field + r":\s+(\d+)", r) or [0, 0])[1])
    return (kb("VmRSS") + kb("VmSwap")) // 1024, kb("AnonHugePages") // 1024


def logs(since=None):
    r = docker("logs", *(["--since", since] if since else []), BIND, ok=False)
    return r.stdout + r.stderr


def nsupdate(text, who=DM):
    return docker("exec", "-i", who, "nsupdate", "-v", "-t", "10", input=f"server 172.33.1.2\n{text}\nsend\n", ok=False)


def package_update(name, ip):
    """What the DAPPMANAGER writes when a package starts (build/dns_updater.sh)"""
    out = []
    for zone, host in (("eth", f"my.{name}.avado.dnp.dappnode.eth"), ("dappnode", f"{name}.avado.dappnode"),
                       ("avado", f"{name}.avado.avado"), ("avadopackage.com", f"{name}.avadopackage.com"),
                       ("my.ava.do", f"{name}.my.ava.do")):
        out.append((zone, host, nsupdate(f"zone {zone}.\nupdate delete {host} A\nupdate add {host} 60 A {ip}")))
    return out


# ---------------------------------------------------------------- the tests

LOCAL = {  # every fixed name in build/bind/*.hosts -> address
    "my.ava.do": "172.33.1.9", "ipfs.my.ava.do": "172.33.1.5", "dappmanager.my.ava.do": "172.33.1.7",
    "wamp.my.ava.do": "172.33.1.8", "remoteconnect.my.ava.do": "172.33.1.20",
    "admin.my.ava.do": "172.33.1.9", "bind.my.ava.do": "172.33.1.2",
    "my.avado": "172.33.1.9", "ipfs.avado": "172.33.1.5", "dappmanager.avado": "172.33.1.7",
    "wamp.avado": "172.33.1.8", "remoteconnect.avado": "172.33.1.20",
    "my.dappnode": "172.33.1.9", "admin.dappnode": "172.33.1.9", "ethchain.dappnode": "172.33.1.6",
    "fullnode.dappnode": "172.33.1.6", "ipfs.dappnode": "172.33.1.5",
    "my.avadopackage.com": "172.33.1.9", "admin.avadopackage.com": "172.33.1.9",
    "ethchain.avadopackage.com": "172.33.1.6", "fullnode.avadopackage.com": "172.33.1.6",
    "ipfs.avadopackage.com": "172.33.1.5",
    "my.admin.dnp.dappnode.eth": "172.33.1.9", "my.bind.dnp.dappnode.eth": "172.33.1.2",
    "my.dappmanager.dnp.dappnode.eth": "172.33.1.7", "my.ethchain.dnp.dappnode.eth": "172.33.1.6",
    "my.ethforward.dnp.dappnode.eth": "172.33.1.3", "my.ipfs.dnp.dappnode.eth": "172.33.1.5",
    "my.vpn.dnp.dappnode.eth": "172.33.1.4", "my.wamp.dnp.dappnode.eth": "172.33.1.8",
    # wildcards
    "vitalik.eth": "172.33.1.3", "a.b.eth": "172.33.1.3", "dappnode.eth": "172.33.1.3",
    "ethchain.dappnode.eth": "172.33.1.3", "my.unknown.dnp.dappnode.eth": "172.33.1.3",
    "MY.AVA.DO": "172.33.1.9",
}


def t_names(a):
    """Names of the box"""
    bind_up(a.image)
    for tcp in ((), ("+tcp",)):
        got = digs([(n, "A", *tcp) for n in LOCAL])
        bad = [f"{n}: {g}" for (n, ip), g in zip(LOCAL.items(), got)
               if g.data != [ip] or g.status != "NOERROR" or "aa" not in g.flags]
        check(f"all {len(LOCAL)} fixed names answer over {'TCP' if tcp else 'UDP'}", not bad, "; ".join(bad))
    for name in ("nothere.my.ava.do", "nothere.dappnode", "nothere.avado", "nothere.avadopackage.com"):
        g = dig(name, "A", "+authority")
        ttl = re.search(r"\s(\d+)\s+IN\s+SOA", g.text)
        check(f"{name}: does not exist, kept for at most 60 s", g.status == "NXDOMAIN" and ttl and int(ttl[1]) <= 60, g)
    for name, type in (("my.ava.do", "AAAA"), ("my.ava.do", "HTTPS"), ("my.admin.dnp.dappnode.eth", "AAAA"),
                       ("ipfs.my.ava.do", "AAAA"), ("vitalik.eth", "AAAA")):
        g = dig(name, type)
        check(f"{name} {type}: exists, no such record", g.status == "NOERROR" and not g.data, g)
    r = docker("exec", APP, "getent", "ahostsv4", "my.ava.do", ok=False).stdout
    check("a container's own lookup (through Docker's DNS) finds my.ava.do", "172.33.1.9" in r, r.split("\n")[0])
    r = docker("exec", APP, "dig", "+tries=1", "@172.33.1.2", "my.ava.do", "AXFR", ok=False).stdout
    check("the whole zone can not be copied", "Transfer failed" in r)
    # One reserve of address space per thread, and the kernel filled them all with
    # huge pages: 50 threads on a box with 16 cores used 270 MB instead of 32
    total, huge = named_memory()
    check("named takes hardly any huge pages", huge < 20, f"{huge} of {total} MB")
    check("outside: rpc.ava.do comes from the internet", dig("rpc.ava.do").data == ["203.0.113.20"])
    check("inside: care.my.ava.do does not", dig("care.my.ava.do").status == "NXDOMAIN")


def t_outside(a):
    """Names outside the box, signed and unsigned"""
    bind_up(a.image)
    works()
    for name, type, want, signed in (
            ("www.good.test", "A", "203.0.113.10", 1), ("x.wild.good.test", "A", "203.0.113.12", 1),
            ("www.nsec3.test", "A", "203.0.113.10", 1), ("www.ed25519.test", "A", "203.0.113.10", 1),
            ("www.rsa.test", "A", "203.0.113.10", 1), ("www.plain.test", "A", "203.0.113.10", 0),
            ("www.rsasha1.test", "A", "203.0.113.10", None), ("mail.good.test", "MX", "10 www.good.test.", 1),
            ("v6.good.test", "AAAA", "2001:db8::10", 1), ("v6.plain.test", "AAAA", "2001:db8::10", 0),
            ("alias.good.test", "A", "203.0.113.10", 0), ("svc.good.test", "HTTPS", '1 . alpn="h2"', 1)):
        for opt in ("+notcp", "+tcp"):
            g = dig(name, type, opt)
            ok = g.status == "NOERROR" and want in g.data and (signed is None or ("ad" in g.flags) == bool(signed))
            check(f"{name} {type} {opt[1:]}", ok, g)
    for name in ("nx.good.test", "nx.nsec3.test"):
        g = dig(name)
        check(f"{name}: does not exist, proven", g.status == "NXDOMAIN" and "ad" in g.flags, g)
    for name in ("www.badsig.test", "www.expired.test", "www.wrongds.test", "www.nosig.test"):
        check(f"{name}: refused", dig(name).status == "SERVFAIL")
        check(f"{name}: answers when the client switches the check off", "203.0.113" in str(dig(name, "A", "+cd")))
    g = dig("big.good.test", "TXT", "+ignore")
    check("a big answer is cut off over UDP", "tc" in g.flags, g.flags)
    check("a big answer is complete over TCP", len("".join(dig("big.good.test", "TXT").data)) > 3400)


def t_updates(a):
    """Names the DAPPMANAGER writes"""
    bind_up(a.image)
    for zone, host, r in package_update("care", "172.33.0.4"):
        check(f"new name {host}", r.returncode == 0 and dig(host).data == ["172.33.0.4"], (r.stderr or "").strip())
    for zone, host, r in package_update("care", "172.33.0.5"):
        check(f"new address for {host}", dig(host).data == ["172.33.0.5"])
    r = nsupdate("zone my.ava.do.\nupdate add evil.my.ava.do 60 A 172.33.0.66", who=APP)
    check("another container can not write names", "REFUSED" in r.stderr and dig("evil.my.ava.do").status == "NXDOMAIN")
    # The read-back of DNP_DAPPMANAGER modules/dns.js (DUMP_SCRIPT), same flags
    for zone in ZONES:
        r = docker("exec", BIND, "sh", "-c", "named-compilezone -j -n ignore -k ignore -i none -f text -F text "
                   f"-s full -o - {zone} /etc/bind/{zone}.hosts; named-compilezone -n ignore -k ignore -i none "
                   f"-f text -F text -s full -o - {zone} /config/{zone}.hosts >/dev/null || echo BAD", ok=False)
        rows = [l.split() for l in r.stdout.split("\n")]
        ok = any(len(t) == 5 and t[1:4] == ["60", "IN", "A"] and t[4] == "172.33.0.5" for t in rows)
        check(f"the DAPPMANAGER can read zone {zone} back", ok and "BAD" not in r.stdout, "" if ok else r.stderr[-200:])
    nsupdate("zone my.ava.do.\nupdate delete care.my.ava.do A")
    check("a removed name is gone", dig("care.my.ava.do").status == "NXDOMAIN")

    # Names change while the zones are reloaded and everybody asks
    stop, wrong, count = threading.Event(), [], [0]

    def ask():
        while not stop.is_set():
            count[0] += 1
            if dig("my.ava.do", wait=5).data != ["172.33.1.9"]:
                wrong.append(time.time())

    def reload():
        while not stop.is_set():
            docker("exec", BIND, "sh", "-c", "kill -HUP $(pidof named)", ok=False)
            time.sleep(0.4)

    threads = [threading.Thread(target=f) for f in (ask, ask, reload)]
    [t.start() for t in threads]
    failed = [i for i in range(60) if nsupdate(
        f"zone my.ava.do.\nupdate delete app{i % 5}.my.ava.do A\nupdate add app{i % 5}.my.ava.do 60 A 172.33.0.{i + 100}").returncode]
    stop.set()
    [t.join() for t in threads]
    got = [dig(f"app{i}.my.ava.do").data for i in range(5)]
    check("60 changes during reloads all arrive", not failed and got == [[f"172.33.0.{155 + i}"] for i in range(5)], f"{failed} {got}")
    check(f"my.ava.do answered all {count[0]} questions meanwhile", not wrong, len(wrong))
    docker("restart", "-t", "20", BIND)
    until(30, answers)
    check("after a restart: the fixed names are there, the packages' names start empty (the DAPPMANAGER "
          "writes them again)", dig("ipfs.my.ava.do").data == ["172.33.1.5"] and dig("app1.my.ava.do").status == "NXDOMAIN")


def t_rootkeys(a):
    """Root keys (the October 2026 outage)"""
    web("root", "old")
    bind_up(a.image)
    check("root signed by the old key", works() is not None)
    web("root", "new")
    bind_up(a.image)
    check("root signed by the new key", works() is not None)
    bind_up(a.image, keys="A")
    g = until(8, lambda: dig("www.good.test").status == "NOERROR")
    check("control: an image that knows only the old key fails, as in October", g is None)
    check("control: and the box's own names still answer", answers())

    # The next roll, sped up: 1 day = 1 s, the 30 days of waiting = 10 s
    fast = "-T mkeytimers=1/1/10"
    web("root", "old")
    bind_up(a.image, keys="A", opts=fast)
    works()
    web("root", "prepub")
    state = lambda: docker("exec", BIND, "sh", "-c", "kill -HUP $(pidof named); sleep 1; cat /etc/bind/managed-keys/*.bind", ok=False).stdout
    took = until(60, lambda: len(re.findall(r"KEYDATA", state())) >= 2, every=1)
    check("a key roll begins: the new key is noticed", took is not None, f"{took} s")
    time.sleep(14)
    web("root", "new")
    time.sleep(5)
    check("the new key signs: names still resolve", works() is not None)
    bind_up(a.image, keys="A", fresh=False)
    check("and after the container is made again from an image that knows only the old key", works() is not None)
    docker("rm", "-f", BIND)
    bind_create(a.image, keys="A", opts=fast)
    docker("start", BIND)
    works()
    web("root", "revoked")
    time.sleep(6)
    check("the old key is withdrawn: names still resolve", works() is not None)
    web("root", "newonly")
    time.sleep(6)
    check("the old key is gone: names still resolve", works() is not None)
    web("root", "new")


def t_trouble(a):
    """Bad internet"""
    bind_up(a.image)
    works()
    g = dig("www.slow.test")
    check("a name server that needs 3 s", g.data == ["203.0.113.10"], f"{g} {g.ms} ms")
    g = dig("www.halfdead.test")
    check("one of two name servers is dead", g.data == ["203.0.113.10"], f"{g} {g.ms} ms")
    g = dig("www.v6first.test")
    check("one of two name servers has only IPv6, the box has none", g.data == ["203.0.113.10"], f"{g} {g.ms} ms")
    g = dig("www.v6many.test")
    check("60 of 61 name server addresses are IPv6", g.data == ["203.0.113.10"], f"{g} {g.ms} ms")
    for name in ("www.dead.test", "www.v6only.test"):
        g = dig(name, wait=20)
        check(f"{name}: an error within 12 s, no hang", g.status == "SERVFAIL" and g.ms < 12500, f"{g.ms} ms")

    for state, text in (("drop", "packets vanish"), ("reject", "refused at once")):
        web("link", state)
        bind_up(a.image)
        g = dig("www.good.test", wait=15)
        check(f"start without internet ({text}): outside names fail", g.status in ("SERVFAIL", "NONE"), f"{g} {g.ms} ms")
        with concurrent.futures.ThreadPoolExecutor(40) as pool:
            waiting = [pool.submit(dig, f"x{i}.good.test", wait=3) for i in range(30)]
            t = [dig("my.ava.do", wait=3) for _ in range(10)]
            [w.result() for w in waiting]
        check("meanwhile the box's own names answer at once", all(x.data for x in t) and max(x.ms for x in t) < 500,
              f"slowest {max(x.ms for x in t)} ms")
        time.sleep(20)
        web("link", "up")
        took = until(60, lambda: "ad" in dig("www.good.test", wait=2).flags, every=0.2)
        check("internet is back: outside names work again within 15 s", took is not None and took < 15, f"{took} s")
    web("link", "drop")
    time.sleep(6)
    dig("www.good.test", wait=15)
    web("link", "up")
    took = until(60, lambda: "ad" in dig("www.good.test", wait=2).flags, every=0.2)
    check("internet drops while running and comes back", took is not None and took < 15, f"{took} s")


def t_clock(a):
    """Wrong clock (a box without a battery starts in the past)"""
    tag = "bindlab-clock"
    docker("build", "-q", "-t", tag, "-", input=f"FROM {a.image}\nRUN apk add --no-cache -q libfaketime && echo '+0' > /clock\n"
           "ENV LD_PRELOAD=/usr/lib/faketime/libfaketimeMT.so.1 FAKETIME_TIMESTAMP_FILE=/clock FAKETIME_NO_CACHE=1 "
           "FAKETIME_DONT_FAKE_MONOTONIC=1\n", timeout=600)

    def clock(shift):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "clock").write_text(shift + "\n")
            docker("cp", f"{d}/clock", f"{BIND}:/clock")

    for shift, text in (("-2500d", "7 years behind"), ("-20600d", "in 1970"), ("+2000d", "5 years ahead")):
        # As on a real box: it ran with the right clock before and has stored the root keys
        bind_up(tag, start=False)
        clock("+0")
        docker("start", BIND)
        check(f"clock {text}: works before", works(60) is not None)
        docker("stop", "-t", "20", BIND)
        clock(shift)
        docker("start", BIND)
        took = until(30, answers)
        check(f"clock {text}: the box's own names answer", took is not None, f"{took} s")
        g = dig("www.plain.test")
        info(f"clock {text}: unsigned name {g}; signed name {dig('www.good.test')}")
        check(f"clock {text}: the DAPPMANAGER can write names", all(r.returncode == 0 for _, _, r in package_update("clk", "172.33.0.9")))
        time.sleep(3)
        clock("+0")
        took = works(40)
        check(f"clock {text}, then set right: everything works within 40 s, without a restart", took is not None, f"{took} s")
        check(f"clock {text}, then set right: the DAPPMANAGER's names are still there", dig("clk.my.ava.do").data == ["172.33.0.9"])
        docker("restart", "-t", "20", BIND)
        check(f"clock {text}, set right, restart: works", works(60) is not None)


DAMAGE = {  # what a power cut can leave in the volume -> shell in /etc/bind
    "named.conf is empty": ": > named.conf",
    "the zone files are empty": "for f in *.hosts; do : > $f; done",
    "the zone files are gone": "rm -f *.hosts",
    "a zone journal is empty": ": > my.ava.do.hosts.jnl",
    "a zone journal is garbage": "head -c 5000 /dev/urandom > my.ava.do.hosts.jnl",
    "a zone journal is cut off": "for f in *.hosts.jnl; do dd if=$f of=x bs=1 count=700 2>/dev/null; mv x $f; done",
    "the key file is empty": ": > managed-keys/managed-keys.bind",
    "the key file is zeros": "dd if=/dev/zero of=managed-keys/managed-keys.bind bs=700 count=1",
    "the key file is garbage": "head -c 900 /dev/urandom > managed-keys/managed-keys.bind",
    "the key file is cut off": "dd if=managed-keys/managed-keys.bind of=x bs=1 count=450 2>/dev/null; mv x managed-keys/managed-keys.bind",
    "the key journal is empty": ": > managed-keys/managed-keys.bind.jnl",
    "the key journal is zeros": "dd if=/dev/zero of=managed-keys/managed-keys.bind.jnl bs=1336 count=1",
    "the key journal is garbage": "head -c 1336 /dev/urandom > managed-keys/managed-keys.bind.jnl",
    "the key journal is cut off": "dd if=managed-keys/managed-keys.bind.jnl of=x bs=1 count=800 2>/dev/null; mv x managed-keys/managed-keys.bind.jnl",
    "key file and journal are empty": "for f in managed-keys/*; do : > $f; done",
    "key file and journal are zeros": "for f in managed-keys/*; do dd if=/dev/zero of=$f bs=900 count=1; done",
    "the key folder is gone": "rm -rf managed-keys",
    "the key folder is a file": "rm -rf managed-keys; : > managed-keys",
    "rndc.key is empty": ": > rndc.key",
    "rndc.key is gone": "rm -f rndc.key",
    "an old bind.keys with only the 2017 key": "rm -f bind.keys; cp /config/lab-old.keys bind.keys",
    "bind.keys is garbage": "rm -f bind.keys; head -c 900 /dev/urandom > bind.keys",
    "everything is gone": "rm -rf /etc/bind/* /etc/bind/.[!.]*",
}


def t_damage(a):
    """Files after a power cut"""
    for text, script in DAMAGE.items():
        bind_up(a.image)
        works()
        package_update("care", "172.33.0.4")
        # SIGHUP writes the key file out, so both the file and a journal exist
        docker("exec", BIND, "sh", "-c", "kill -HUP $(pidof named); sleep 1", ok=False)
        docker("kill", BIND)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "k").write_text(web("keys", "A"))
            docker("cp", f"{d}/k", f"{BIND}:/config/lab-old.keys")
        docker("run", "--rm", "--volumes-from", BIND, "--entrypoint", "sh", a.image, "-c", f"cd /etc/bind; {script}", ok=False)
        docker("start", BIND)
        took = works(30)
        wrote = took is not None and all(r.returncode == 0 for _, _, r in package_update("care", "172.33.0.6"))
        why = "" if took is not None else "; ".join(l.split("named.conf")[0][-150:] for l in logs().split("\n") if re.search(r"error|fail|FATAL|unable", l))[-400:]
        check(f"{text}: starts and works", wrote, f"{took} s {why}".strip())

    bind_up(a.image, env=False)
    check("the EXTRA_OPTS setting is missing: starts and works", works(15) is not None)

    for i in range(12):  # the plug is pulled while names and keys are written
        bind_up(a.image, fresh=i == 0, opts="-T mkeytimers=1/1/10")
        for n in range(1 + i % 4):
            nsupdate(f"zone my.ava.do.\nupdate add cut{n}.my.ava.do 60 A 172.33.0.{n + 10}")
        docker("kill", BIND)
        docker("start", BIND)
        if works(30) is None:
            check(f"power cut number {i + 1}: starts and works", False, logs()[-400:])
            break
    else:
        check("12 power cuts while names and keys are written: starts and works every time", True)

    docker("rm", "-f", "-v", BIND, ok=False)
    docker("volume", "rm", "-f", VOL, ok=False)
    docker("volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs", "--opt", "o=size=256k", VOL)
    bind_up(a.image, fresh=False)
    works()
    docker("exec", BIND, "sh", "-c", "cat /dev/zero > /etc/bind/filler", ok=False)
    docker("kill", BIND)
    docker("start", BIND)
    took = until(30, answers)
    check("the disk is full: the box's own names still answer after a start", took is not None, f"{took} s")
    info(f"the disk is full: outside names {dig('www.good.test')}")
    docker("exec", BIND, "rm", "-f", "/etc/bind/filler", ok=False)
    docker("restart", "-t", "20", BIND)
    check("there is space again, restart: works", works(30) is not None)


def t_crash(a):
    """Crashes and stopping"""
    kill = lambda: docker("exec", BIND, "sh", "-c", "kill -SEGV $(pidof named)", ok=False)
    bind_up(a.image)
    works()
    package_update("care", "172.33.0.4")
    kill()
    time.sleep(0.5)
    took = until(40, answers)
    check("named crashes: back within 10 s", took is not None and took < 10, f"{took} s")
    check("and the packages' names are still there", dig("care.my.ava.do").data == ["172.33.0.4"])
    for _ in range(40):  # crashes again right after every start
        kill()
        time.sleep(0.25)
    took = until(90, answers)
    check("named crashes 10 s long right after every start: back by itself", took is not None, f"{took} s")
    check("and works", works(20) is not None)

    def stop(text):
        start = time.time()
        docker("stop", "-t", "30", BIND)
        took = round(time.time() - start, 1)
        code = docker("inspect", "-f", "{{.State.ExitCode}}", BIND).stdout.strip()
        check(f"stops within 4 s {text}", took <= 4 and code == "0", f"{took} s, exit {code}")

    bind_up(a.image)
    works()
    stop("when idle")
    docker("start", BIND)
    until(30, answers)
    stop("as soon as it answers")
    bind_up(a.image)
    works()
    web("link", "drop")
    pool = concurrent.futures.ThreadPoolExecutor(60)
    jobs = [pool.submit(dig, f"s{i}.good.test", wait=5) for i in range(50)]
    time.sleep(2)
    stop("with 50 questions waiting for a dead internet")
    [j.result() for j in jobs]
    web("link", "up")


def perf(seconds, kind, clients=50, rate=None, threads=2):
    """dnsperf from the app container -> its summary"""
    gen = {"local": "for n in my.ava.do ipfs.my.ava.do my.avado wamp.my.ava.do vitalik.eth; do echo $n A; done",
           "cached": "for n in www.good.test www.plain.test www.rsa.test www.nsec3.test; do echo $n A; done",
           "random": "python3 -c \"import random;[print('%x.flood.test A'%random.getrandbits(60)) for _ in range(400000)]\"",
           "randomsec": "python3 -c \"import random;[print('%x.floodsec.test A'%random.getrandbits(60)) for _ in range(400000)]\"",
           "dead": "python3 -c \"import random;[print('%x.dead.test A'%random.getrandbits(60)) for _ in range(400000)]\""}[kind]
    r = docker("exec", APP, "sh", "-c", f"{gen} > /tmp/{kind}; dnsperf -s 172.33.1.2 -d /tmp/{kind} -l {seconds} -c {clients} -T {threads} -q 400"
               f" {f'-Q {rate}' if rate else ''} 2>&1", ok=False, timeout=seconds + 120).stdout
    g = lambda rx: float((re.search(rx, r) or [0, 0])[1])
    return dict(qps=int(g(r"Queries per second:\s+([\d.]+)")), lost=g(r"Queries lost:\s+\d+ \(([\d.]+)%"),
                ms=round(g(r"Average Latency \(s\):\s+([\d.]+)") * 1000, 2), codes=(re.search(r"Response codes:\s+(.*)", r) or [0, "?"])[1])


def t_flood(a):
    """Floods of questions"""
    bind_up(a.image)
    works()
    info(f"memory after the start: {named_rss()} MB")
    for kind, text in (("local", "the box's own names"), ("cached", "known outside names"),
                       ("random", "new outside names"), ("randomsec", "signed names that do not exist"),
                       ("dead", "names whose server is dead")):
        worst, stop = [0], threading.Event()

        def watch():
            while not stop.is_set():
                g = dig("my.ava.do", "A", "+tcp", wait=5)
                worst[0] = max(worst[0], g.ms if g.data else 9999)
                time.sleep(0.2)

        t = threading.Thread(target=watch)
        t.start()
        p = perf(20, kind)
        stop.set()
        t.join()
        check(f"flood of {text}: another container still gets my.ava.do within 1 s", worst[0] < 1000,
              f"slowest {worst[0]} ms; {p['qps']}/s, {p['lost']}% lost, {p['ms']} ms, {p['codes']}, named {named_rss()} MB")
    took = works(20)
    check("after the floods everything works", took is not None, f"{took} s")
    check("named did not crash", "exited: BIND_named" not in logs())


def t_soak(a):
    """Steady questions for a long time, while names change and the internet drops now and then"""
    bind_up(a.image)
    works()
    end, minute, memory, odd = time.time() + a.soak * 60, 0, [], []
    while time.time() < end:
        minute += 1
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(perf, 50, kind, 5, rate, 1) for kind, rate in (("local", 40), ("cached", 40), ("random", 20))]
            for i in range(8):
                if any(r.returncode for _, _, r in package_update(f"soak{i}", f"172.33.0.{minute % 200 + 10}")):
                    odd.append(f"minute {minute}: a name was not written")
                time.sleep(3)
            for job in jobs:
                r = job.result()
                if r["lost"] or "SERVFAIL" in r["codes"]:
                    odd.append(f"minute {minute}: {r}")
        if minute % 10 == 0:  # 5 s without internet: the box's own names go on
            web("link", "drop")
            g = dig("my.ava.do", wait=2)
            time.sleep(5)
            web("link", "up")
            if not g.data or works(15) is None:
                odd.append(f"minute {minute}: trouble with the internet away")
        memory.append(named_memory())
        if minute % 5 == 1:
            info(f"minute {minute}: named {memory[-1][0]} MB ({memory[-1][1]} in huge pages), threads {docker('exec', BIND, 'sh', '-c', 'ls /proc/$(pidof named)/task | wc -l').stdout.strip()}")
    for line in odd[:20]:
        info(line)
    check(f"{minute} minutes of steady questions: no error, nothing lost", not odd, f"{len(odd)} odd minutes")
    total, rest = [m for m, _ in memory], [m - huge for m, huge in memory]
    check("named uses less than 100 MB", max(total) < 100, f"MB per minute: {total}")
    check("apart from huge pages its memory stays flat", max(rest[len(rest) // 2:]) < 1.5 * rest[0] + 20, f"MB per minute: {rest}")
    log = logs()
    check("named never stopped", log.count("success: BIND_named") == 1 and "exited: BIND_named" not in log)
    bad = [l for l in log.split("\n") if re.search(r"assert|crash|out of memory|critical|error", l, re.I)]
    check("no error in the log", not bad, "; ".join(bad[:5]))


def t_update(a):
    """Update from the released version, and back"""
    if not a.released:
        return info("skipped: no --from image")
    bind_up(a.released)
    works()
    package_update("care", "172.33.0.4")
    for image, text in ((a.image, "update to the new version"), (a.released, "back to the released version"),
                        (a.image, "and the new version again")):
        gap, stop = [], threading.Event()

        def ask():
            while not stop.is_set():
                g = dig("my.ava.do", wait=1)
                gap.append((time.time(), bool(g.data)))

        t = threading.Thread(target=ask)
        t.start()
        time.sleep(1)
        docker("stop", "-t", "180", BIND)
        bind_up(image, fresh=False)
        took = works(30)
        time.sleep(1)
        stop.set()
        t.join()
        bad = [x for x, ok in gap if not ok]
        check(f"{text}: works", took is not None, f"my.ava.do away for {round(bad[-1] - bad[0] + 1, 1) if bad else 0} s")
    # Volumes as older releases left them: bind.keys was a real file (2017 key
    # only, in a syntax that is gone), no rndc.key, or a link that leads nowhere
    web("root", "new")
    for text, script in (("2019 (a real bind.keys, no rndc.key)",
                          "sed 's/trust-anchors/managed-keys/' /config/lab-old.keys > bind.keys; rm -f rndc.key"),
                         ("2021 (a real bind.keys in today's syntax)", "cp /config/lab-old.keys bind.keys"),
                         ("2022 (a link to a file the new image lacks)", "ln -s ../../usr/share/dnssec-root/gone.keys bind.keys")):
        bind_up(a.released, start=False)
        with tempfile.TemporaryDirectory() as d:
            Path(d, "k").write_text(web("keys", "A"))
            docker("cp", f"{d}/k", f"{BIND}:/config/lab-old.keys")
        docker("commit", BIND, "bindlab-vol")
        docker("run", "--rm", "--volumes-from", BIND, "--entrypoint", "sh", "bindlab-vol", "-c",
               f"cd /etc/bind; rm -rf managed-keys bind.keys; {script}; ls")
        bind_up(a.image, fresh=False)
        check(f"a volume made in {text}: works", works(30) is not None)


def t_online(a):
    """The real internet, with the image's own root keys"""
    docker("rm", "-f", "-v", BIND, ok=False)
    docker("volume", "rm", "-f", VOL, ok=False)
    docker("exec", POD, "ip", "route", "replace", "default", "via", "172.33.0.1")
    try:
        bind_create(a.image, keys=None)
        docker("start", BIND)
        until(30, answers)
        took = until(90, lambda: "ad" in dig("isc.org", wait=3).flags, every=0.5)
        check("a signed name resolves and is checked", took is not None, f"{took} s after the start")
        tags = lambda: set(re.findall(r"key id = (\d+)", docker(
            "exec", BIND, "sh", "-c", "kill -HUP $(pidof named); cat /etc/bind/managed-keys/*.bind", ok=False).stdout))
        check("both real root keys are stored, 20326 (2017) and 38696 (2024)",
              until(30, lambda: {"20326", "38696"} <= tags(), every=1) is not None, sorted(tags()))
        check("dnssec-failed.org is refused", dig("dnssec-failed.org").status == "SERVFAIL")
        for name in ("rpc.ava.do", "bo.ava.do", "github.com", "registry-1.docker.io", "deb.debian.org", "pool.ntp.org",
                     "beaconcha.in", "ipfs.io", "relay.flashbots.net", "mainnet.infura.io", "cloudflare-eth.com"):
            g = dig(name)
            check(f"{name}", g.status == "NOERROR" and g.data, f"{g.ms} ms")
        check("an IPv6 answer reaches the client", dig("cloudflare.com", "AAAA").data)
    finally:
        docker("exec", POD, "ip", "route", "replace", "default", "via", "172.33.9.1")


GROUPS = dict(names=t_names, outside=t_outside, updates=t_updates, rootkeys=t_rootkeys, trouble=t_trouble,
              clock=t_clock, damage=t_damage, crash=t_crash, flood=t_flood, update=t_update, soak=t_soak, online=t_online)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--image")
    p.add_argument("--from", dest="released")
    p.add_argument("--only", default="")
    p.add_argument("--online", action="store_true")
    p.add_argument("--soak", type=int, default=0)
    p.add_argument("--keep", action="store_true")
    a = p.parse_args()
    if not a.image:
        a.image = "bindlab-image"
        docker("build", "-q", "-t", a.image, HERE.parent.parent / "build", timeout=900)
    only = [x for x in a.only.split(",") if x]
    print(f"Image {a.image}: {docker('run', '--rm', '--entrypoint', 'named', a.image, '-v').stdout.strip()}")
    lab_up()
    try:
        for name, fn in GROUPS.items():
            if (only and name not in only) or (name == "online" and not (a.online or only)) or (name == "soak" and not a.soak):
                continue
            print(f"\n{fn.__doc__} ({name})", flush=True)
            start = time.time()
            try:
                fn(a)
            except Exception as e:
                check(f"{name}: the test itself ran to the end", False, str(e)[-600:])
            info(f"{name} took {int(time.time() - start)} s")
    finally:
        if not a.keep:
            lab_down()
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed" + "".join(f"\n  - {n}" for n in failed))
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
