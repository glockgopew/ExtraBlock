"""Tests for the DNS dead cache, the post-output dead re-check, cache TTL spreading, the
extracted top-list cache, DoH rate limiting/diagnostics and log rotation.
Run with: python -m unittest test_speedups.py"""

from __future__ import annotations

import gzip
import io
import json
import os
import random
import socket
import struct
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import combine_blocklists as cb


class TtlSpreadTests(unittest.TestCase):
    def test_factor_is_stable_and_never_above_ttl(self) -> None:
        for d in ("a.com", "b.org", "x.y.z.net", "example.com"):
            f = cb._cache_ttl_factor(d)
            self.assertEqual(f, cb._cache_ttl_factor(d))
            self.assertGreaterEqual(f, 1.0 - cb.DNS_CACHE_TTL_SPREAD)
            self.assertLessEqual(f, 1.0)

    def test_same_day_entries_expire_on_different_days(self) -> None:
        now = time.time()
        ttl = 14 * 86400.0
        ts = int(now - 1 * 86400)
        raw = {f"d{i}.example.com": ts for i in range(20000)}
        days_left = sorted(
            int((ttl * cb._cache_ttl_factor(d) - (now - ts)) // 86400) for d in raw
        )
        # Spread over days 6..13 instead of all expiring on day 13.
        self.assertLessEqual(days_left[0], 6)
        self.assertGreaterEqual(days_left[-1], 12)
        self.assertLessEqual(days_left[-1], 13)
        self.assertLess(max(days_left.count(d) for d in set(days_left)), len(raw) // 4)

    def test_fresh_entries_respect_bounds(self) -> None:
        now = time.time()
        ttl = 10 * 86400.0
        young = {"young.com": int(now - ttl * 0.4)}
        old = {"old.com": int(now - ttl * 1.01)}
        self.assertEqual(cb._fresh_cache_entries(young, ttl, now), young)
        self.assertEqual(cb._fresh_cache_entries(old, ttl, now), {})
        self.assertEqual(cb._fresh_cache_entries({"bad": True, 3: 4}, ttl, now), {})

    def test_future_timestamps_are_ignored(self) -> None:
        now = time.time()
        ttl = 10 * 86400.0
        skew_ok = {"a.com": int(now + 60)}
        far_future = {"b.com": int(now + 365 * 86400)}
        self.assertEqual(cb._fresh_cache_entries(skew_ok, ttl, now), skew_ok)
        self.assertEqual(cb._fresh_cache_entries(far_future, ttl, now), {})


class DnsCacheDeadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "dns_cache.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_old_format_file_loads(self) -> None:
        now = int(time.time())
        self.path.write_text(json.dumps({"version": 1, "alive": {"a.com": now}}))
        c = cb.DnsCache(self.path, 7, dead_ttl_days=2)
        self.assertEqual(len(c), 1)
        self.assertEqual(c.dead_count, 0)

    def test_corrupt_file_warns_and_starts_empty(self) -> None:
        self.path.write_text("{not json")
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
                self.assertLogs("blocklist_combiner", level="WARNING"):
            c = cb.DnsCache(self.path, 7, dead_ttl_days=2)
        self.assertEqual(len(c), 0)
        self.assertIn("DNS cache", err.getvalue())

    def test_dead_roundtrip_and_split(self) -> None:
        c = cb.DnsCache(self.path, 7, dead_ttl_days=2)
        c.mark_alive(["a.com"])
        c.mark_dead(["gone.com", "gone2.com"])
        c.save(force=True)
        data = json.loads(self.path.read_text())
        self.assertIn("gone.com", data["dead"])
        c2 = cb.DnsCache(self.path, 7, dead_ttl_days=2)
        dead, rest = c2.split_dead(["a.com", "gone.com", "new.com", "gone2.com"])
        self.assertEqual(dead, ["gone.com", "gone2.com"])
        self.assertEqual(rest, ["a.com", "new.com"])

    def test_marks_override_each_other(self) -> None:
        c = cb.DnsCache(self.path, 7, dead_ttl_days=2)
        c.mark_dead(["x.com"])
        c.mark_alive(["x.com"])
        self.assertEqual(c.split_dead(["x.com"])[0], [])
        self.assertEqual(c.split(["x.com"])[0], ["x.com"])
        c.mark_dead(["x.com"])
        self.assertEqual(c.split(["x.com"])[0], [])

    def test_dead_cache_off_keeps_old_behaviour(self) -> None:
        c = cb.DnsCache(self.path, 7)
        c.mark_dead(["x.com"])
        self.assertEqual(c.split_dead(["x.com"]), ([], ["x.com"]))
        c.mark_alive(["a.com"])
        c.save(force=True)
        self.assertEqual(set(json.loads(self.path.read_text())), {"version", "alive"})

    def test_failed_write_is_retried_by_the_next_save(self) -> None:
        c = cb.DnsCache(self.path, 7, dead_ttl_days=7)
        locked = PermissionError(13, "The process cannot access the file")
        with mock.patch.object(cb, "_atomic_replace", side_effect=locked), \
                self.assertLogs("blocklist_combiner", level="WARNING"):
            c.mark_alive(["a.com"])
            c.mark_dead(["gone.com"])
            c.save(force=True)
        self.assertFalse(self.path.exists())
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])
        # Nothing new was marked, but the failed write still has to happen.
        c.save(force=True)
        data = json.loads(self.path.read_text())
        self.assertIn("a.com", data["alive"])
        self.assertIn("gone.com", data["dead"])


class ResolverGroupTests(unittest.TestCase):
    def test_same_provider_ips_share_a_group(self) -> None:
        g = cb._resolver_group
        self.assertEqual(g("1.1.1.1"), g("1.0.0.1"))
        self.assertEqual(g("9.9.9.10"), g("149.112.112.10"))
        self.assertEqual(g("45.90.28.155"), g("45.90.30.121"))
        self.assertEqual(g("209.244.0.3"), g("209.244.0.4"))
        self.assertNotEqual(g("1.1.1.1"), g("8.8.8.8"))
        self.assertNotEqual(g("127.0.0.1"), g("127.1.0.1"))

    def test_ipv6_addresses_join_their_provider(self) -> None:
        g = cb._resolver_group
        self.assertEqual(g("2606:4700:4700::1112"), "cloudflare")
        self.assertEqual(g("2606:4700:4700:0:0:0:0:1111"), "cloudflare")
        self.assertEqual(g("2620:fe::fe"), "quad9")
        self.assertEqual(g("149.112.112.9"), "quad9")
        self.assertEqual(g("2a10:50c0::ad1:ff"), "adguard")

    def test_user_config_has_enough_providers(self) -> None:
        resolvers = [
            "1.1.1.1", "8.8.8.8", "9.9.9.10", "94.140.14.140", "1.0.0.1", "8.8.4.4",
            "149.112.112.10", "94.140.14.141", "45.90.28.155", "45.90.28.121", "45.90.30.121",
            "45.90.30.155", "77.88.8.8", "77.88.8.1", "84.200.69.80", "84.200.70.40",
            "209.244.0.3", "209.244.0.4", "74.82.42.42", "64.6.64.6", "64.6.65.6",
        ]
        self.assertEqual(len({cb._resolver_group(r) for r in resolvers}), 10)

    def test_host_names_group_by_their_address(self) -> None:
        table = {"dns.google": "8.8.8.8", "one.one.one.one": "1.1.1.1"}

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host not in table:
                raise socket.gaierror(-2, "Name or service not known")
            return [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", (table[host], port))]

        cb._resolver_host_address.cache_clear()
        self.addCleanup(cb._resolver_host_address.cache_clear)
        with mock.patch.object(cb.socket, "getaddrinfo", side_effect=fake_getaddrinfo):
            self.assertEqual(cb._resolver_group("dns.google"), cb._resolver_group("8.8.8.8"))
            self.assertEqual(cb._resolver_group("One.One.One.One"), "cloudflare")
            self.assertEqual(cb._resolver_group("no-such-host.invalid"), "no-such-host.invalid")
            resolvers = ["dns.google", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
            self.assertEqual(len({cb._resolver_group(r) for r in resolvers}), 3)


def _make_response(query: bytes, rcode: int, answers: int) -> bytes:
    tx_id = query[:2]
    flags = 0x8000 | 0x0080 | rcode
    qd_end = 12
    while query[qd_end] != 0:
        qd_end += query[qd_end] + 1
    question = query[12:qd_end + 5]
    header = tx_id + struct.pack("!HHHHH", flags, 1, answers, 0, 0)
    answer = b""
    for _ in range(answers):
        answer += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"
    return header + question + answer


def _qname(query: bytes) -> str:
    labels = []
    i = 12
    while query[i] != 0:
        n = query[i]
        labels.append(query[i + 1:i + 1 + n].decode())
        i += n + 1
    return ".".join(labels)


class FakeResolver:
    """UDP DNS server. google.com and names starting 'alive' resolve; names starting
    'servfail' get SERVFAIL; everything else is NXDOMAIN. drop_rate drops that share of
    queries at random; mute drops them all."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        alive_names: set[str] | None = None,
        mute: bool = False,
        drop_rate: float = 0.0,
        seed: int = 0,
    ):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.1)
        self.alive_names = alive_names or set()
        self.mute = mute
        self.drop_rate = drop_rate
        self.rng = random.Random(seed)
        self.queries: list[tuple[float, str]] = []
        self._stop = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(512)
            except (socket.timeout, OSError):
                continue
            name = _qname(data)
            self.queries.append((time.monotonic(), name))
            if self.mute or (self.drop_rate and self.rng.random() < self.drop_rate):
                continue
            if name == "google.com" or name.startswith("alive") or name in self.alive_names:
                resp = _make_response(data, 0, 1)
            elif name.startswith("servfail"):
                resp = _make_response(data, 2, 0)
            else:
                resp = _make_response(data, 3, 0)
            self.sock.sendto(resp, addr)

    def close(self) -> None:
        self._stop = True
        self.thread.join()
        self.sock.close()


def _free_port(host: str = "127.0.0.1") -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


# Different /16 networks, so each fake resolver counts as a different provider.
LOOPBACK_PROVIDERS = ["127.0.0.1", "127.1.0.1", "127.2.0.1", "127.3.0.1"]


def _loopback_available(hosts: list[str]) -> bool:
    for h in hosts:
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.bind((h, 0))
            probe.close()
        except OSError:
            return False
    return True


class DeadRecheckTests(unittest.TestCase):
    hosts = LOOPBACK_PROVIDERS

    def setUp(self) -> None:
        if not _loopback_available(self.hosts + ["127.0.0.2", "127.0.0.3"]):
            self.skipTest("extra loopback addresses are not bindable on this system")
        self.port = _free_port()
        self.servers: list[FakeResolver] = []

    def tearDown(self) -> None:
        for s in self.servers:
            s.close()

    def _start(self, hosts: list[str] | None = None, **per_host) -> list[FakeResolver]:
        for h in hosts or self.hosts:
            self.servers.append(FakeResolver(h, self.port, **per_host.get(h, {})))
        return self.servers

    def _confirm(self, domains, *, hosts=None, rate=400.0, timeout=0.3, results=None):
        return cb.confirm_dead_domains(
            domains,
            resolvers=hosts or self.hosts,
            dns_port=self.port,
            timeout=timeout,
            required_resolvers=3,
            max_queries_per_sec=rate,
            results=results,
        )

    def test_needs_three_providers_and_detects_alive(self) -> None:
        servers = self._start(
            **{"127.1.0.1": {"alive_names": {"flaky.test"}}, "127.3.0.1": {"mute": True}}
        )
        dead, alive, unconfirmed = self._confirm(["gone1.test", "gone2.test", "flaky.test", "alive.test"])
        self.assertEqual(dead, ["gone1.test", "gone2.test"])
        self.assertIn("alive.test", alive)
        self.assertNotIn("flaky.test", dead)
        for name in ("gone1.test", "gone2.test"):
            answered = {
                h for h, s in zip(self.hosts, servers)
                if not s.mute and any(q == name for _t, q in s.queries)
            }
            self.assertGreaterEqual(len(answered), 3)
        for s in servers:
            self.assertTrue(any(q == "google.com" for _t, q in s.queries))
        self.assertEqual(unconfirmed, [d for d in ["flaky.test"] if d not in alive])

    def test_same_provider_votes_do_not_count(self) -> None:
        hosts = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "127.1.0.1"]
        self._start(hosts)
        results: dict = {}
        dead, alive, unconfirmed = self._confirm(["gone1.test"], hosts=hosts, results=results)
        self.assertEqual(dead, [])
        self.assertEqual(unconfirmed, ["gone1.test"])
        self.assertIn("provider", results["skipped"])

    def test_servfail_domains_do_not_knock_out_resolvers(self) -> None:
        self._start()
        domains = ["servfail1.test", "servfail2.test"] + [f"gone{i}.test" for i in range(60)]
        random.Random(1).shuffle(domains)
        dead, _alive, unconfirmed = self._confirm(domains)
        self.assertEqual(len(dead), 60)
        self.assertEqual(sorted(unconfirmed), ["servfail1.test", "servfail2.test"])

    def test_packet_loss_does_not_stop_the_pass(self) -> None:
        self._start(**{h: {"drop_rate": 0.05, "seed": i} for i, h in enumerate(self.hosts)})
        domains = [f"gone{i}.test" for i in range(120)]
        dead, _alive, _unconfirmed = self._confirm(domains, rate=800.0, timeout=0.2)
        self.assertGreaterEqual(len(dead), 110)

    def test_outage_mid_run_is_reported(self) -> None:
        servers = self._start()
        domains = [f"gone{i}.test" for i in range(30)]
        results: dict = {}

        def mute_two_after_start():
            time.sleep(0.25)
            servers[2].mute = True
            servers[3].mute = True

        threading.Thread(target=mute_two_after_start, daemon=True).start()
        dead, _alive, unconfirmed = self._confirm(domains, rate=40.0, timeout=0.2, results=results)
        self.assertGreater(len(dead), 0)
        self.assertGreater(len(unconfirmed), 0)
        self.assertGreater(results["starved"], 0)

    def test_too_few_responding_providers_caches_nothing(self) -> None:
        self._start(**{"127.2.0.1": {"mute": True}, "127.3.0.1": {"mute": True}})
        results: dict = {}
        dead, _alive, unconfirmed = self._confirm(["gone1.test", "gone2.test"], results=results)
        self.assertEqual(dead, [])
        self.assertEqual(unconfirmed, ["gone1.test", "gone2.test"])
        self.assertIn("answered google.com", results["skipped"])

    def test_rate_limit_applies_to_all_queries(self) -> None:
        servers = self._start()
        rate = 40.0
        cb.confirm_dead_domains(
            [f"gone{i}.test" for i in range(12)],
            resolvers=self.hosts,
            dns_port=self.port,
            timeout=0.3,
            required_resolvers=3,
            max_queries_per_sec=rate,
            concurrency=64,
        )
        stamps = sorted(t for s in servers for t, _q in s.queries)
        n = len(stamps)
        self.assertGreaterEqual(n, 12 * 3 + 4)
        self.assertGreaterEqual(stamps[-1] - stamps[0], (n - 1) / rate - 0.05)

    def test_checkpoints_hand_over_every_verdict(self) -> None:
        self._start()
        batches: list[tuple[list[str], list[str]]] = []
        domains = [f"gone{i}.test" for i in range(8)] + ["alive1.test", "alive2.test"]
        dead, alive, _unconfirmed = cb.confirm_dead_domains(
            domains,
            resolvers=self.hosts,
            dns_port=self.port,
            timeout=0.3,
            required_resolvers=3,
            max_queries_per_sec=400.0,
            on_checkpoint=lambda d, a: batches.append((list(d), list(a))),
            checkpoint_seconds=0.0,
        )
        self.assertEqual(len(dead), 8)
        self.assertGreater(len(batches), 1)
        self.assertEqual(sorted(d for b in batches for d in b[0]), sorted(dead))
        self.assertEqual(sorted(a for b in batches for a in b[1]), sorted(alive))

    def test_failing_checkpoint_does_not_stop_the_pass(self) -> None:
        self._start()

        def disk_full(_dead, _alive):
            raise OSError(28, "No space left on device")

        with self.assertLogs("blocklist_combiner", level="ERROR"):
            dead, _alive, _unconfirmed = cb.confirm_dead_domains(
                [f"gone{i}.test" for i in range(5)],
                resolvers=self.hosts,
                dns_port=self.port,
                timeout=0.3,
                required_resolvers=3,
                max_queries_per_sec=400.0,
                on_checkpoint=disk_full,
                checkpoint_seconds=0.0,
            )
        self.assertEqual(len(dead), 5)


class UdpProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        if not _loopback_available(LOOPBACK_PROVIDERS):
            self.skipTest("extra loopback addresses are not bindable on this system")
        self.port = _free_port()
        self.servers: list[FakeResolver] = []

    def tearDown(self) -> None:
        for s in self.servers:
            s.close()

    def test_returns_as_soon_as_one_answers(self) -> None:
        self.servers = [
            FakeResolver(h, self.port, mute=(i != 2), alive_names={"cloudflare.com"})
            for i, h in enumerate(LOOPBACK_PROVIDERS)
        ]
        t0 = time.monotonic()
        ok, summary, _f = cb._probe_udp_resolvers(LOOPBACK_PROVIDERS, timeout=1.0, port=self.port)
        self.assertTrue(ok)
        self.assertIn("127.2.0.1", summary)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_all_silent_reports_timeouts(self) -> None:
        self.servers = [FakeResolver(h, self.port, mute=True) for h in LOOPBACK_PROVIDERS]
        ok, summary, failures = cb._probe_udp_resolvers(LOOPBACK_PROVIDERS, timeout=0.2, port=self.port)
        self.assertFalse(ok)
        self.assertEqual(failures["timeout"], 4)
        self.assertIn("0/4 resolvers answered", summary)


class ProbeRobustnessTests(unittest.TestCase):
    """The probe that picks UDP or DoH must report failures, never crash the run."""

    def test_socket_error_is_a_failed_probe(self) -> None:
        no_ipv6 = OSError(97, "Address family not supported by protocol")
        with mock.patch.object(cb.socket, "socket", side_effect=no_ipv6):
            ok, summary, failures = cb._probe_udp_resolvers(["127.0.0.1", "127.0.0.2"], timeout=0.2, port=53)
        self.assertFalse(ok)
        self.assertEqual(failures["socket error (OSError)"], 2)
        self.assertIn("0/2 resolvers answered", summary)

    def test_broken_probe_does_not_stop_the_others(self) -> None:
        def fake_probe(server, timeout, port):
            if server == "broken":
                raise UnicodeError("label too long")
            time.sleep(0.05)
            return server == "good", "timeout"

        with mock.patch.object(cb, "_probe_udp_dns_detail", side_effect=fake_probe):
            ok, summary, _f = cb._probe_udp_resolvers(["broken", "good"], timeout=0.2, port=53)
            self.assertTrue(ok)
            self.assertIn("good", summary)
            ok, _summary, failures = cb._probe_udp_resolvers(["broken", "silent"], timeout=0.2, port=53)
        self.assertFalse(ok)
        self.assertEqual(failures, {"UnicodeError": 1, "timeout": 1})

    def test_twenty_resolvers_probe_in_one_wave(self) -> None:
        def slow_timeout(server, timeout, port):
            time.sleep(0.3)
            return False, "timeout"

        servers = [f"192.0.2.{i}" for i in range(1, 21)]
        with mock.patch.object(cb, "_probe_udp_dns_detail", side_effect=slow_timeout):
            t0 = time.monotonic()
            ok, _summary, failures = cb._probe_udp_resolvers(servers, timeout=0.3, port=53)
            elapsed = time.monotonic() - t0
        self.assertFalse(ok)
        self.assertEqual(failures["timeout"], 20)
        self.assertLess(elapsed, 0.55)  # two waves of 16 would take 0.6 s


class RecheckWrapperTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cache = cb.DnsCache(Path(self.tmp.name) / "dns_cache.json", 7, dead_ttl_days=2)
        self.logger = cb.logging.getLogger("blocklist_combiner.test")
        self.resolvers = ["1.1.1.1", "8.8.8.8", "9.9.9.10", "94.140.14.140"]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, fake):
        with mock.patch.object(cb, "confirm_dead_domains", side_effect=fake), \
                mock.patch("sys.stdout", new_callable=io.StringIO), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            cb._recheck_dead_and_cache(
                ["a.test", "b.test", "c.test"], self.cache, logger=self.logger,
                resolvers=self.resolvers, dns_port=53, timeout=1.0, required_resolvers=3,
                max_queries_per_sec=60, concurrency=60,
            )
        return err.getvalue()

    def test_ctrl_c_keeps_partial_results_and_returns_normally(self) -> None:
        def fake(domains, **kw):
            kw["results"]["dead"].add("a.test")
            kw["results"]["alive"].add("b.test")
            raise KeyboardInterrupt

        err = self._run(fake)
        self.assertIn("interrupted", err)
        self.assertEqual(self.cache.split_dead(["a.test", "c.test"])[0], ["a.test"])
        self.assertEqual(self.cache.split(["b.test"])[0], ["b.test"])

    def test_too_few_providers_is_reported_on_console(self) -> None:
        self.resolvers = ["1.1.1.1", "1.0.0.1", "8.8.8.8"]
        err = self._run(lambda *a, **k: self.fail("should not run"))
        self.assertIn("different providers", err)

    def test_error_keeps_partial_results(self) -> None:
        def fake(domains, **kw):
            kw["results"]["dead"].add("a.test")
            kw["results"]["alive"].add("b.test")
            raise OSError(10013, "An attempt was made to access a socket in a way forbidden")

        err = self._run(fake)
        self.assertIn("failed", err)
        self.assertEqual(self.cache.split_dead(["a.test", "c.test"])[0], ["a.test"])
        self.assertEqual(self.cache.split(["b.test"])[0], ["b.test"])
        saved = json.loads((Path(self.tmp.name) / "dns_cache.json").read_text())
        self.assertIn("a.test", saved["dead"])

    def test_checkpoints_reach_the_cache_during_the_pass(self) -> None:
        seen: dict = {}

        def fake(domains, **kw):
            kw["on_checkpoint"](["a.test"], ["b.test"])
            seen["dead"] = self.cache.split_dead(["a.test"])[0]
            seen["alive"] = self.cache.split(["b.test"])[0]
            kw["results"]["dead"].add("a.test")
            kw["results"]["alive"].add("b.test")
            return ["a.test"], ["b.test"], ["c.test"]

        self._run(fake)
        self.assertEqual(seen, {"dead": ["a.test"], "alive": ["b.test"]})


class TopExtractedCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.offline = self.base / "offlinecheck"
        self.offline.mkdir()
        self.src = self.offline / "top.csv"
        self.src.write_text(
            "rank,domain\n1,google.com\n2,\"Example.COM\"\n3,https://foo.org/path\n4,bar.net\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _load(self, needed):
        return cb.load_top_domains(str(self.src), self.base, cache_dir=self.offline, needed=needed)

    def test_extracted_cache_matches_full_parse(self) -> None:
        needed = {"google.com", "example.com", "foo.org", "missing.com"}
        first = self._load(needed)
        side = cb._top_extracted_path(self.offline, self.src)
        self.assertTrue(side.is_file())
        second = self._load(needed)
        self.assertEqual(first, {"google.com", "example.com", "foo.org"})
        self.assertEqual(first, second)
        self.assertEqual(side.parent.parent.name, cb.TOP_DOMAINS_DOWNLOAD_SUBDIR)

    def test_rebuilt_when_source_changes(self) -> None:
        self._load({"google.com"})
        self.src.write_text("rank,domain\n1,new.com\n", encoding="utf-8")
        st = self.src.stat()
        os.utime(self.src, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
        self.assertEqual(self._load({"google.com", "new.com"}), {"new.com"})

    def test_corrupt_extracted_file_is_ignored(self) -> None:
        side = cb._top_extracted_path(self.offline, self.src)
        side.parent.mkdir(parents=True, exist_ok=True)
        side.write_bytes(b"not gzip")
        self.assertEqual(self._load({"bar.net"}), {"bar.net"})
        with gzip.open(side, "rb") as fh:
            self.assertTrue(fh.readline().startswith(b"#extracted"))

    def test_write_failure_does_not_fail_the_top_list(self) -> None:
        original_init = cb._TopExtractedWriter.__init__

        class _FullDisk:
            def __init__(self, real):
                self.real = real

            def write(self, _data):
                raise OSError(28, "No space left on device")

            def close(self):
                self.real.close()

        def failing_init(self, path, header):
            original_init(self, path, header)
            self._fh = _FullDisk(self._fh)

        with mock.patch.object(cb._TopExtractedWriter, "__init__", failing_init), \
                self.assertLogs("blocklist_combiner", level="WARNING"):
            result = self._load({"google.com", "bar.net"})
        self.assertEqual(result, {"google.com", "bar.net"})
        self.assertTrue(self.src.is_file())
        self.assertFalse(cb._top_extracted_path(self.offline, self.src).is_file())

    def test_locked_file_does_not_hide_the_parse_error(self) -> None:
        download = self.offline / cb.TOP_DOMAINS_DOWNLOAD_SUBDIR / "example.invalid_top-1m.csv.zip"
        download.parent.mkdir(parents=True, exist_ok=True)
        download.write_bytes(b"PK\x03\x04 a cut-off download")
        side = cb._top_extracted_path(self.offline, download)
        real_unlink = Path.unlink

        def locked_unlink(path, missing_ok=False):
            if path == side:
                raise PermissionError(13, "The process cannot access the file")
            return real_unlink(path, missing_ok=missing_ok)

        with mock.patch.object(Path, "unlink", locked_unlink), \
                mock.patch.object(cb, "_download_top_domains_cached", return_value=download), \
                self.assertLogs("blocklist_combiner", level="WARNING") as logs, \
                self.assertRaises(zipfile.BadZipFile):
            cb.load_top_domains(
                "https://example.invalid/top-1m.csv.zip", self.base,
                cache_dir=self.offline, needed={"google.com"},
            )
        self.assertFalse(download.exists())
        self.assertTrue(any("Could not delete" in line for line in logs.output))

    def test_unused_extracted_files_are_cleaned_up(self) -> None:
        self._load({"google.com"})
        side = cb._top_extracted_path(self.offline, self.src)
        old = side.with_name("orphan.txt.gz")
        old.write_bytes(b"x")
        long_ago = time.time() - (cb.TOP_EXTRACTED_UNUSED_DAYS + 1) * 86400
        os.utime(old, (long_ago, long_ago))
        self.assertEqual(cb.cleanup_top_extracted(self.offline), 1)
        self.assertFalse(old.exists())
        self.assertTrue(side.exists())


class _FakeDohConn:
    """Stands in for http.client.HTTPSConnection: scripted outcomes, one per request."""

    def __init__(self, outcomes):
        self.outcomes = outcomes

    def request(self, *_a, **_k):
        self.next = self.outcomes.pop(0)
        if isinstance(self.next, BaseException):
            raise self.next

    def getresponse(self):
        status, body = self.next

        class _Resp:
            def read(self_inner):
                return body

        r = _Resp()
        r.status = status
        return r

    def close(self):
        pass


class DohTests(unittest.TestCase):
    def test_retry_goes_through_rate_limiter_and_is_tallied(self) -> None:
        conn = _FakeDohConn([TimeoutError("timed out"), (200, b'{"Status": 3}')])
        calls = []
        tally = cb._ErrorTally()
        with mock.patch.object(cb, "_get_doh_connection", return_value=conn):
            keep, errored = cb.check_domain_doh(
                "gone.test", timeout=1.0, rate_acquire=lambda: calls.append(1), error_tally=tally
            )
        self.assertEqual((keep, errored), (False, False))
        self.assertEqual(len(calls), 2)
        self.assertEqual(tally.counts["timeout"], 1)

    def test_http_status_and_servfail_are_tallied(self) -> None:
        conn = _FakeDohConn([(429, b""), (429, b""), (200, b'{"Status": 2}')])
        tally = cb._ErrorTally()
        with mock.patch.object(cb, "_get_doh_connection", return_value=conn):
            self.assertEqual(cb.check_domain_doh("x.test", error_tally=tally), (True, True))
            self.assertEqual(cb.check_domain_doh("y.test", error_tally=tally), (True, True))
        self.assertEqual(tally.counts["http_429"], 2)
        self.assertEqual(tally.counts["dns_servfail"], 1)


class LogRotationTests(unittest.TestCase):
    def test_keeps_previous_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "run.log"
            for i in range(7):
                log.write_text(f"run {i}")
                cb._rotate_log_files(log, 5)
            self.assertFalse(log.exists())
            self.assertEqual((Path(tmp) / "run.log.1").read_text(), "run 6")
            self.assertEqual((Path(tmp) / "run.log.4").read_text(), "run 3")
            self.assertFalse((Path(tmp) / "run.log.5").exists())


class EndToEndDeadCacheTests(unittest.TestCase):
    hosts = LOOPBACK_PROVIDERS

    def setUp(self) -> None:
        if not _loopback_available(self.hosts):
            self.skipTest("extra loopback addresses are not bindable on this system")
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.port = _free_port()
        (self.base / "list.txt").write_text(
            "\n".join(["alive1.test", "alive2.test", "gone1.test", "gone2.test", "google.com"]) + "\n"
        )
        (self.base / "offlinecheck").mkdir()
        (self.base / "offlinecheck" / "top.csv").write_text("1,google.com\n")
        self.cfg = self.base / "config.json"
        self.cfg.write_text(json.dumps({
            "output_dir": "output",
            "output_format": "domains",
            "blocklists": [{"name": "local", "url": "list.txt"}],
            "check_dead_domains": True,
            "dns_mode": "udp",
            "dns_server": self.hosts[0],
            "dns_resolvers": self.hosts,
            "dns_port": self.port,
            "dns_timeout_seconds": 0.3,
            "dns_max_domains_per_sec": 200,
            "dns_cache_ttl_days": 7,
            "dns_dead_cache_ttl_days": 2,
            "collapse_subdomains": True,
            "log_level": "INFO",
        }))
        patcher = mock.patch.object(cb, "clear_console", lambda: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self):
        servers = [FakeResolver(h, self.port) for h in self.hosts]
        try:
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                out = cb.combine_blocklists(self.cfg)
        finally:
            for s in servers:
                s.close()
        names = [q for s in servers for _t, q in s.queries]
        lines = [ln for ln in out.read_text().splitlines() if ln and not ln.startswith("#")]
        return lines, names

    def test_dead_cached_only_after_recheck_then_skipped(self) -> None:
        domains, _ = self._run()
        self.assertIn("alive1.test", domains)
        self.assertNotIn("gone1.test", domains)
        data = json.loads((self.base / "dns_cache.json").read_text())
        self.assertEqual(set(data["dead"]), {"gone1.test", "gone2.test"})
        log = (self.base / "combine_blocklists.log").read_text()
        self.assertIn("Dead re-check finished", log)
        self.assertIn("UDP DNS resolver 127.0.0.1", log)
        domains2, names2 = self._run()
        self.assertEqual(domains2, domains)
        self.assertNotIn("gone1.test", names2)
        self.assertNotIn("alive1.test", names2)
        self.assertTrue((self.base / "combine_blocklists.log.1").is_file())
        self.assertIn("skipped via cache: 2 alive, 2 dead", (self.base / "combine_blocklists.log").read_text())


if __name__ == "__main__":
    unittest.main()
