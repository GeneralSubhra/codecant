"""Discoveries of the hosts of a domain in the dashboard. No test makes a lookup: discover() is replaced, and the DNS is a dict."""

import json
import os
import re
import threading
import time
from types import SimpleNamespace
from unittest import main, mock

from openaunt import dast, recon
from openaunt.recon import discover
from openaunt.ui import ownership
from openaunt.ui import server as ui_server
from openaunt.ui.store import MAX_DISCOVERIES, Store, iso_date, now_ms
from test_recon import DMARC, DOMAIN, NOW, SPF, Clock, Internet, hosts_at
from test_ui_security import DAY, PROOF, Dns, add_target, stored_check, stored_target
from test_ui_server import UiTestCase

RECORD = f"_openaunt-verify.{DOMAIN}"
HOUR = ui_server.DISCOVERY_PAUSE
OLD = "2025-01-01T00:00:00.000Z"
HOSTILE = "<img src=x onerror=alert(1)>\u202e"


def found(**changes):
    """What the real discover() makes of a made-up internet."""
    records = {**hosts_at(DOMAIN, f"www.{DOMAIN}"), (DOMAIN, "TXT"): (SPF,), (f"_dmarc.{DOMAIN}", "TXT"): (DMARC,), (DOMAIN, "MX"): ("10 aspmx.l.google.com.",)}
    with mock.patch.object(recon, "time", Clock()):
        return {**discover(DOMAIN, True, Internet([f"old.{DOMAIN}"], records), now=NOW), **changes}


class Fake:
    """In place of discover(). It notes how it was called, and with a `gate` waits for it."""

    def __init__(self, result):
        self.result, self.calls, self.gate, self.started = result, [], None, threading.Event()

    def __call__(self, *args, **options):
        say = options.pop("on_progress")
        # Those of a test, see WayTest.
        options.pop("transport", None), options.pop("resolver", None)
        self.calls.append((args, options))
        say("Asking crt.sh")
        self.started.set()
        if self.gate:
            assert self.gate.wait(20)
        say("Done")
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class DiscoveryCase(UiTestCase):
    def setUp(self):
        super().setUp()
        self.fake = Fake(found())
        for patch in (mock.patch.object(recon, "discover", self.fake), mock.patch.object(ownership, "VERIFY_PAUSE", 0)):
            patch.start()
            self.addCleanup(patch.stop)

    def dashboard(self, **options):
        return super().dashboard(**{"txt": Dns(), "web": lambda *args: dast.Response(404), **options})

    def proven(self, **options):
        d = self.dashboard(**options)
        return d, add_target(d, f"https://{DOMAIN}")

    def start(self, d, domain=DOMAIN):
        return d.api("POST", "/discoveries", {"domain": domain})

    def wait(self, d):
        deadline = time.monotonic() + 30
        while d.server.dashboard._web_check:
            assert time.monotonic() < deadline, "the discovery does not end"
            time.sleep(0.01)

    def finished(self, d, domain=DOMAIN):
        status, answer = self.start(d, domain)
        self.assertEqual(status, 202, answer)
        self.wait(d)
        return d.get(f"/discoveries/{answer['id']}")["discovery"]

    def refused(self, d, domain, *words, status=409):
        """A start that is refused before anything was called or stored."""
        got, answer = self.start(d, domain)
        self.assertEqual((got, self.fake.calls, d.store.discoveries(), d.server.dashboard._web_check), (status, [], [], None), answer)
        for word in words:
            self.assertIn(word, answer["error"])
        if status == 409:
            self.assertEqual(answer["code"], "domain_unproven")
        return answer

    def domains(self, d):
        return [row["domain"] for row in d.get("/discoveries/domains")["domains"]]

    def age(self, d, id, **changes):
        target = d.store.read_web_target(id)
        d.store.save_web_target({**target, "verification": {**target["verification"], "at": OLD, **changes}})


class QualificationTest(DiscoveryCase):
    def test_a_record_at_the_domain_itself_allows_it(self):
        d, target = self.proven()
        self.assertEqual(target["verification"]["name"], RECORD)
        answer = d.get("/discoveries/domains")
        self.assertEqual(answer["domains"], [{"domain": DOMAIN, "targetId": target["id"], "origin": target["origin"], "recent": True}])
        self.assertEqual((answer["waiting"], answer["services"], answer["limits"]), ([], {"certificateLog": "crt.sh", "dns": "cloudflare-dns.com"}, {"checkedHosts": 15, "seconds": 600}))
        self.assertEqual(self.finished(d, "ACME.com")["status"], "done")
        self.assertEqual(self.fake.calls, [((DOMAIN,), {"confirmed": True})])

    def test_a_record_at_a_host_proves_that_host_only(self):
        d = self.dashboard()
        target = add_target(d, f"https://www.{DOMAIN}")
        self.assertEqual(target["verification"]["name"], f"_openaunt-verify.www.{DOMAIN}")
        self.assertEqual(self.domains(d), [f"www.{DOMAIN}"])
        # With the record to publish, and why it would not be enough to add it.
        self.refused(d, DOMAIN, RECORD, target["publish"]["dns"]["value"], f"Remove its record at _openaunt-verify.www.{DOMAIN}")
        waiting = d.get("/discoveries/domains")["waiting"]
        self.assertEqual([(row["domain"], row["foundAt"], row["record"]["name"]) for row in waiting], [(DOMAIN, f"_openaunt-verify.www.{DOMAIN}", RECORD)])
        self.assertEqual(self.finished(d, f"www.{DOMAIN}")["status"], "done")
        self.assertEqual(self.fake.calls, [((f"www.{DOMAIN}",), {"confirmed": True})])

    def test_a_record_above_a_host_proves_the_domain_above_only(self):
        d = self.dashboard()
        target = add_target(d, f"https://app.{DOMAIN}", verify=False)
        d.server.dashboard._txt.records[RECORD] = [target["publish"]["dns"]["value"]]
        self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/verify")[1]["target"]["verification"]["name"], RECORD)
        self.refused(d, f"app.{DOMAIN}", f"_openaunt-verify.app.{DOMAIN}")
        self.refused(d, f"x.app.{DOMAIN}", f"Add a site of x.app.{DOMAIN}")
        self.assertEqual(self.finished(d)["targetId"], target["id"])

    def test_a_file_does_not_count(self):
        d = self.dashboard()
        target = add_target(d, f"https://{DOMAIN}", verify=False)
        line = target["publish"]["file"]["content"].encode()
        d.server.dashboard._web = lambda scheme, host, port, path, timeout: dast.Response(200 if path == PROOF else 404, body=line)
        self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/verify")[1]["target"]["verification"]["method"], "file")
        self.refused(d, DOMAIN, "a DNS record at the domain itself is required", RECORD, line.decode())
        [row] = d.get("/discoveries/domains")["waiting"]
        self.assertEqual((row["method"], row["record"], self.domains(d)), ("file", {"type": "TXT", "name": RECORD, "value": line.decode()}, []))

    def test_unverified_loopback_and_unrelated(self):
        d = self.dashboard()
        self.refused(d, DOMAIN, f"Add a site of {DOMAIN} as a target first")
        add_target(d, f"https://{DOMAIN}", verify=False)
        self.refused(d, DOMAIN, RECORD)
        for url in ("http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"):
            self.assertTrue(add_target(d, url)["verification"]["verified"])
        for domain in ("localhost", "127.0.0.1", "[::1]", "", None, 5, [DOMAIN], f"https://{DOMAIN}", f"*.{DOMAIN}", f"{DOMAIN}\n", "co.uk", "github.io", "com"):
            self.refused(d, domain, status=400)
        add_target(d, "https://other.com")
        for domain in (f"www.{DOMAIN}", "another.com", "notother.com", f"other.com.{DOMAIN}"):
            self.refused(d, domain)
        self.assertEqual(self.domains(d), ["other.com"])

    def test_nothing_else_in_the_request_or_the_store_names_a_domain(self):
        d, target = self.proven()
        for more in ({"targetId": target["id"]}, {"confirmed": True}, {"name": "x"}):
            self.assertEqual(d.api("POST", "/discoveries", {"domain": "bank.com", **more})[0], 400)
        stored = d.store.read_web_target(target["id"])
        # A name that is not one of this target, one of an earlier version, and one of another method.
        for verification in ({"name": "_openaunt-verify.bank.com"}, {"name": "_openaunt-verify.com"}, {"name": None}, {"name": [RECORD]}, {"method": "file"}, {"verified": False}):
            d.store.save_web_target({**stored, "verification": {**stored["verification"], **verification}})
            self.refused(d, DOMAIN)
            self.refused(d, "bank.com")
        del stored["verification"]["name"]
        d.store.save_web_target(stored)
        self.refused(d, DOMAIN)

    def test_a_shared_domain_is_never_discovered(self):
        d = self.dashboard()
        self.assertEqual(add_target(d, "https://github.io")["verification"]["name"], "_openaunt-verify.github.io")
        self.assertEqual((self.domains(d), d.get("/discoveries/domains")["waiting"]), ([], []))
        self.refused(d, "github.io", status=400)

    def test_an_old_proof_is_looked_for_again(self):
        d, target = self.proven()
        dns = d.server.dashboard._txt
        self.age(d, target["id"])
        self.assertFalse(d.get("/discoveries/domains")["domains"][0]["recent"])
        # The lookup fails: the proof is kept, but nothing starts.
        dns.error = OSError()
        self.assertEqual((self.start(d)[0], self.fake.calls, d.store.discoveries()), (503, [], []))
        dns.error = None
        # It is there still, so it is new again.
        self.assertEqual(self.finished(d)["status"], "done")
        self.assertGreater(d.store.read_web_target(target["id"])["verification"]["at"], iso_date(now_ms() - DAY))

    def test_an_old_proof_that_is_gone(self):
        d, target = self.proven()
        self.age(d, target["id"])
        d.server.dashboard._txt.records.clear()
        self.refused(d, DOMAIN, RECORD)
        self.assertEqual(self.domains(d), [])

    def test_an_old_proof_that_is_at_another_name_now(self):
        d = self.dashboard()
        target = add_target(d, f"https://www.{DOMAIN}", verify=False)
        value = [target["publish"]["dns"]["value"]]
        d.server.dashboard._txt.records.update({RECORD: value})
        d.api("POST", f"/web-targets/{target['id']}/verify")
        self.age(d, target["id"])
        d.server.dashboard._txt.records = {f"_openaunt-verify.www.{DOMAIN}": value}
        self.refused(d, DOMAIN)

    def test_a_site_under_a_proven_domain_is_verified_by_its_record(self):
        d, target = self.proven()
        value = target["publish"]["dns"]["value"]
        new = add_target(d, f"https://shop.{DOMAIN}", verify=False)
        self.assertEqual((new["verification"]["verified"], new["publish"]["dns"]["value"]), (False, value))
        self.assertEqual(d.api("POST", f"/web-targets/{new['id']}/verify")[1]["target"]["verification"]["name"], RECORD)
        for url in (f"https://not{DOMAIN}", "https://other.com"):
            self.assertNotEqual(add_target(d, url, verify=False)["publish"]["dns"]["value"], value)


class RunTest(DiscoveryCase):
    def test_the_result_is_stored_as_it_came(self):
        d, target = self.proven()
        row = self.finished(d)
        self.assertEqual((row["result"], row["progress"], row["errors"], row["targetId"]), (self.fake.result, ["Asking crt.sh", "Done"], self.fake.result["errors"], target["id"]))
        self.assertEqual(row["summary"], recon.summarise_recon(self.fake.result))
        self.assertEqual(set(row["checks"]), {DOMAIN, f"www.{DOMAIN}"})
        self.assertEqual(row["checks"][DOMAIN]["passed"], dast.summarise_site(self.fake.result["hosts"][0]["web_check"])["passed"])
        [listed] = d.get("/discoveries")["discoveries"]
        self.assertEqual(listed, {**{key: row[key] for key in ("id", "domain", "targetId", "startedAt", "finishedAt", "status", "summary")}, "errorCount": 0})
        # The hosts were asked a moment ago, so they are left alone as after a check.
        self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/checks")[0], 429)

    def test_one_at_a_time_and_shown_while_it_runs(self):
        d, target = self.proven()
        other = add_target(d, "https://other.com")
        self.fake.gate = threading.Event()
        self.addCleanup(self.fake.gate.set)
        id = self.start(d)[1]["id"]
        self.assertTrue(self.fake.started.wait(20))
        row = d.get(f"/discoveries/{id}")["discovery"]
        self.assertEqual((row["status"], row["progress"], row["result"]), ("running", ["Asking crt.sh"], None))
        self.assertEqual(d.get("/discoveries")["discoveries"][0]["status"], "running")
        for method, path, body in (("POST", "/discoveries", {"domain": "other.com"}), ("POST", "/discoveries", {"domain": DOMAIN}), ("POST", f"/web-targets/{other['id']}/checks", {}), ("DELETE", f"/discoveries/{id}", {}), ("DELETE", f"/web-targets/{target['id']}", {})):
            self.assertEqual(d.api(method, path, body)[0], 409, path)
        self.assertEqual(d.api("POST", "/assessments", {"name": "a", "scope": "b", "discoveryId": id})[0], 400)
        self.assertEqual(d.api("GET", f"/web-checks/{id}")[0], 404)
        self.fake.gate.set()
        self.wait(d)
        self.assertEqual((d.get(f"/discoveries/{id}")["discovery"]["status"], len(self.fake.calls)), ("done", 1))

    def test_a_check_of_a_site_goes_first(self):
        d, target = self.proven()
        with mock.patch.object(d.server.dashboard, "_web_check", stored_check("x")):
            self.assertEqual(self.start(d)[0], 409)
        self.assertEqual((self.fake.calls, d.store.discoveries()), ([], []))

    def test_once_an_hour_for_a_domain(self):
        d, _ = self.proven()
        add_target(d, "https://other.com")
        id = self.finished(d)["id"]
        status, answer = self.start(d)
        self.assertEqual(status, 429)
        self.assertTrue(HOUR - 60 < answer["retryAfter"] <= HOUR)
        self.assertIn(f"wait {answer['retryAfter']} second(s)", answer["error"])
        self.assertEqual(self.finished(d, "other.com")["status"], "done")
        # Deleting it does not help, and neither does a restart.
        self.assertEqual(self.dashboard(home=d.home).api("POST", "/discoveries", {"domain": DOMAIN})[0], 429)
        self.assertEqual(d.api("DELETE", f"/discoveries/{id}"), (200, {}))
        self.assertEqual((self.start(d)[0], len(self.fake.calls)), (429, 2))
        with mock.patch.object(ui_server, "now_ms", lambda: now_ms() + HOUR * 1000 + 1):
            self.assertEqual(self.finished(d)["status"], "done")

    def test_a_failure_is_stored_and_lets_the_next_one_start(self):
        d, _ = self.proven()
        add_target(d, "https://other.com")
        for wrong in (RuntimeError("secret C:\\path"), {}, found(hosts=[{}])):
            self.fake.result = wrong
            d.server.dashboard._discovered.clear()
            d.store.discoveries() and d.store.remove_discovery(d.store.discoveries()[0]["id"])
            row = self.finished(d)
            self.assertEqual((row["status"], row["errors"], row["result"], row["summary"]), ("failed", ["The discovery failed; the terminal has the details."], None, None))
        self.assertEqual(len(self.log), 3)
        # A failed one counts for the hour too, as it can have asked everything.
        self.assertEqual(self.start(d)[0], 429)
        self.fake.result = found()
        self.assertEqual(self.finished(d, "other.com")["status"], "done")

    def test_a_result_that_cannot_be_saved_is_kept_until_the_server_stops(self):
        d, _ = self.proven()
        save = d.store.save_discovery

        def once(row):
            if row["status"] != "running":
                raise OSError("disk")
            save(row)

        with mock.patch.object(d.store, "save_discovery", once), mock.patch("openaunt.ui.store.SAVE_DELAY", 0):
            row = self.finished(d)
        self.assertEqual((row["status"], len(row["errors"])), ("done", 1))
        self.assertIn("could not be saved", row["errors"][0])
        self.assertEqual((d.api("DELETE", f"/discoveries/{row['id']}")[0], d.get("/discoveries")), (200, {"discoveries": []}))

    def test_a_start_that_cannot_be_stored_runs_nothing(self):
        d, _ = self.proven()
        with mock.patch.object(d.store, "save_discovery", side_effect=OSError("disk")):
            self.assertEqual(self.start(d)[0], 500)
        self.assertEqual((self.fake.calls, d.server.dashboard._web_check), ([], None))

    def test_an_interrupted_one_is_failed_at_the_next_start(self):
        d, _ = self.proven()
        row = self.finished(d)
        d.store.save_discovery({**row, "status": "running", "finishedAt": None, "result": None, "summary": None, "checks": None})
        d.stop()
        again = self.dashboard(home=d.home).get(f"/discoveries/{row['id']}")["discovery"]
        self.assertEqual((again["status"], again["errors"][-1]), ("failed", "The server stopped during this discovery."))

    def test_the_newest_are_kept_and_a_damaged_file_is_left_out(self):
        d = self.dashboard()
        row = {"domain": DOMAIN, "targetId": "x", "startedAt": OLD, "finishedAt": OLD, "status": "failed", "progress": [], "result": None, "summary": None, "checks": None, "errors": []}
        ids = [f"20250101T0000000{number:02}Z-00000000" for number in range(MAX_DISCOVERIES + 2)]
        for id in ids:
            d.store.save_discovery({**row, "id": id})
        self.assertEqual([known["id"] for known in d.get("/discoveries")["discoveries"]], ids[:1:-1])
        self.assertEqual(MAX_DISCOVERIES, 20)
        folder = os.path.join(d.home, "discoveries")
        with open(os.path.join(folder, f"{ids[-1]}.json"), "w") as f:
            json.dump({**row, "id": ids[-1], "status": "done"}, f)
        self.assertEqual(d.api("GET", f"/discoveries/{ids[-1]}"), (409, {"error": f"this data file is damaged: discoveries/{ids[-1]}.json", "code": "damaged_file", "file": f"discoveries/{ids[-1]}.json"}))
        self.assertEqual([known["id"] for known in d.get("/discoveries")["discoveries"]], ids[-2:1:-1])
        self.assertFalse(any(".corrupt-" in name for name in os.listdir(folder)))

    def test_delete(self):
        d, _ = self.proven()
        id = self.finished(d)["id"]
        self.assertEqual(d.api("DELETE", f"/discoveries/{id}", {"x": 1})[0], 400)
        self.assertEqual(d.api("DELETE", f"/discoveries/{id}"), (200, {}))
        self.assertEqual((d.api("DELETE", f"/discoveries/{id}")[0], d.api("GET", f"/discoveries/{id}")[0], os.listdir(os.path.join(d.home, "discoveries"))), (404, 404, []))

    def test_hostile_text_stays_text(self):
        d, _ = self.proven()
        result = found(errors=[HOSTILE], technologies=[{"name": HOSTILE, "evidence": [HOSTILE]}], dns=[{"name": DOMAIN, "type": "TXT", "value": HOSTILE, "ttl": None}])
        result["hosts"][0].update(cname=HOSTILE, notes=[HOSTILE, "../../x", "{{7*7}}"])
        self.fake.result = result
        row = self.finished(d)
        self.assertEqual((row["result"], row["errors"]), (result, [HOSTILE]))
        self.assertEqual(Store(d.home).read_discovery(row["id"]), row)
        response = d.raw("GET", f"/api/discoveries/{row['id']}", {"X-OpenAunt-Token": d.token})
        self.assertEqual(response.headers["Content-Type"], "application/json; charset=utf-8")
        self.assert_safe(response)
        id = d.api("POST", "/assessments", {"name": "a", "scope": "b", "discoveryId": row["id"]})[1]["id"]
        report = d.raw("GET", f"/api/assessments/{id}?format=html", {"X-OpenAunt-Token": d.token}).text
        self.assertNotIn("<img", report)
        self.assertNotIn("\u202e", report)


class WayTest(DiscoveryCase):
    """With the real discover()."""

    def setUp(self):
        super().setUp()
        self.real = []

        def service(service, scheme, host, port, path, timeout):
            self.real.append(host)
            raise OSError("no network in a test")

        for patch in (mock.patch.object(recon, "discover", discover), mock.patch.object(recon, "time", Clock()), mock.patch("openaunt.recon._Service.__call__", service, create=True)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_what_a_test_injects_is_all_that_a_discovery_asks(self):
        asked = []

        def web(scheme, host, port, path, timeout):
            asked.append(host)
            return dast.Response(404)

        d, _ = self.proven(web=web)
        d.server.dashboard._txt.records[DOMAIN] = ['v=spf1 "quoted" \\ -all']
        row = self.finished(d)
        self.assertEqual((row["status"], self.real), ("done", []))
        self.assertLessEqual({"crt.sh", "cloudflare-dns.com"}, set(asked))
        self.assertEqual([r["value"] for r in row["result"]["dns"] if (r["name"], r["type"]) == (DOMAIN, "TXT")], ['v=spf1 "quoted" \\ -all'])

    def test_one_of_the_two_is_enough_to_keep_it_from_the_network(self):
        d, _ = self.proven()
        for name in ("_web", "_txt"):
            with mock.patch.object(d.server.dashboard, name, None):
                ways = d.server.dashboard._discovery_ways()
                self.assertEqual(recon.discover(DOMAIN, confirmed=True, now=NOW, **ways)["domain"], DOMAIN)
        self.assertEqual(self.real, [])


class StartTest(DiscoveryCase):
    def test_one_whose_thread_cannot_start_is_failed(self):
        d, target = self.proven()
        with mock.patch.object(ui_server, "threading", SimpleNamespace(Thread=mock.Mock(side_effect=RuntimeError("no thread")), Lock=threading.Lock)):
            self.assertEqual(self.start(d)[0], 500)
            self.assertEqual(d.api("POST", f"/web-targets/{target['id']}/checks", {})[0], 500)
        [row] = d.store.discoveries()
        [check] = d.get(f"/web-targets/{target['id']}/checks")["checks"]
        self.assertEqual((row["status"], bool(row["finishedAt"]), row["errors"]), ("failed", True, ["It could not be started; the terminal has the details."]))
        self.assertEqual((check["status"], d.server.dashboard._web_check, self.fake.calls), ("failed", None, []))


class AssessmentTest(DiscoveryCase):
    def make(self, d, **body):
        return d.api("POST", "/assessments", {"name": "Report", "scope": "All", **body})

    def test_a_stored_discovery_is_in_the_report(self):
        d, target = self.proven()
        row = self.finished(d)
        d.store.save_web_target(stored_target())
        d.store.save_web_check(stored_check("20260101T000000000Z-00000000", finishedAt=OLD))
        status, answer = self.make(d, discoveryId=row["id"])
        self.assertEqual(status, 201, answer)
        self.assertEqual(d.store.read_assessment(answer["id"])["discoveryId"], row["id"])
        report = d.get(f"/assessments/{answer['id']}?format=json")
        self.assertEqual((report["discovery"]["domain"], report["discovery"]["email"]["grade"]), (DOMAIN, row["result"]["email"]["grade"]))
        self.assertIn({"source": "Discovery", "name": DOMAIN, "time": row["finishedAt"]}, report["meta"]["inputs"])
        self.assertIn(DOMAIN, d.get("/assessments")["assessments"][0]["sources"])
        # It stays there without the discovery.
        d.api("DELETE", f"/discoveries/{row['id']}")
        self.assertEqual(d.get(f"/assessments/{answer['id']}?format=json"), report)
        status, answer = self.make(d, discoveryId=None)
        self.assertEqual((status, d.get(f"/assessments/{answer['id']}?format=json")["discovery"]), (201, None))

    def test_a_discovery_the_dashboard_ran_is_graded_by_its_findings(self):
        d, _ = self.proven()
        status, answer = self.make(d, discoveryId=self.finished(d)["id"])
        self.assertEqual((status, answer["summary"]["grade"]), (201, "D"))
        report = d.get(f"/assessments/{answer['id']}?format=json")
        # Plain http on both sites gives the D. The other 13 are headers, security.txt and DKIM.
        self.assertEqual(sorted(entry["severity"] for entry in report["register"]), ["High"] * 2 + ["Low"] * 13)
        done = {row["what"]: row["answer"] for row in report["meta"]["done"]}
        self.assertEqual((done["Passive requests to the hosts of the organisation"], done["Hosts of the organisation that got these requests"]), ("6", "2"))
        self.assertEqual(self.make(d)[0], 400)

    def test_data_and_other_ids_are_refused(self):
        d, _ = self.proven()
        row = self.finished(d)
        self.assertEqual(self.make(d, discovery=self.fake.result)[0], 400)
        self.assertEqual(self.make(d, discovery=self.fake.result, discoveryId=row["id"])[0], 400)
        failed = {**row, "id": "20250101T000000000Z-00000000", "status": "failed", "result": None}
        d.store.save_discovery(failed)
        d.store.save_discovery({**failed, "id": "20250101T000000001Z-00000000", "status": "running"})
        for id in ("20250101T000000000Z-00000000", "20250101T000000001Z-00000000", "20250101T000000002Z-00000000", "../x", "", 5, [row["id"]], {"id": row["id"]}, True):
            self.assertEqual(self.make(d, discoveryId=id)[0], 400, id)
        self.assertEqual(d.get("/assessments"), {"assessments": []})


class EndpointTest(DiscoveryCase):
    def test_every_route_needs_the_token_and_a_change_needs_json(self):
        d, _ = self.proven()
        id = self.finished(d)["id"]
        routes = [("GET", "discoveries"), ("GET", "discoveries/domains"), ("GET", f"discoveries/{id}"), ("POST", "discoveries"), ("DELETE", f"discoveries/{id}")]
        self.assertEqual(len(routes), sum("/api/discoveries" in pattern for _, pattern, _ in ui_server.ROUTES))

        def files():
            return {path: os.stat(path).st_mtime_ns for folder, _, names in os.walk(d.home) for path in (os.path.join(folder, name) for name in names)}

        before = files()
        for method, target in routes:
            self.assertEqual(d.api(method, f"/{target}", {}, headers={})[0], 401, target)
            self.assertEqual(d.api(method, f"/{target}", {}, headers={"X-OpenAunt-Token": "x"})[0], 401, target)
            token = {"X-OpenAunt-Token": d.token}
            if method == "GET":
                response = d.raw("GET", f"/api/{target}", token)
                self.assertEqual(response.status, 200, target)
                self.assert_safe(response)
            else:
                self.assertEqual(d.raw(method, f"/api/{target}", {**token, "Content-Type": "text/plain"}, "{}").status, 415, target)
        self.assertEqual((files(), len(self.fake.calls)), (before, 1))

    def test_the_routes_are_documented(self):
        for method, pattern, _ in ui_server.ROUTES:
            if "/api/discoveries" in pattern:
                shown = re.sub(r"\(.*\)", ":id", pattern)
                self.assertRegex(ui_server.__doc__, rf"(?m)^{method} +{re.escape(shown)} ")


if __name__ == "__main__":
    main()
