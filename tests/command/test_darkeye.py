import argparse
import configparser
import json
from unittest import mock

import pytest

from harpoon.commands.darkeye import CommandDarkEye
from harpoon.lib.darkeye import DarkEye

# Offline tests: every HTTP request goes to a fake session


class FakeResponse:
    def __init__(self, status, data):
        self.status_code = status
        self.data = data

    def json(self):
        if isinstance(self.data, str):
            raise ValueError("not JSON")
        return self.data


def hibr_page(sources, has_next):
    return {"sources": sources, "has_next": has_next}


HIBR_PAGES = {
    "https://haveibeenransom.com/api/metadata/domain/example.com": hibr_page(
        [
            {"id_source": 1001, "post_title": "Example Corp", "website": "example.com",
             "group_name": "akira", "country": "US", "discovered": "2026-10-01 10:00:00",
             "leak_type": "ransomware_leak", "password": "never read"},
            {"id_source": 1002, "post_title": "Example forum dump", "leak_type": "traditional_breach"},
        ],
        True,
    ),
    "https://haveibeenransom.com/api/metadata/domain/example.com/2": {
        "results": [{"id_source": 1003, "post_title": "Example paste", "leak_type": "other"}],
        "pagination": {"has_next": False},
    },
    "https://haveibeenransom.com/api/metadata/email/bob%40example.com": hibr_page(
        [{"id_source": 2001, "post_title": "Example forum dump", "leak_type": "traditional_breach"}],
        False,
    ),
}

BREACH_HOUSE = {
    "ransomware": [
        {"victim_id": "r1", "name": "Example Corp", "website": "https://www.example.com", "group_name": "play"},
        {"victim_id": "r2", "name": "Not Example", "website": "notexample.com"},
    ],
    "breaches": {"total": 2, "results": [
        {"id": "b1", "post_title": "example.com customers", "website": ""},
        {"id": "b2", "post_title": "Leak of bob@example.com and others", "website": "other.org"},
    ]},
    "leads": [],
    "stealers": [
        {"id": "s1", "name": "Logs for xbob@example.com"},
        {"id": "s2", "name": "Logs for bob@example.com.au"},
        {"id": "s3", "name": "Logs", "description": "Contains bob@example.com"},
    ],
}


class FakeSession:
    """
    Replaces requests.Session, records every request and answers each one from a table
    """

    calls = []
    answers = {}

    def __init__(self):
        self.trust_env = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, params=None, headers=None, **kwargs):
        FakeSession.calls.append({"url": url, "params": params, "headers": headers, "trust_env": self.trust_env})
        status, data = FakeSession.answers[url]
        return FakeResponse(status, data)


@pytest.fixture
def fake():
    FakeSession.calls = []
    FakeSession.answers = {url: (200, page) for url, page in HIBR_PAGES.items()}
    FakeSession.answers["https://breach.house/api/v1/search"] = (200, BREACH_HOUSE)
    with mock.patch("harpoon.lib.darkeye.requests.Session", FakeSession):
        yield FakeSession


def ids(res):
    return [(r["product"], r["category"], r["id"]) for r in res["records"]]


class TestDarkEye:
    def test_domain_both_products(self, fake):
        res = DarkEye(hibr_key="hk", breach_house_key="bk").search("Example.COM.", "domain")
        assert res["provider"] == "DarkEye"
        assert res["query"] == "example.com"
        assert res["products"] == ["HaveIBeenRansom", "Breach House"]
        assert res["errors"] == []
        assert ids(res) == [
            ("HaveIBeenRansom", "ransomware", "1001"),
            ("HaveIBeenRansom", "breach", "1002"),
            ("HaveIBeenRansom", "leak", "1003"),
            ("Breach House", "ransomware", "r1"),
            ("Breach House", "breach", "b1"),
            # an address at the domain counts; bob@example.com.au and notexample.com do not
            ("Breach House", "stealer", "s1"),
        ]
        assert res["records"][0]["discovered"] == "2026-10-01"
        assert "password" not in json.dumps(res)
        assert not res["truncated"]
        bh = fake.calls[-1]
        assert bh["params"] == {"q": "example.com", "limit": 25}

    def test_each_key_only_goes_to_its_host(self, fake):
        DarkEye(hibr_key="hk", breach_house_key="bk").search("example.com", "domain")
        for call in fake.calls:
            expected = "Bearer hk" if "haveibeenransom.com" in call["url"] else "Bearer bk"
            assert call["headers"]["Authorization"] == expected
            assert call["trust_env"] is False

    def test_email(self, fake):
        res = DarkEye(hibr_key="hk", breach_house_key="bk").search("Bob@Example.com", "email")
        assert fake.calls[0]["url"].endswith("/email/bob%40example.com")
        assert ids(res) == [
            ("HaveIBeenRansom", "breach", "2001"),
            ("Breach House", "breach", "b2"),
            ("Breach House", "stealer", "s3"),
        ]

    def test_one_product_only(self, fake):
        res = DarkEye(breach_house_key="bk").search("example.com", "domain")
        assert res["products"] == ["Breach House"]
        assert all("breach.house" in c["url"] for c in fake.calls)

    def test_errors_per_product(self, fake):
        fake.answers["https://haveibeenransom.com/api/metadata/domain/example.com"] = (401, {})
        fake.answers["https://breach.house/api/v1/search"] = (429, {})
        res = DarkEye(hibr_key="hk", breach_house_key="bk").search("example.com", "domain")
        assert res["products"] == []
        assert res["errors"] == [
            {"product": "HaveIBeenRansom", "error": "HTTP 401 (check the API key and plan)"},
            {"product": "Breach House", "error": "HTTP 429 (rate or daily limit reached)"},
        ]

    def test_unexpected_answers(self, fake):
        fake.answers["https://haveibeenransom.com/api/metadata/domain/example.com"] = (200, {"success": False})
        fake.answers["https://breach.house/api/v1/search"] = (200, dict(BREACH_HOUSE, leads="oops"))
        res = DarkEye(hibr_key="hk", breach_house_key="bk").search("example.com", "domain")
        assert [e["error"] for e in res["errors"]] == ["unexpected response"] * 2

    def test_max_pages(self, fake):
        res = DarkEye(hibr_key="hk", max_pages=1).search("example.com", "domain")
        assert len(fake.calls) == 1
        assert res["truncated"]

    def test_invalid_values(self):
        client = DarkEye(hibr_key="hk")
        for value, kind in [("not a domain", "domain"), ("1.2.3.4", "domain"), ("bob", "email")]:
            with pytest.raises(ValueError):
                client.search(value, kind)


def command(conf):
    config = configparser.ConfigParser()
    config.read_dict({"DarkEye": conf})
    return CommandDarkEye(config)


def run(cmd, args):
    parser = argparse.ArgumentParser()
    cmd.add_arguments(parser)
    cmd.run(parser.parse_args(args), {})


class TestCommandDarkEye:
    def test_config(self):
        assert not CommandDarkEye(configparser.ConfigParser()).test_config()
        assert not command({"hibr_key": "", "breach_house_key": ""}).test_config()
        assert command({"hibr_key": "", "breach_house_key": "bk"}).test_config()

    def test_domain(self, fake, capsys):
        run(command({"hibr_key": "hk", "breach_house_key": "bk"}), ["domain", "example[.]com"])
        out = capsys.readouterr().out
        assert "6 record(s) found:" in out
        assert "[2026-10-01] HaveIBeenRansom - Example Corp (ransomware, group: akira, country: US)" in out

    def test_json(self, fake, capsys):
        run(command({"hibr_key": "hk"}), ["email", "-j", "bob@example.com"])
        assert json.loads(capsys.readouterr().out)["records"][0]["id"] == "2001"

    def test_file(self, fake, capsys, tmp_path):
        path = tmp_path / "list.txt"
        path.write_text("example.com\nbob@example.com\nnot a domain\n")
        run(command({"breach_house_key": "bk"}), ["file", str(path)])
        lines = capsys.readouterr().out.splitlines()
        assert lines[0].startswith("Query;Product;Category")
        assert "example.com;Breach House;ransomware;Example Corp;https://www.example.com;play;;;" in lines
        assert lines[-1] == "not a domain;;;;;;;;not a domain"

    def test_intel_domain(self, fake):
        data = {"reports": []}
        command({"hibr_key": "hk", "breach_house_key": "bk"}).intel_domain("example.com", data)
        assert len(data["reports"]) == 6
        assert data["reports"][0]["title"] == "HaveIBeenRansom ransomware: Example Corp (group: akira)"
        assert data["reports"][0]["date"].year == 2026
        assert data["reports"][3]["url"] == "https://breach.house"
        assert {r["source"] for r in data["reports"]} == {"DarkEye"}
