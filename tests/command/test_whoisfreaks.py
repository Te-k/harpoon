import configparser
import json

import pytest
import requests

from harpoon.commands.whoisfreaks import CommandWhoisfreaks

from .. import utils

API = "https://api.whoisfreaks.com"


def config(key):
    conf = configparser.ConfigParser()
    conf.read_dict({"Whoisfreaks": {"key": key}})
    return conf


def answer(content, status=200, headers=None):
    """
    Answer of the API, content is the JSON data or a text
    """
    r = requests.Response()
    r.status_code = status
    r._content = (content if isinstance(content, str) else json.dumps(content)).encode()
    r.headers.update(headers or {})
    return r


@pytest.fixture
def launch(monkeypatch):
    """
    Launches the plugin with a test key and without network: requests.get returns
    the given answer. Returns the URL and the options of the request.
    """
    monkeypatch.setattr(utils, "get_test_config", lambda: config("testkey"))

    def _launch(args, response):
        sent = []

        def get(url, **kwargs):
            sent.append((url, kwargs))
            if isinstance(response, Exception):
                raise response
            return response

        monkeypatch.setattr(requests, "get", get)
        utils.launch_plugin(CommandWhoisfreaks, ["whoisfreaks"] + args)
        assert len(sent) == 1
        return sent[0]

    return _launch


class TestCommandWhoisfreaks:
    def test_missing_key(self):
        assert CommandWhoisfreaks(configparser.ConfigParser()).test_config() is False
        assert CommandWhoisfreaks(config("")).test_config() is False
        assert CommandWhoisfreaks(config("testkey")).test_config() is True

    def test_whois(self, launch, capsys):
        url, options = launch(
            ["whois", "example[.]com"],
            answer(
                {
                    "domain_name": "example.com",
                    "query_time": "2027-01-01T10:30:00Z",
                    "domain_registered": "yes",
                    "create_date": "1995-08-14",
                    "expiry_date": "2027-08-13",
                    "domain_registrar": {"registrar_name": "Example Registrar Inc."},
                    "registrant_contact": {"company": "Example Corp", "country_name": "United States"},
                    "name_servers": ["ns1.example.com", "ns2.example.com"],
                }
            ),
        )
        assert url == API + "/v2.0/whois/live"
        assert options["params"] == {"domainName": "example.com"}
        assert options["headers"]["X-API-KEY"] == "testkey"
        assert capsys.readouterr().out.splitlines() == [
            "Domain:        example.com",
            "Registered:    yes",
            "Registrar:     Example Registrar Inc.",
            "Registrant:    Example Corp, United States",
            "Created:       1995-08-14",
            "Expires:       2027-08-13",
            "Name servers:  ns1.example.com, ns2.example.com",
            "Record date:   2027-01-01T10:30:00Z",
        ]

    def test_whois_cached_json(self, launch, capsys):
        # 210 is a valid answer: the last stored record of the domain
        record = {"domain_name": "example.shop", "domain_registered": "yes"}
        launch(["whois", "example.shop", "--json"], answer(record, status=210))
        assert json.loads(capsys.readouterr().out) == record

    def test_history(self, launch, capsys):
        url, options = launch(
            ["history", "example.com"],
            answer(
                {
                    "total_records": "2",
                    "whois_domains_historical": [
                        {
                            "query_time": "2016-02-03 04:05:06",
                            "create_date": "1995-08-14",
                            "update_date": "2015-08-14",
                            "expiry_date": "2016-08-13",
                            "domain_registrar": {"registrar_name": "Old Registrar"},
                            "registrant_contact": {"name": "Domain Admin", "company": "Example Corp"},
                        },
                        {"query_time": "2026-02-03 04:05:06", "create_date": "1995-08-14"},
                    ],
                }
            ),
        )
        assert url == API + "/v2.0/whois/history"
        assert options["params"] == {"domainName": "example.com"}
        assert capsys.readouterr().out.splitlines()[1:] == [
            "2016-02-03\t1995-08-14\t2015-08-14\t2016-08-13\tOld Registrar\tDomain Admin, Example Corp",
            "2026-02-03\t1995-08-14\t\t\t\t",
            "2 record(s)",
        ]

    @pytest.mark.parametrize(
        "args, field",
        [
            (["*@example[.]com"], {"email": "*@example.com"}),
            (["Domain Admin"], {"owner": "Domain Admin"}),
            (["Example Corp", "--by", "company"], {"company": "Example Corp"}),
        ],
    )
    def test_reverse(self, launch, capsys, args, field):
        url, options = launch(
            ["reverse", "--page", "2"] + args,
            answer(
                {
                    "total_Result": 101,
                    "total_Pages": 2,
                    "current_Page": 2,
                    "whois_domains_historical": [
                        {
                            "domain_name": "example.net",
                            "create_date": "1995-08-14",
                            "expiry_date": "2027-08-13",
                            "name": "Domain Admin",
                            "email": "admin@example.com",
                            "company_name": "Example Corp",
                        }
                    ],
                }
            ),
        )
        assert url == API + "/v2.0/whois/reverse"
        assert options["params"] == {"mode": "mini", "page": 2, **field}
        assert capsys.readouterr().out.splitlines()[1:] == [
            "example.net\t1995-08-14\t2027-08-13\tDomain Admin, Example Corp, admin@example.com",
            "101 result(s), page 2 of 2",
        ]

    def test_dns(self, launch, capsys):
        url, options = launch(
            ["dns", "example.com", "--type", "a,mx"],
            answer(
                {
                    "totalRecords": 2,
                    "totalPages": 1,
                    "currentPage": 1,
                    "historicalDnsRecords": [
                        {
                            "dnsRecords": [
                                {
                                    "dnsType": "MX",
                                    "rawText": "example.com.\t3600\tIN\tMX\t10 mail.example.com.",
                                    "firstSeen": "2024-11-05",
                                    "lastSeen": "2026-12-28",
                                },
                                {
                                    "dnsType": "A",
                                    "rawText": "example.com.\t300\tIN\tA\t192.0.2.1",
                                    "firstSeen": None,
                                    "lastSeen": "2022-12-28",
                                },
                            ]
                        }
                    ],
                }
            ),
        )
        assert url == API + "/v2.4/dns/historical"
        assert options["params"] == {
            "domainName": "example.com",
            "type": "a,mx",
            "sort": "desc",
            "page": 1,
        }
        assert capsys.readouterr().out.splitlines()[1:] == [
            "2024-11-05\t2026-12-28\tMX\t10 mail.example.com.",
            "\t2022-12-28\tA\t192.0.2.1",
            "2 result(s), page 1 of 1",
        ]

    def test_subdomains(self, launch, capsys):
        url, options = launch(
            ["subdomains", "example.com"],
            answer(
                {
                    "current_page": 1,
                    "total_pages": 1,
                    "total_records": 1,
                    "subdomains": [
                        {
                            "subdomain": "www.example.com",
                            "first_seen": "2016-09-01",
                            "last_seen": "2026-12-20",
                            "inactive_from": "N/A",
                        }
                    ],
                }
            ),
        )
        assert url == API + "/v1.0/subdomains"
        assert options["params"] == {"domain": "example.com", "page": 1}
        assert capsys.readouterr().out.splitlines()[1:] == [
            "www.example.com\t2016-09-01\t2026-12-20\tN/A",
            "1 result(s), page 1 of 1",
        ]

    @pytest.mark.parametrize(
        "response, message",
        [
            (
                answer({"status": 401, "message": "Provided API key is invalid."}, status=401),
                "Provided API key is invalid.",
            ),
            (
                answer(
                    {"status": 429, "message": "Please slow down."},
                    status=429,
                    headers={"x-ratelimit-remaining-time": "41822000000"},
                ),
                "Please slow down. Retry after 42 seconds.",
            ),
            (answer("<html>Bad Gateway</html>", status=502), "Invalid HTTP code 502"),
            (requests.ConnectTimeout("testkey"), "Request failed (ConnectTimeout)"),
        ],
    )
    def test_error(self, launch, capsys, response, message):
        with pytest.raises(SystemExit) as e:
            launch(["whois", "example.com"], response)
        assert e.value.code == 1
        assert capsys.readouterr().out == f"Whoisfreaks error: {message}\n"
