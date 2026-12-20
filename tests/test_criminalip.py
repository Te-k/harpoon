from unittest.mock import Mock, patch

import pytest

from harpoon.lib.criminalip import CriminalIP, CriminalIPError


def fake_response(status_code=200, json_data=None):
    response = Mock()
    response.status_code = status_code
    response.json.return_value = json_data if json_data is not None else {}
    return response


class TestCriminalIP:
    def setup_method(self):
        self.api = CriminalIP("key")

    @patch("harpoon.lib.criminalip.requests.get")
    def test_ip_report(self, get):
        get.return_value = fake_response(json_data={"status": 200, "ip": "1.1.1.1"})
        res = self.api.ip_report("1.1.1.1")
        assert res["ip"] == "1.1.1.1"
        get.assert_called_once_with(
            "https://api.criminalip.io/v1/asset/ip/report",
            params={"ip": "1.1.1.1", "full": "true"},
            headers=self.api.headers,
            timeout=60,
        )

    @patch("harpoon.lib.criminalip.requests.get")
    def test_api_error(self, get):
        get.return_value = fake_response(
            json_data={"status": 400, "message": "Invalid IP address"}
        )
        with pytest.raises(CriminalIPError) as error:
            self.api.ip_report("nope")
        assert error.value.message == "Invalid IP address"

    @patch("harpoon.lib.criminalip.requests.get")
    def test_invalid_key(self, get):
        get.return_value = fake_response(status_code=401)
        with pytest.raises(CriminalIPError):
            self.api.ip_report("1.1.1.1")

    @patch("harpoon.lib.criminalip.requests.post")
    def test_domain_scan(self, post):
        post.return_value = fake_response(
            json_data={"status": 200, "data": {"scan_id": "123"}}
        )
        res = self.api.domain_scan("example.com")
        assert res["data"]["scan_id"] == "123"
        post.assert_called_once_with(
            "https://api.criminalip.io/v1/domain/scan",
            params=None,
            files={"query": (None, "example.com")},
            headers=self.api.headers,
            timeout=60,
        )
