from harpoon.commands.internetdata import CommandInternetData
from harpoon.lib.internetdata import InternetData

from ..utils import launch_plugin

TOR = {
    "hostname": "exit.example.org",
    "is_tor": True,
    "is_relay": False,
    "is_anycast": False,
    "location": {"country": "DE"},
    "asn": {"asn": 64496, "name": "Example", "domain": "example.org", "prefix": "192.0.2.0/24"},
}
NO_DATA = {
    "hostname": "",
    "is_tor": False,
    "is_relay": False,
    "is_anycast": False,
    "location": {"country": ""},
    "asn": {"asn": 0, "name": "", "domain": "", "prefix": ""},
}


class TestCommandInternetData:
    def test_ip(self):
        launch_plugin(CommandInternetData, ["internetdata", "ip", "8.8.8.8"])

    def test_file(self, monkeypatch, tmp_path, capsys):
        answers = {"192.0.2.1": TOR, "198.51.100.1": NO_DATA}
        monkeypatch.setattr(InternetData, "get_infos", lambda self, ip: answers[ip])
        ips = tmp_path / "ips.txt"
        ips.write_text("192.0.2[.]1\n\n198.51.100.1\n")
        launch_plugin(CommandInternetData, ["internetdata", "file", str(ips), "--delay", "0"])
        assert capsys.readouterr().out.splitlines()[1:] == [
            "192.0.2.1;exit.example.org;DE;AS64496;Example;example.org;192.0.2.0/24;yes;no;no",
            "198.51.100.1;;;;;;;no;no;no",
        ]
