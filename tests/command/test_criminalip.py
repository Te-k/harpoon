from harpoon.commands.criminalip import CommandCriminalIP

from ..utils import launch_plugin


class TestCommandCriminalIP:
    def test_ip(self):
        launch_plugin(CommandCriminalIP, ["criminalip", "ip", "8.8.8.8"])

    def test_search(self):
        launch_plugin(CommandCriminalIP, ["criminalip", "search", "apache"])

    def test_exploit(self):
        launch_plugin(
            CommandCriminalIP, ["criminalip", "exploit", "CVE-2021-44228"]
        )

    def test_domain(self):
        launch_plugin(CommandCriminalIP, ["criminalip", "domain", "example.com"])

    def test_me(self):
        launch_plugin(CommandCriminalIP, ["criminalip", "me"])
