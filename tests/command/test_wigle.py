from harpoon.commands.wigle import CommandWigle

from ..utils import launch_plugin


class TestCommandWigle:
    def test_ssid(self):
        launch_plugin(CommandWigle, ["wigle", "ssid", "linksys"])

    def test_address(self):
        launch_plugin(CommandWigle, ["wigle", "address", "Paris, France"])
