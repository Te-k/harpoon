import json

from harpoon.commands.base import Command
from harpoon.lib.wigle import Wigle, WigleError


class CommandWigle(Command):
    """
    # WiGLE

    **Search the WiGLE wireless network database (https://wigle.net/)**

    WiGLE maps WiFi, Bluetooth and cell networks around the world. Queries
    need an API Name and an API Token, both available on your account page
    (https://wigle.net/account).

    * Search networks by SSID: `harpoon wigle ssid SSID`
    * Search networks by BSSID: `harpoon wigle bssid BSSID`
    * Get the details of a network: `harpoon wigle detail BSSID`
    * Get the coordinates of an address: `harpoon wigle address ADDRESS`
    """

    name = "wigle"
    description = "Search WiGLE wireless network database (https://wigle.net/)"
    config = {"WiGLE": ["name", "token"]}

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help="Subcommand")
        parser_a = subparsers.add_parser("ssid", help="Search networks by SSID")
        parser_a.add_argument("SSID", help="Network name (SSID)")
        parser_a.add_argument("--country", "-c", help="Limit to a country")
        parser_a.add_argument("--city", help="Limit to a city")
        parser_a.add_argument(
            "--encryption",
            "-e",
            help="Limit to an encryption type (None, WEP, WPA, WPA2, WPA3, Unknown)",
        )
        parser_a.add_argument(
            "--limit", "-l", type=int, default=25, help="Number of results (max 100)"
        )
        parser_a.add_argument(
            "--next", help="searchAfter value of a previous query to get the next page"
        )
        parser_a.add_argument(
            "--json", "-j", action="store_true", help="Show the raw JSON answer"
        )
        parser_a.set_defaults(subcommand="ssid")
        parser_b = subparsers.add_parser("bssid", help="Search networks by BSSID")
        parser_b.add_argument("BSSID", help="MAC address of the access point")
        parser_b.add_argument(
            "--limit", "-l", type=int, default=25, help="Number of results (max 100)"
        )
        parser_b.add_argument(
            "--next", help="searchAfter value of a previous query to get the next page"
        )
        parser_b.add_argument(
            "--json", "-j", action="store_true", help="Show the raw JSON answer"
        )
        parser_b.set_defaults(subcommand="bssid")
        parser_c = subparsers.add_parser(
            "detail", help="Get the details and observation records of a network"
        )
        parser_c.add_argument("BSSID", help="MAC address of the access point")
        parser_c.add_argument(
            "--json", "-j", action="store_true", help="Show the raw JSON answer"
        )
        parser_c.set_defaults(subcommand="detail")
        parser_d = subparsers.add_parser(
            "address", help="Get the coordinates of an address"
        )
        parser_d.add_argument("ADDRESS", help="Address to geocode")
        parser_d.add_argument(
            "--json", "-j", action="store_true", help="Show the raw JSON answer"
        )
        parser_d.set_defaults(subcommand="address")
        self.parser = parser

    def client(self):
        return Wigle(
            self._config_data["WiGLE"]["name"],
            self._config_data["WiGLE"]["token"],
        )

    def address_str(self, network):
        parts = [
            network.get("housenumber"),
            network.get("road"),
            network.get("city"),
            network.get("region"),
            network.get("postalcode"),
            network.get("country"),
        ]
        return " ".join([p for p in parts if p])

    def print_network(self, network):
        print(
            "[+] {} ({})".format(
                network.get("ssid") or "<hidden SSID>", network.get("netid")
            )
        )
        if network.get("type"):
            print("    Type: {}".format(network["type"]))
        if network.get("encryption"):
            print("    Encryption: {}".format(network["encryption"]))
        if network.get("channel") is not None:
            print("    Channel: {}".format(network["channel"]))
        if network.get("trilat") is not None and network.get("trilong") is not None:
            print(
                "    Position: {}, {}".format(network["trilat"], network["trilong"])
            )
        address = self.address_str(network)
        if address:
            print("    Address: {}".format(address))
        if network.get("firsttime"):
            print(
                "    First seen: {} / last seen: {}".format(
                    network["firsttime"], network.get("lasttime")
                )
            )

    def print_networks(self, res, raw):
        if raw:
            print(json.dumps(res, indent=4))
            return
        print(
            "{}/{} network(s) found".format(
                res.get("resultCount", 0), res.get("totalResults", 0)
            )
        )
        for network in res.get("results") or []:
            self.print_network(network)
        if res.get("searchAfter"):
            print("Next page: --next {}".format(res["searchAfter"]))

    def print_details(self, res, raw):
        if raw:
            print(json.dumps(res, indent=4))
            return
        for network in res.get("results") or []:
            self.print_network(network)
            locations = network.get("locationData") or []
            if locations:
                print("    Observations ({}):".format(len(locations)))
                for loc in locations:
                    print(
                        "      {} at {}, {}".format(
                            loc.get("time", "?"),
                            loc.get("latitude"),
                            loc.get("longitude"),
                        )
                    )

    def print_addresses(self, res, raw):
        if raw:
            print(json.dumps(res, indent=4))
            return
        for r in res.get("results") or []:
            print("[+] {}".format(r.get("display_name")))
            print("    Position: {}, {}".format(r.get("lat"), r.get("lon")))

    def run(self, args, plugins):
        if "subcommand" not in args:
            self.parser.print_help()
            return
        wigle = self.client()
        try:
            if args.subcommand == "ssid":
                res = wigle.network_search(
                    ssid=args.SSID,
                    country=args.country,
                    city=args.city,
                    encryption=args.encryption,
                    results_per_page=args.limit,
                    search_after=args.next,
                )
                self.print_networks(res, args.json)
            elif args.subcommand == "bssid":
                res = wigle.network_search(
                    netid=args.BSSID,
                    results_per_page=args.limit,
                    search_after=args.next,
                )
                self.print_networks(res, args.json)
            elif args.subcommand == "detail":
                res = wigle.network_detail(args.BSSID)
                self.print_details(res, args.json)
            elif args.subcommand == "address":
                res = wigle.geocode(args.ADDRESS)
                self.print_addresses(res, args.json)
            else:
                self.parser.print_help()
        except WigleError as e:
            print("WiGLE error: {}".format(e.message))
