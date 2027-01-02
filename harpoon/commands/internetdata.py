#! /usr/bin/env python
import json
import os
import sys
import time

from harpoon.commands.base import Command
from harpoon.lib.internetdata import InternetData, InternetDataError
from harpoon.lib.utils import unbracket


class CommandInternetData(Command):
    """
    # InternetData

    **Query the InternetData API (https://docs.internetdata.io/api)**

    * Country, AS, hostname, and if it's Tor, a privacy relay or anycast:
      `harpoon internetdata ip IP`
    * Same for a list of IPs in a file: `harpoon internetdata file FILE`

    Works without an API key. With one in the configuration, the ip subcommand
    also shows the other fields of the key's plan.
    """

    name = "internetdata"
    description = "Request InternetData information"
    config = {"InternetData": []}

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help="Subcommand")
        parser_a = subparsers.add_parser("ip", help="Information on an IP")
        parser_a.add_argument("IP", help="IP address")
        parser_a.set_defaults(subcommand="ip")
        parser_b = subparsers.add_parser("file", help="Information on a list of IPs")
        parser_b.add_argument("FILE", help="Filename")
        parser_b.add_argument(
            "--delay",
            "-d",
            type=int,
            default=1,
            help="Delay between two queries in seconds",
        )
        parser_b.set_defaults(subcommand="file")
        self.parser = parser

    def csv_line(self, ip, infos):
        asn = infos.get("asn", {})
        return ";".join(
            [
                ip,
                infos.get("hostname", ""),
                infos.get("location", {}).get("country", ""),
                "AS{}".format(asn["asn"]) if asn.get("asn") else "",
                asn.get("name", ""),
                asn.get("domain", ""),
                asn.get("prefix", ""),
                "yes" if infos.get("is_tor") else "no",
                "yes" if infos.get("is_relay") else "no",
                "yes" if infos.get("is_anycast") else "no",
            ]
        )

    def run(self, args, plugins):
        key = None
        if "InternetData" in self._config_data:
            key = self._config_data["InternetData"].get("key", "") or None
        internetdata = InternetData(key=key)
        if "subcommand" in args:
            if args.subcommand == "ip":
                try:
                    infos = internetdata.get_infos(unbracket(args.IP))
                except InternetDataError as e:
                    print("InternetData error: {}".format(e.message))
                    sys.exit(1)
                print(
                    json.dumps(
                        infos,
                        sort_keys=True,
                        indent=4,
                        separators=(",", ": "),
                        ensure_ascii=False,
                    )
                )
            elif args.subcommand == "file":
                if not os.path.isfile(args.FILE):
                    print("This file does not exist")
                    sys.exit(1)
                with open(args.FILE) as f:
                    ips = [unbracket(d.strip()) for d in f if d.strip()]
                print("IP;Hostname;Country;ASN;AS Name;AS Domain;AS Route;Tor;Relay;Anycast")
                for i, ip in enumerate(ips):
                    try:
                        print(self.csv_line(ip, internetdata.get_infos(ip)))
                    except InternetDataError as e:
                        print("{};{}".format(ip, e.message))
                    if i < len(ips) - 1:
                        time.sleep(args.delay)
        else:
            self.parser.print_help()
