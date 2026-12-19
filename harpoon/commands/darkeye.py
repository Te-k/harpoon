#! /usr/bin/env python
import json
import os
import sys
from datetime import datetime

from harpoon.commands.base import Command
from harpoon.lib.darkeye import BREACH_HOUSE, HIBR, DarkEye
from harpoon.lib.utils import unbracket


class CommandDarkEye(Command):
    """
    # DarkEye

    **Search DarkEye (https://darkeye.io) data on a domain or an email address**

    Queries the two DarkEye products that have a public API:
    * HaveIBeenRansom (ransomware leaks, data breaches and leaks):
      https://haveibeenransom.com/howapi
    * Breach House (ransomware victims, breaches, leads and stealer logs):
      https://breach.house

    Each product has its own key. Set one or both in the configuration;
    a product without a key is skipped. Every record shows which product
    it comes from and its category.

    * Search a domain: `harpoon darkeye domain DOMAIN`
    * Search an email address: `harpoon darkeye email EMAIL`
    * Search a list of domains or email addresses in a file: `harpoon darkeye file FILE`
    * See raw JSON output: `harpoon darkeye domain -j DOMAIN`
    """

    name = "darkeye"
    description = "Search DarkEye (HaveIBeenRansom and Breach House) for a domain or an email"
    config = {"DarkEye": []}

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help="Subcommand")
        parser_a = subparsers.add_parser("domain", help="Search a domain")
        parser_a.add_argument("DOMAIN", help="Domain")
        parser_a.add_argument("--json", "-j", action="store_true", help="Show the raw JSON output")
        parser_a.set_defaults(subcommand="domain")
        parser_b = subparsers.add_parser("email", help="Search an email address")
        parser_b.add_argument("EMAIL", help="Email address")
        parser_b.add_argument("--json", "-j", action="store_true", help="Show the raw JSON output")
        parser_b.set_defaults(subcommand="email")
        parser_c = subparsers.add_parser(
            "file", help="Search a list of domains or email addresses from a file"
        )
        parser_c.add_argument("FILE", help="File with one domain or email address per line")
        parser_c.set_defaults(subcommand="file")
        for p in (parser_a, parser_b, parser_c):
            p.add_argument(
                "--max-pages",
                "-m",
                type=int,
                default=5,
                help="Maximum number of HaveIBeenRansom result pages per search (default 5)",
            )
        self.parser = parser

    @property
    def config_needed(self):
        return True

    def test_config(self):
        """
        At least one of the two product keys is needed
        """
        if "DarkEye" not in self._config_data:
            return False
        conf = self._config_data["DarkEye"]
        return bool(conf.get("hibr_key", "").strip() or conf.get("breach_house_key", "").strip())

    def client(self, max_pages=5):
        conf = self._config_data["DarkEye"]
        return DarkEye(
            hibr_key=conf.get("hibr_key", ""),
            breach_house_key=conf.get("breach_house_key", ""),
            max_pages=max_pages,
        )

    def record_line(self, r):
        infos = [r["category"]]
        if r["group"]:
            infos.append("group: {}".format(r["group"]))
        if r["country"]:
            infos.append("country: {}".format(r["country"]))
        return "[{}] {} - {} ({})".format(
            r["discovered"] or "date unknown",
            r["product"],
            r["title"] or r["website"] or r["id"],
            ", ".join(infos),
        )

    def display(self, res):
        for e in res["errors"]:
            print("{} query failed: {}".format(e["product"], e["error"]))
        if len(res["records"]) == 0:
            if len(res["products"]) > 0:
                print("Nothing found in {}".format(" and ".join(res["products"])))
            return
        print("{} record(s) found:".format(len(res["records"])))
        for r in res["records"]:
            print(self.record_line(r))
        if res["truncated"]:
            print("More results exist (raise --max-pages for HaveIBeenRansom)")

    def run(self, args, plugins):
        if "subcommand" not in args:
            self.parser.print_help()
            return
        if args.max_pages < 1:
            print("--max-pages must be 1 or more")
            sys.exit(1)
        darkeye = self.client(args.max_pages)
        if args.subcommand in ("domain", "email"):
            value = unbracket(args.DOMAIN) if args.subcommand == "domain" else args.EMAIL
            try:
                res = darkeye.search(value, args.subcommand)
            except ValueError as e:
                print("Invalid {}: {}".format(args.subcommand, e))
                sys.exit(1)
            if args.json:
                print(json.dumps(res, indent=4))
            else:
                self.display(res)
            if len(res["products"]) == 0:
                sys.exit(1)
        elif args.subcommand == "file":
            if not os.path.isfile(args.FILE):
                print("This file does not exist")
                sys.exit(1)
            with open(args.FILE) as f:
                values = [d.strip() for d in f.read().split("\n") if d.strip()]
            print("Query;Product;Category;Title;Website;Group;Country;Discovered;Error")
            for v in values:
                kind = "email" if "@" in v else "domain"
                value = unbracket(v) if kind == "domain" else v
                try:
                    res = darkeye.search(value, kind)
                except ValueError as e:
                    print("{};;;;;;;;{}".format(v, e))
                    continue
                for e in res["errors"]:
                    print("{};{};;;;;;;{}".format(res["query"], e["product"], e["error"]))
                for r in res["records"]:
                    print(
                        ";".join(
                            [res["query"], r["product"], r["category"]]
                            + [
                                r[k].replace(";", ",")
                                for k in ("title", "website", "group", "country", "discovered")
                            ]
                            + [""]
                        )
                    )
        else:
            self.parser.print_help()

    def intel_domain(self, query, data):
        print("[+] Checking DarkEye...")
        try:
            res = self.client().search(query, "domain")
        except ValueError:
            return
        for e in res["errors"]:
            print("DarkEye {} query failed: {}".format(e["product"], e["error"]))
        links = {HIBR: "https://haveibeenransom.com", BREACH_HOUSE: "https://breach.house"}
        for r in res["records"]:
            try:
                date = datetime.strptime(r["discovered"], "%Y-%m-%d")
            except ValueError:
                date = ""
            data["reports"].append(
                {
                    "date": date,
                    "title": "{} {}: {}{}".format(
                        r["product"],
                        r["category"],
                        r["title"] or r["website"] or r["id"],
                        " (group: {})".format(r["group"]) if r["group"] else "",
                    ),
                    "url": links[r["product"]],
                    "source": "DarkEye",
                }
            )
