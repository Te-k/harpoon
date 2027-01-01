#! /usr/bin/env python
import json
import sys

from harpoon.commands.base import Command
from harpoon.lib.utils import unbracket
from harpoon.lib.whoisfreaks import Whoisfreaks, WhoisfreaksError


class CommandWhoisfreaks(Command):
    """
    # Whoisfreaks

    **Query the Whoisfreaks API (https://whoisfreaks.com/documentation)**

    * Current WHOIS record of a domain: `harpoon whoisfreaks whois DOMAIN`
    * Past WHOIS records of a domain: `harpoon whoisfreaks history DOMAIN`
    * Domains registered with an email address or a registrant name:
      `harpoon whoisfreaks reverse QUERY` (`--by company` for a company,
      `--by keyword` for a text in the domain name)
    * DNS records of a domain since 2022: `harpoon whoisfreaks dns DOMAIN`
      (`--type a` or `--type mx,ns` for some types only)
    * Subdomains of a domain: `harpoon whoisfreaks subdomains DOMAIN`

    The last three show 100 results per page, use `--page 2` for the next ones.
    Requests use API credits: https://whoisfreaks.com/documentation/credit-usage
    """

    name = "whoisfreaks"
    description = "Request Whoisfreaks WHOIS, WHOIS history, reverse WHOIS, DNS history and subdomains"
    config = {"Whoisfreaks": ["key"]}

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help="Subcommand")
        parser_a = subparsers.add_parser("whois", help="Current WHOIS record of a domain")
        parser_a.add_argument("DOMAIN", help="Domain")
        parser_a.set_defaults(subcommand="whois")
        parser_b = subparsers.add_parser("history", help="Past WHOIS records of a domain")
        parser_b.add_argument("DOMAIN", help="Domain")
        parser_b.set_defaults(subcommand="history")
        parser_c = subparsers.add_parser(
            "reverse", help="Domains registered with an email address or a registrant name"
        )
        parser_c.add_argument(
            "QUERY", help="Email address (* matches any characters) or registrant name"
        )
        parser_c.add_argument(
            "--by",
            "-b",
            choices=["email", "owner", "company", "keyword"],
            help="What QUERY is (default: email if it contains @, owner otherwise)",
        )
        parser_c.set_defaults(subcommand="reverse")
        parser_d = subparsers.add_parser("dns", help="DNS records of a domain since 2022")
        parser_d.add_argument("DOMAIN", help="Domain")
        parser_d.add_argument(
            "--type", "-t", default="all", help="Record types, for example a or mx,ns (default all)"
        )
        parser_d.set_defaults(subcommand="dns")
        parser_e = subparsers.add_parser("subdomains", help="Subdomains of a domain")
        parser_e.add_argument("DOMAIN", help="Domain")
        parser_e.set_defaults(subcommand="subdomains")
        for p in (parser_c, parser_d, parser_e):
            p.add_argument(
                "--page", "-p", type=int, default=1, help="Page of 100 results to show (default 1)"
            )
        for p in (parser_a, parser_b, parser_c, parser_d, parser_e):
            p.add_argument("--json", "-j", action="store_true", help="Show the raw JSON answer")
        self.parser = parser

    def run(self, args, plugins):
        if "subcommand" not in args:
            self.parser.print_help()
            return
        client = Whoisfreaks(self._config_data["Whoisfreaks"]["key"])
        try:
            if args.subcommand == "whois":
                res = client.whois(unbracket(args.DOMAIN))
                show = self.show_whois
            elif args.subcommand == "history":
                res = client.whois_history(unbracket(args.DOMAIN))
                show = self.show_history
            elif args.subcommand == "reverse":
                field = args.by or ("email" if "@" in args.QUERY else "owner")
                res = client.reverse_whois(field, unbracket(args.QUERY), page=args.page)
                show = self.show_reverse
            elif args.subcommand == "dns":
                res = client.dns_history(unbracket(args.DOMAIN), types=args.type, page=args.page)
                show = self.show_dns
            else:
                res = client.subdomains(unbracket(args.DOMAIN), page=args.page)
                show = self.show_subdomains
        except WhoisfreaksError as e:
            print(f"Whoisfreaks error: {e.message}")
            sys.exit(1)
        if args.json:
            print(json.dumps(res, indent=4))
        else:
            show(res)

    def show_whois(self, res):
        registrar = res.get("domain_registrar") or {}
        registrant = res.get("registrant_contact") or {}
        abuse = res.get("abuse_contact") or {}
        for label, value in (
            ("Domain", res.get("domain_name")),
            ("Registered", res.get("domain_registered")),
            ("Registrar", registrar.get("registrar_name")),
            ("Registrant", self.join(registrant, "name", "company", "email_address", "country_name")),
            ("Created", res.get("create_date")),
            ("Updated", res.get("update_date")),
            ("Expires", res.get("expiry_date")),
            ("Name servers", ", ".join(res.get("name_servers") or [])),
            ("Status", ", ".join(res.get("domain_status") or [])),
            ("Abuse contact", abuse.get("email_address")),
            ("Record date", res.get("query_time")),
        ):
            # Fields without a value are left out of the answer
            if value:
                print(f"{label}:".ljust(15) + value)

    def show_history(self, res):
        self.print_row("Record date", "Created", "Updated", "Expires", "Registrar", "Registrant")
        for r in res["whois_domains_historical"]:
            self.print_row(
                (r.get("query_time") or "")[:10],
                r.get("create_date"),
                r.get("update_date"),
                r.get("expiry_date"),
                (r.get("domain_registrar") or {}).get("registrar_name"),
                self.join(r.get("registrant_contact") or {}, "name", "company", "email_address"),
            )
        print(f"{res['total_records']} record(s)")

    def show_reverse(self, res):
        self.print_row("Domain", "Created", "Expires", "Registrant")
        for r in res["whois_domains_historical"]:
            self.print_row(
                r["domain_name"],
                r.get("create_date"),
                r.get("expiry_date"),
                self.join(r, "name", "company_name", "email"),
            )
        self.print_page(res["total_Result"], res["current_Page"], res["total_Pages"])

    def show_dns(self, res):
        self.print_row("First seen", "Last seen", "Type", "Value")
        for entry in res["historicalDnsRecords"]:
            for r in entry["dnsRecords"]:
                # Zone file format: name, TTL, class, type and value
                value = r["rawText"].split("\t", 4)[-1]
                self.print_row(r.get("firstSeen"), r["lastSeen"], r["dnsType"], value)
        self.print_page(res["totalRecords"], res["currentPage"], res["totalPages"])

    def show_subdomains(self, res):
        self.print_row("Subdomain", "First seen", "Last seen", "Inactive from")
        for s in res["subdomains"]:
            self.print_row(
                s["subdomain"], s.get("first_seen"), s.get("last_seen"), s.get("inactive_from")
            )
        self.print_page(res["total_records"], res["current_page"], res["total_pages"])

    def join(self, record, *fields):
        """
        Values of the given fields, without the empty ones
        """
        return ", ".join(record[f] for f in fields if record.get(f))

    def print_row(self, *values):
        print("\t".join(v or "" for v in values))

    def print_page(self, total, page, pages):
        print(f"{total} result(s), page {page} of {pages}")
