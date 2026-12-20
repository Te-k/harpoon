#! /usr/bin/env python
import json
import sys

from harpoon.commands.base import Command
from harpoon.lib.criminalip import CriminalIP, CriminalIPError
from harpoon.lib.utils import unbracket


class CommandCriminalIP(Command):
    """
    # Criminal IP

    **Query the Criminal IP API (https://www.criminalip.io/)**

    * Report on an IP address: `harpoon criminalip ip IP`
    * Search in the indexed banners: `harpoon criminalip search QUERY`
    * Search an exploit: `harpoon criminalip exploit QUERY`
    * Request a scan of a domain: `harpoon criminalip domain DOMAIN`
    * Check the status of a domain scan: `harpoon criminalip status SCAN_ID`
    * Get the report of a domain scan: `harpoon criminalip report SCAN_ID`
    * Information on your API key: `harpoon criminalip me`
    """

    name = "criminalip"
    description = "Request Criminal IP API"
    config = {"CriminalIP": ["key"]}

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help="Subcommand")
        parser_a = subparsers.add_parser("ip", help="Report on an IP address")
        parser_a.add_argument("IP", help="IP address")
        parser_a.add_argument(
            "--summary",
            "-s",
            action="store_true",
            help="Only request the summary of the report (up to 20 entries per section)",
        )
        parser_a.add_argument(
            "--json", "-j", action="store_true", help="Display the raw JSON answer"
        )
        parser_a.set_defaults(subcommand="ip")
        parser_b = subparsers.add_parser(
            "search", help="Search in the indexed banners"
        )
        parser_b.add_argument(
            "QUERY",
            help="Search query, filters are accepted "
            "(see https://www.criminalip.io/developer/filters-and-tags/filters)",
        )
        parser_b.add_argument(
            "--offset",
            "-o",
            type=int,
            default=0,
            help="Offset of the results, 100 results are returned per request (default: 0)",
        )
        parser_b.add_argument(
            "--json", "-j", action="store_true", help="Display the raw JSON answer"
        )
        parser_b.set_defaults(subcommand="search")
        parser_c = subparsers.add_parser("exploit", help="Search an exploit")
        parser_c.add_argument("QUERY", help="Search query, for example a CVE ID")
        parser_c.add_argument(
            "--offset",
            "-o",
            type=int,
            default=0,
            help="Offset of the results, 10 results are returned per request (default: 0)",
        )
        parser_c.set_defaults(subcommand="exploit")
        parser_d = subparsers.add_parser("domain", help="Request a scan of a domain")
        parser_d.add_argument("DOMAIN", help="Domain")
        parser_d.set_defaults(subcommand="domain")
        parser_e = subparsers.add_parser(
            "status", help="Status of a domain scan"
        )
        parser_e.add_argument("SCAN_ID", help="Scan ID")
        parser_e.set_defaults(subcommand="status")
        parser_f = subparsers.add_parser("report", help="Report of a domain scan")
        parser_f.add_argument("SCAN_ID", help="Scan ID")
        parser_f.set_defaults(subcommand="report")
        parser_g = subparsers.add_parser("me", help="Information on your API key")
        parser_g.set_defaults(subcommand="me")
        self.parser = parser

    def print_json(self, res):
        print(json.dumps(res, sort_keys=True, indent=4))

    @staticmethod
    def get_data(res):
        """
        Unwrap the data field used by most of the API answers
        """
        if isinstance(res, dict) and isinstance(res.get("data"), dict):
            return res["data"]
        return res

    def print_ip(self, res):
        entries = res if isinstance(res, list) else [res]
        for entry in entries:
            data = self.get_data(entry)
            if not isinstance(data, dict):
                self.print_json(entry)
                continue
            lines = []
            if "ip" in data:
                lines.append("IP: {}".format(data["ip"]))
            score = data.get("score")
            if isinstance(score, dict):
                scores = [
                    "{} {}".format(k, score[k])
                    for k in ("inbound", "outbound")
                    if k in score
                ]
                if scores:
                    lines.append("Score: {}".format(" / ".join(scores)))
            tags = data.get("tags")
            if isinstance(tags, dict):
                active = sorted([t for t, v in tags.items() if v])
                if active:
                    lines.append("Tags: {}".format(", ".join(active)))
            vpn = data.get("vpn")
            if isinstance(vpn, dict):
                for v in vpn.get("data") or []:
                    if isinstance(v, dict) and v.get("vpn_name"):
                        lines.append(
                            "VPN: {} ({})".format(
                                v["vpn_name"], v.get("vpn_url", "")
                            )
                        )
            ports = data.get("port")
            if isinstance(ports, dict) and ports.get("data"):
                lines.append("Open ports ({}):".format(ports.get("count", "")))
                for p in ports["data"]:
                    if not isinstance(p, dict):
                        continue
                    lines.append(
                        "  {}/{} {}{}{}".format(
                            p.get("open_port_no", "?"),
                            p.get("socket", "") or p.get("protocol", ""),
                            p.get("app_name", ""),
                            " " + p["app_version"] if p.get("app_version") else "",
                            " (vulnerable)" if p.get("is_vulnerability") else "",
                        )
                    )
            vulns = data.get("vulnerability")
            if isinstance(vulns, dict) and vulns.get("data"):
                lines.append("Vulnerabilities ({}):".format(vulns.get("count", "")))
                for v in vulns["data"]:
                    if isinstance(v, dict):
                        lines.append(
                            "  {} CVSSv3 {} - {} {}".format(
                                v.get("cve_id", ""),
                                v.get("cvssv3_score", ""),
                                v.get("app_name", ""),
                                v.get("app_version", ""),
                            )
                        )
            related = []
            for name in (
                "whois",
                "hostname",
                "domain",
                "ids",
                "ip_category",
                "webcam",
                "honeypot",
                "mobile",
            ):
                field = data.get(name)
                if isinstance(field, dict) and field.get("count"):
                    related.append("{} ({})".format(name, field["count"]))
            if related:
                lines.append("Related data: {}".format(", ".join(related)))
            if lines:
                print("\n".join(lines))
                print("")
            else:
                self.print_json(entry)

    def print_search(self, res):
        data = self.get_data(res)
        results = data.get("result") if isinstance(data, dict) else None
        if not isinstance(results, list):
            self.print_json(res)
            return
        for r in results:
            if not isinstance(r, dict):
                continue
            print(
                "{}:{}\t{}\t{} {}\t{}\t{}".format(
                    r.get("ip_address", ""),
                    r.get("open_port_no", ""),
                    r.get("service_name", ""),
                    r.get("product", ""),
                    r.get("product_version", ""),
                    r.get("country", ""),
                    r.get("score", ""),
                )
            )
        print("{} result(s)".format(len(results)))

    def print_me(self, res):
        data = self.get_data(res)
        if not isinstance(data, dict):
            self.print_json(res)
            return
        found = False
        for key in ("email", "name", "plan", "last_access_date", "max_search"):
            if key in data:
                print("{}: {}".format(key, data[key]))
                found = True
        if not found:
            self.print_json(res)

    def run(self, args, plugins):
        api = CriminalIP(self._config_data["CriminalIP"]["key"])
        if "subcommand" not in args:
            self.parser.print_help()
            return
        try:
            if args.subcommand == "ip":
                res = api.ip_report(unbracket(args.IP), full=not args.summary)
                if args.json:
                    self.print_json(res)
                else:
                    self.print_ip(res)
            elif args.subcommand == "search":
                res = api.banner_search(args.QUERY, offset=args.offset)
                if args.json:
                    self.print_json(res)
                else:
                    self.print_search(res)
            elif args.subcommand == "exploit":
                self.print_json(api.exploit_search(args.QUERY, offset=args.offset))
            elif args.subcommand == "domain":
                res = api.domain_scan(unbracket(args.DOMAIN))
                data = self.get_data(res)
                scan_id = data.get("scan_id") if isinstance(data, dict) else None
                if scan_id:
                    print("Domain scan requested, scan ID: {}".format(scan_id))
                    print(
                        "Check its status with: harpoon criminalip status {}".format(
                            scan_id
                        )
                    )
                    print(
                        "Get its report with: harpoon criminalip report {}".format(
                            scan_id
                        )
                    )
                else:
                    self.print_json(res)
            elif args.subcommand == "status":
                self.print_json(api.domain_status(args.SCAN_ID))
            elif args.subcommand == "report":
                self.print_json(api.domain_report(args.SCAN_ID))
            elif args.subcommand == "me":
                self.print_me(api.user_me())
            else:
                self.parser.print_help()
        except CriminalIPError as e:
            print("Criminal IP error: {}".format(e.message))
            sys.exit(1)

    def intel_ip(self, query, data):
        print("[+] Checking Criminal IP...")
        api = CriminalIP(self._config_data["CriminalIP"]["key"])
        try:
            res = api.ip_report(unbracket(query), full=False)
        except CriminalIPError:
            return
        entries = res if isinstance(res, list) else [res]
        for entry in entries:
            report = self.get_data(entry)
            if not isinstance(report, dict):
                continue
            ports = report.get("port")
            if isinstance(ports, dict):
                for p in ports.get("data") or []:
                    if isinstance(p, dict) and p.get("open_port_no"):
                        data["ports"].append(
                            {
                                "port": p["open_port_no"],
                                "source": "Criminal IP",
                                "info": "{} {}".format(
                                    p.get("app_name", ""),
                                    p.get("app_version", ""),
                                ).strip(),
                            }
                        )
            score = report.get("score")
            if isinstance(score, dict):
                data["reports"].append(
                    {
                        "date": None,
                        "source": "Criminal IP",
                        "title": "Score inbound {} / outbound {}".format(
                            score.get("inbound", ""), score.get("outbound", "")
                        ),
                        "url": "https://www.criminalip.io/asset/report/{}".format(
                            query
                        ),
                    }
                )
