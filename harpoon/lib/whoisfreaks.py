import requests


class WhoisfreaksError(Exception):
    def __init__(self, message):
        self.message = message
        Exception.__init__(self, message)


class Whoisfreaks:
    """
    Client for the Whoisfreaks API (https://whoisfreaks.com/documentation)
    """

    def __init__(self, key):
        self.base_url = "https://api.whoisfreaks.com"
        # The key is sent in a header to keep it out of the URLs
        self.headers = {
            "X-API-KEY": key,
            "User-Agent": "harpoon (https://github.com/Te-k/harpoon)",
        }

    def _get(self, path, params):
        try:
            r = requests.get(
                self.base_url + path, params=params, headers=self.headers, timeout=120
            )
        except requests.RequestException as e:
            # Only the type of the error, its text can include the headers
            raise WhoisfreaksError(f"Request failed ({type(e).__name__})")
        # WHOIS lookups also answer 206 (partial record) and 210 (cached record)
        if r.status_code not in (200, 206, 210):
            raise WhoisfreaksError(self._error_message(r))
        return r.json()

    def _error_message(self, r):
        try:
            message = r.json()["message"]
        except (ValueError, KeyError, TypeError):
            message = f"Invalid HTTP code {r.status_code}"
        if r.status_code == 429:
            # Time before the limit is reset, in nanoseconds
            wait = r.headers.get("x-ratelimit-remaining-time", "")
            if wait.isdigit():
                message += f" Retry after {int(wait) // 10**9 + 1} seconds."
        return message

    def whois(self, domain):
        """
        Current WHOIS record of a domain
        """
        return self._get("/v2.0/whois/live", {"domainName": domain})

    def whois_history(self, domain):
        """
        All the WHOIS records of a domain, in one answer
        """
        return self._get("/v2.0/whois/history", {"domainName": domain})

    def reverse_whois(self, field, value, page=1):
        """
        Domains with a matching WHOIS record, 100 per page
        The field is email, owner, company or keyword (text in the domain name)
        """
        return self._get(
            "/v2.0/whois/reverse", {field: value, "mode": "mini", "page": page}
        )

    def dns_history(self, domain, types="all", page=1):
        """
        DNS records of a domain since 2022, last seen first, 100 per page
        """
        return self._get(
            "/v2.4/dns/historical",
            {"domainName": domain, "type": types, "sort": "desc", "page": page},
        )

    def subdomains(self, domain, page=1):
        """
        Subdomains of a domain, 100 per page
        """
        return self._get("/v1.0/subdomains", {"domain": domain, "page": page})
