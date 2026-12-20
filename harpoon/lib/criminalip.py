import requests


class CriminalIPError(Exception):
    def __init__(self, message, status=None):
        self.message = message
        self.status = status
        Exception.__init__(self, message)


class CriminalIP(object):
    """
    Client for the Criminal IP API (https://www.criminalip.io/developer/api)
    """

    def __init__(self, key):
        self.key = key
        self.base_url = "https://api.criminalip.io"
        self.headers = {
            "x-api-key": key,
            "User-Agent": "harpoon (https://github.com/Te-k/harpoon)",
        }

    def _query(self, path, params=None, files=None, method="GET"):
        try:
            if method == "GET":
                r = requests.get(
                    self.base_url + path,
                    params=params,
                    headers=self.headers,
                    timeout=60,
                )
            else:
                r = requests.post(
                    self.base_url + path,
                    params=params,
                    files=files,
                    headers=self.headers,
                    timeout=60,
                )
        except requests.RequestException as e:
            raise CriminalIPError("Request failed: {}".format(e))
        if r.status_code == 401:
            raise CriminalIPError("Invalid API key")
        if r.status_code != 200:
            raise CriminalIPError(
                "API returned HTTP {}".format(r.status_code), status=r.status_code
            )
        try:
            res = r.json()
        except ValueError:
            raise CriminalIPError("Invalid JSON answer from the API")
        if isinstance(res, dict):
            status = res.get("status")
            if status is not None and str(status) != "200":
                raise CriminalIPError(
                    res.get("message", "Unknown API error"), status=status
                )
        return res

    def ip_report(self, ip, full=True):
        """
        Report on an IP address: scores, tags, open ports and vulnerabilities
        """
        return self._query(
            "/v1/asset/ip/report",
            {"ip": ip, "full": "true" if full else "false"},
        )

    def banner_search(self, query, offset=0):
        """
        Search the banners indexed by Criminal IP, filters are accepted
        """
        return self._query("/v1/banner/search", {"query": query, "offset": offset})

    def exploit_search(self, query, offset=0):
        """
        Search an exploit, for example by CVE ID
        """
        return self._query("/v1/exploit/search", {"query": query, "offset": offset})

    def domain_scan(self, domain):
        """
        Request a scan of a domain, returns a scan ID
        """
        return self._query(
            "/v1/domain/scan", files={"query": (None, domain)}, method="POST"
        )

    def domain_status(self, scan_id):
        """
        Status of a domain scan
        """
        return self._query("/v1/domain/status/{}".format(scan_id))

    def domain_report(self, scan_id):
        """
        Report of a domain scan
        """
        return self._query("/v2/domain/report/{}".format(scan_id))

    def user_me(self):
        """
        Information on the API key: account, credits, ...
        """
        return self._query("/v1/user/me", method="POST")
