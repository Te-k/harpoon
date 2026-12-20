import requests


class WigleError(Exception):
    def __init__(self, message, status=None):
        self.message = message
        self.status = status
        Exception.__init__(self, message)


class Wigle:
    """
    Client for the WiGLE API (https://api.wigle.net/swagger.json)

    The API uses basic authentication with the API Name and API Token of a
    WiGLE account. Both are available on https://wigle.net/account
    """

    def __init__(self, name, token):
        self.base_url = "https://api.wigle.net/api/v2/"
        self.auth = (name, token)
        self.headers = {"User-Agent": "harpoon (https://github.com/Te-k/harpoon)"}

    def _get(self, path, params=None):
        params = {k: v for k, v in (params or {}).items() if v is not None}
        r = requests.get(
            self.base_url + path,
            params=params,
            auth=self.auth,
            headers=self.headers,
            timeout=30,
        )
        if r.status_code == 401:
            raise WigleError(
                "Authentication failed, check the API name and token", r.status_code
            )
        if r.status_code == 403:
            raise WigleError("Not allowed with this API subscription", r.status_code)
        if r.status_code == 404:
            raise WigleError("No matching record found", r.status_code)
        if r.status_code == 429:
            raise WigleError("Too many queries today", r.status_code)
        if r.status_code != 200:
            raise WigleError(
                "Invalid HTTP code {}".format(r.status_code), r.status_code
            )
        data = r.json()
        if data.get("success") is False:
            raise WigleError(data.get("message") or "The WiGLE API returned an error")
        return data

    def network_search(
        self,
        ssid=None,
        netid=None,
        country=None,
        city=None,
        encryption=None,
        results_per_page=25,
        search_after=None,
    ):
        """
        Search the WiFi networks of the WiGLE database
        """
        return self._get(
            "network/search",
            {
                "ssid": ssid,
                "netid": netid,
                "country": country,
                "city": city,
                "encryption": encryption,
                "resultsPerPage": results_per_page,
                "searchAfter": search_after,
            },
        )

    def network_detail(self, netid):
        """
        Get the details and observation records of a WiFi network
        """
        return self._get("network/detail", {"netid": netid})

    def geocode(self, address):
        """
        Get the coordinates of an address (through OpenStreetMap nominatim)
        """
        return self._get("network/geocode", {"addresscode": address})
