import requests


class InternetDataError(Exception):
    def __init__(self, message):
        self.message = message
        Exception.__init__(self, message)


class InternetData(object):
    """
    Client for the InternetData lookup API (https://docs.internetdata.io/api)
    """

    def __init__(self, key=None):
        self.base_url = "https://api.internetdata.io/"
        self.headers = {"User-Agent": "harpoon (https://github.com/Te-k/harpoon)"}
        if key:
            self.headers["Authorization"] = "Bearer {}".format(key)

    def get_infos(self, ip):
        r = requests.get(self.base_url + ip, headers=self.headers, timeout=30)
        if r.status_code != 200:
            try:
                message = r.json()["error"]
            except (ValueError, KeyError, TypeError):
                message = "Invalid HTTP code {}".format(r.status_code)
            raise InternetDataError(message)
        return r.json()
