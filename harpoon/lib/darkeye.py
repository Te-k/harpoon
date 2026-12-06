import json
import re
import unicodedata
from urllib.parse import quote, urlsplit

import requests

HIBR = "HaveIBeenRansom"
BREACH_HOUSE = "Breach House"

# HaveIBeenRansom labels each source with a leak_type; anything else is a leak
HIBR_CATEGORIES = {"ransomware_leak": "ransomware", "traditional_breach": "breach"}
# Breach House returns one section per source
BREACH_HOUSE_CATEGORIES = {
    "ransomware": "ransomware",
    "breaches": "breach",
    "leads": "leads",
    "stealers": "stealer",
}

MAX_TEXT = 512
MATCH_TEXT = 4000


class DarkEyeError(Exception):
    def __init__(self, message):
        self.message = message
        Exception.__init__(self, message)


def clean_text(value, limit=MAX_TEXT):
    """
    Single-line printable text, or "" for anything that is not text or a number
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    normalized = unicodedata.normalize("NFKC", str(value))
    printable = "".join(
        " " if ch.isspace() else ch
        for ch in normalized
        if ch.isspace() or unicodedata.category(ch)[0] != "C"
    )
    return " ".join(printable.split())[:limit]


def normalize_domain(value):
    if not isinstance(value, str):
        raise ValueError("not a domain")
    try:
        domain = value.strip().lower().rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("not a domain")
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit():
        raise ValueError("not a domain")
    for label in labels:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("not a domain")
    return domain


def normalize_email(value):
    if not isinstance(value, str):
        raise ValueError("not an email address")
    email = value.strip().lower()
    local, _, domain = email.rpartition("@")
    if not local or any(ch.isspace() for ch in email):
        raise ValueError("not an email address")
    normalize_domain(domain)
    return email


def mentions_email(texts, email):
    # "bob@example.com" must not match "xbob@example.com" or "bob@example.com.au"
    pattern = r"(?<![\w.+%@-])" + re.escape(email) + r"(?![\w@+-]|\.\w)"
    return any(re.search(pattern, text, re.IGNORECASE) for text in texts)


def matches_domain(record, domain):
    website = record["website"]
    if website:
        try:
            parsed = urlsplit(website if "://" in website else "//" + website)
            host = normalize_domain(parsed.hostname)
        except ValueError:
            return False
        return host == domain or host.endswith("." + domain)
    pattern = r"(?<![\w-])" + re.escape(domain) + r"(?![\w-]|\.\w)"
    return re.search(pattern, record["title"].lower()) is not None


def build_record(product, category, item):
    """
    Listing metadata only; nothing else in the item is read
    """
    return {
        "product": product,
        "category": category,
        "id": clean_text(item.get("id_source") or item.get("victim_id") or item.get("id")),
        "title": clean_text(item.get("post_title") or item.get("name")),
        "website": clean_text(item.get("website")),
        "group": clean_text(item.get("group_name")),
        "country": clean_text(item.get("country")),
        "discovered": clean_text(item.get("discovered"))[:10],
    }


def usable_key(raw):
    """
    The key, or None when it is unset or holds anything but visible ASCII
    """
    if not isinstance(raw, str):
        return None
    key = raw.strip()
    if not key or any(ord(ch) < 33 or ord(ch) > 126 for ch in key):
        return None
    return key


class DarkEye:
    """
    Client for the DarkEye products with a public API (https://darkeye.io)

    HaveIBeenRansom (ransomware leaks, data breaches and leaks):
    https://haveibeenransom.com/howapi
    Breach House (ransomware victims, breaches, leads and stealer logs):
    https://breach.house

    Each product has its own optional key and a product without a key is not
    queried. Each key is only sent to its own host.
    """

    def __init__(
        self,
        hibr_key=None,
        breach_house_key=None,
        max_pages=5,
        limit=25,
        hibr_url="https://haveibeenransom.com",
        breach_house_url="https://breach.house",
        timeout=30,
    ):
        self.keys = {HIBR: usable_key(hibr_key), BREACH_HOUSE: usable_key(breach_house_key)}
        self.max_pages = max_pages
        self.limit = limit
        self.hibr_url = hibr_url.rstrip("/")
        self.breach_house_url = breach_house_url.rstrip("/")
        self.timeout = timeout

    @property
    def products(self):
        return [product for product, key in self.keys.items() if key]

    def search(self, value, kind):
        """
        Look up one email (kind="email") or domain (kind="domain") in every
        product with a key. Return a dict with the records, the products that
        answered, the errors per product and whether the results were truncated.
        """
        if kind == "domain":
            term = normalize_domain(value)
        elif kind == "email":
            term = normalize_email(value)
        else:
            raise ValueError("unsupported type: {}".format(kind))
        fetchers = {HIBR: self._hibr, BREACH_HOUSE: self._breach_house}
        result = {
            "provider": "DarkEye",
            "query": term,
            "type": kind,
            "products": [],
            "errors": [],
            "truncated": False,
            "records": [],
        }
        for product in self.products:
            try:
                # One session per product, and trust_env=False keeps a .netrc
                # from replacing the key
                with requests.Session() as session:
                    session.trust_env = False
                    records, truncated = fetchers[product](session, term, kind, self.keys[product])
            except DarkEyeError as e:
                result["errors"].append({"product": product, "error": e.message})
            else:
                result["products"].append(product)
                result["records"].extend(records)
                result["truncated"] = result["truncated"] or truncated
        return result

    def _get(self, session, url, key, params=None):
        try:
            r = session.get(
                url,
                params=params,
                headers={
                    "Authorization": "Bearer {}".format(key),
                    "Accept": "application/json",
                    "User-Agent": "harpoon (https://github.com/Te-k/harpoon)",
                },
                timeout=self.timeout,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            raise DarkEyeError("request failed ({})".format(type(e).__name__))
        if r.status_code in (401, 403):
            raise DarkEyeError("HTTP {} (check the API key and plan)".format(r.status_code))
        if r.status_code == 429:
            raise DarkEyeError("HTTP 429 (rate or daily limit reached)")
        if r.status_code != 200:
            raise DarkEyeError("HTTP {}".format(r.status_code))
        try:
            data = r.json()
        except ValueError:
            raise DarkEyeError("invalid JSON response")
        if not isinstance(data, dict) or data.get("success") is False or "error" in data:
            raise DarkEyeError("unexpected response")
        return data

    def _hibr(self, session, term, kind, key):
        base = "{}/api/metadata/{}/{}".format(self.hibr_url, kind, quote(term, safe=""))
        records = []
        seen = set()
        for page in range(1, self.max_pages + 1):
            data = self._get(session, base if page == 1 else "{}/{}".format(base, page), key)
            items = data.get("sources") if "sources" in data else data.get("results")
            has_next = data.get("has_next")
            if has_next is None and isinstance(data.get("pagination"), dict):
                has_next = data["pagination"].get("has_next")
            if (
                not isinstance(items, list)
                or not isinstance(has_next, bool)
                or any(not isinstance(item, dict) for item in items)
            ):
                raise DarkEyeError("unexpected response")
            for item in items:
                category = HIBR_CATEGORIES.get(clean_text(item.get("leak_type")), "leak")
                record = build_record(HIBR, category, item)
                if not any(record[name] for name in ("id", "title", "website")):
                    raise DarkEyeError("unexpected response")
                identity = record["id"] or json.dumps(record, sort_keys=True)
                if identity in seen:
                    continue
                seen.add(identity)
                records.append(record)
            if not has_next:
                return records, False
        return records, True

    def _breach_house(self, session, term, kind, key):
        # The search is free text, so a record is kept only when it is about
        # this exact email or domain
        data = self._get(
            session,
            "{}/api/v1/search".format(self.breach_house_url),
            key,
            {"q": term, "limit": self.limit},
        )
        records = []
        seen = set()
        truncated = False
        for source, category in BREACH_HOUSE_CATEGORIES.items():
            section = data.get(source)
            total = None
            if isinstance(section, dict):
                total, section = section.get("total"), section.get("results")
            if not isinstance(section, list) or any(not isinstance(item, dict) for item in section):
                raise DarkEyeError("unexpected response")
            if isinstance(total, int) and not isinstance(total, bool):
                truncated = truncated or total > len(section)
            else:
                truncated = truncated or len(section) >= self.limit
            for item in section:
                record = build_record(BREACH_HOUSE, category, item)
                if kind == "email":
                    texts = [
                        clean_text(item.get(name), MATCH_TEXT)
                        for name in ("post_title", "name", "website", "description", "meta_description")
                    ]
                    if not mentions_email(texts, term):
                        continue
                elif not matches_domain(record, term):
                    continue
                identity = (category, record["id"] or json.dumps(record, sort_keys=True))
                if identity in seen:
                    continue
                seen.add(identity)
                records.append(record)
        return records, truncated
