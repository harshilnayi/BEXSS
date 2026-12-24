"""
xss_crawler.py
Lightweight crawler that discovers URLs (GET) and HTML forms (POST).
Returns two lists: get_urls, post_forms
Each POST form is a tuple: (action_url, {field: default_value, ...})
"""
from collections import deque
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup

def _in_scope(url: str, base_netloc: str) -> bool:
    return urlparse(url).netloc == base_netloc

def crawl(start_url: str, max_depth: int = 2, verify: bool = True):
    visited, get_urls, post_forms = set(), [], []
    q = deque([(start_url, 0)])
    base_netloc = urlparse(start_url).netloc

    while q:
        url, depth = q.popleft()
        if url in visited or depth > max_depth:
            continue
        visited.add(url)

        try:
            r = requests.get(url, timeout=5, verify=verify)
        except Exception:
            continue

        soup = BeautifulSoup(r.text, "lxml")

        # collect GET URLs with params
        if urlparse(url).query:
            get_urls.append(url)

        # follow links
        for tag in soup.find_all("a", href=True):
            try:
                link = urljoin(url, tag["href"].split("#")[0])
                in_scope = _in_scope(link, base_netloc)
            except ValueError:          # not a URL, e.g. href="http://[oops"
                continue
            if link.startswith(("http://", "https://")) and in_scope:
                q.append((link, depth + 1))

        # collect HTML forms
        for form in soup.find_all("form"):
            try:
                action = urljoin(url, form.get("action") or url)
                in_scope = _in_scope(action, base_netloc)
            except ValueError:          # the action is not a URL
                continue
            method = (form.get("method") or "get").lower()
            fields = {inp.get("name"): (inp.get("value") or "test")
                      for inp in form.find_all(["input", "textarea"]) if inp.get("name")}
            # a form that posts to another site (newsletter, payment, SSO) is not a target
            if method == "post" and fields and in_scope:
                post_forms.append((action, fields))

    return get_urls, post_forms
