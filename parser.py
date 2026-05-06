from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs

class Parser:

    def extract_links(self, html, base_url):
        soup = BeautifulSoup(html, "html.parser")
        links = []

        for a in soup.find_all("a", href=True):
            link = urljoin(base_url, a["href"])
            links.append(link)

        return list(set(links))

    def extract_forms(self, html):
        soup = BeautifulSoup(html, "html.parser")
        forms = []

        for form in soup.find_all("form"):
            action = form.get("action")
            method = form.get("method", "get").lower()

            inputs = []
            for inp in form.find_all("input"):
                if inp.get("name"):
                    inputs.append(inp.get("name"))

            forms.append({
                "action": action,
                "method": method,
                "inputs": inputs
            })

        return forms

    def extract_get_params(self, url):
        parsed = urlparse(url)
        return parse_qs(parsed.query)