from http_client import HTTPClient
from parser import Parser
from vulnerabilities import VulnerabilityScanner
from report import Report
from urllib.parse import urlparse
from config import MAX_DEPTH
import logging

# настройка логирования
logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


class Scanner:

    def __init__(self, target):
        self.target = target
        self.domain = urlparse(target).netloc

        self.http = HTTPClient()
        self.parser = Parser()
        self.vuln = VulnerabilityScanner()
        self.report = Report()

        self.visited = set()

    # проверка: ссылка внутри сайта или внешняя
    def is_internal(self, url):
        return urlparse(url).netloc == self.domain

    # основной обход сайта
    def crawl(self, url, depth=0):

        if depth > MAX_DEPTH:
            return

        if url in self.visited:
            return

        logging.info(f"Scanning: {url}")
        self.visited.add(url)

        response = self.http.get(url)
        if not response:
            return

        # ✅ ВАЖНО: html создаётся сразу после ответа
        html = response.text

        for issue, sev in self.vuln.check_https(url):
            self.report.add(url, issue, sev)

        for issue, sev in self.vuln.check_headers(response):
            self.report.add(url, issue, sev)

        for issue, sev in self.vuln.check_cookies(response):
            self.report.add(url, issue, sev)

        for issue, sev in self.vuln.check_server_info(response):
            self.report.add(url, issue, sev)

        for issue, sev in self.vuln.check_open_redirect(url):
            self.report.add(url, issue, sev)

        for issue, sev in self.vuln.test_get(self.http, url):
            self.report.add(url, issue, sev)

        forms = self.parser.extract_forms(html)

        for form in forms:
            for issue, sev in self.vuln.test_form(self.http, url, form):
                self.report.add(url, issue, sev)

        links = self.parser.extract_links(html, url)

        for link in links:

            if "#" in link or "mailto:" in link or "javascript:" in link:
                continue

            if not self.is_internal(link):
                continue

            self.crawl(link, depth + 1)

        # запуск сканера
    def run(self):
        logging.info("Starting scan...\n")
        self.crawl(self.target)
        self.report.generate()
        logging.info("\nScan finished.")


if __name__ == "__main__":
    target = input("Enter URL: ").strip()
    scanner = Scanner(target)
    scanner.run()