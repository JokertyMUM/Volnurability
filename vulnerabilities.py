import time
from config import SQL_PAYLOAD, XSS_PAYLOAD

class VulnerabilityScanner:

    def check_sql(self, response):
        errors = ["sql", "mysql", "syntax", "database"]
        return any(e in response.text.lower() for e in errors)

    def check_xss(self, response):
        return XSS_PAYLOAD in response.text

    def check_time_based(self, response_time):
        return response_time > 2  # эвристика

    def test_get(self, http, url):
        results = []

        if "?" not in url:
            return results

        test_url = url + SQL_PAYLOAD
        start = time.time()
        response = http.get(test_url)
        elapsed = time.time() - start

        if response:
            if self.check_sql(response):
                results.append(("SQL Injection (GET)", "HIGH"))

            if self.check_time_based(elapsed):
                results.append(("Time-based anomaly", "MEDIUM"))

        return results

    def test_form(self, http, base_url, form):
        results = []

        data = {i: SQL_PAYLOAD for i in form["inputs"]}

        response = http.post(base_url, data)

        if response and self.check_sql(response):
            results.append(("SQL Injection (FORM)", "HIGH"))

        data = {i: XSS_PAYLOAD for i in form["inputs"]}
        response = http.post(base_url, data)

        if response and self.check_xss(response):
            results.append(("XSS", "HIGH"))

        return results
    def check_headers(self, response):
        issues = []

        headers = response.headers

        if "Content-Security-Policy" not in headers:
            issues.append(("Missing CSP header", "MEDIUM"))

        if "X-Frame-Options" not in headers:
            issues.append(("Missing X-Frame-Options", "MEDIUM"))
    
        if "X-Content-Type-Options" not in headers:
            issues.append(("Missing X-Content-Type-Options", "LOW"))

        return issues
    
    def check_cookies(self, response):
        issues = []

        cookies = response.headers.get("Set-Cookie", "")

        if cookies:
            if "HttpOnly" not in cookies:
                issues.append(("Cookie without HttpOnly", "MEDIUM"))
    
            if "Secure" not in cookies:
                issues.append(("Cookie without Secure flag", "MEDIUM"))

        return issues
    
    def check_https(self, url):
        if url.startswith("http://"):
            return [("Using HTTP instead of HTTPS", "HIGH")]
        return []
    
    def check_server_info(self, response):
        issues = []

        server = response.headers.get("Server")
        if server:
            issues.append((f"Server version exposed: {server}", "LOW"))

        return issues
    
    def check_forms_security(self, forms):
        issues = []

        for form in forms:
            if form["method"] == "get":
                issues.append(("Form uses GET method", "LOW"))

        return issues
    
    def check_open_redirect(self, url):
        issues = []

        if "redirect=" in url.lower():
            issues.append(("Possible open redirect", "LOW"))

        return issues
    