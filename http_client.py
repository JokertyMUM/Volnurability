import requests
import logging
from config import TIMEOUT

class HTTPClient:
    def __init__(self):
        self.session = requests.Session()

    def get(self, url):
        try:
            response = self.session.get(url, timeout=5)
            return response
        except Exception as e:
            print(f"[!] Получение ссылки {url}: {e}")
            return None

    def post(self, url, data):
        try:
            response = self.session.post(url, data=data, timeout=TIMEOUT)
            return response
        except Exception as e:
            logging.error(f"POST error {url}: {e}")
            return None