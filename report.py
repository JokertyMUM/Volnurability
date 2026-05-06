import json
import os
from datetime import datetime

class Report:
    def __init__(self):
        self.results = []

        # 📁 папка для отчётов
        self.folder = "reports"

        # создаём папку, если её нет
        if not os.path.exists(self.folder):
            os.makedirs(self.folder)

        # 🕒 уникальное имя файла
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        self.filename = os.path.join(self.folder, f"report_{timestamp}.json")

    def add(self, url, issue, severity):
        self.results.append({
            "url": url,
            "issue": issue,
            "severity": severity
        })

    def generate(self):
        print("\n=== REPORT ===")

        if not self.results:
            print("Уязвимости не обнаружены.")
    
            data = {
                "status": "OK",
                "message": "Уязвимости не обнаружены",
                "results": "Уязвимости на сайте ['url'] не обнаружены " 
            }
        else:
            for r in self.results:
                print(f"[{r['severity']}] {r['url']} -> {r['issue']}")

            data = {
                "status": "FOUND",
                "message": "Обнаружены уязвимости",
                "results": self.results
            }

        with open(self.filename, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

        print(f"\nSaved to: {self.filename}")