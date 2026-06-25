from pymongo import MongoClient
from pymongo.errors import PyMongoError
import time
from datetime import datetime

# =========================
# MongoDB Connection
# Laptop IP الحالي
# =========================
MONGO_IP = "192.168.1.19"

client = MongoClient(
    f"mongodb://{MONGO_IP}:27017/",
    serverSelectionTimeoutMS=5000
)

try:
    client.admin.command("ping")
    print("Connected to MongoDB ✅")
except Exception as e:
    print("MongoDB Connection Failed ❌")
    print(e)
    exit()

# =========================
# Database / Collection
# =========================
db = client["ids"]
collection = db["alerts"]

# =========================
# Snort Log Path
# =========================
log_file = "/home/pi5/snort/Alerts/alert_fast.txt"

print("Watching Snort logs... 🔍")

try:
    with open(log_file, "r") as f:
        f.seek(0, 2)   # يبدأ من آخر الملف

        while True:
            line = f.readline()

            if not line:
                time.sleep(1)
                continue

            line = line.strip()

            if line:
                data = {
                    "alert": line,
                    "timestamp": datetime.now(),
                    "device": "raspberry_pi5",
                    "source": "snort"
                }

                try:
                    collection.insert_one(data)
                    print("Saved ✅", line)

                except PyMongoError as db_err:
                    print("Mongo Insert Error ❌")
                    print(db_err)

except FileNotFoundError:
    print("Snort log file not found ❌")
    print(log_file)

except KeyboardInterrupt:
    print("Stopped by user.")
