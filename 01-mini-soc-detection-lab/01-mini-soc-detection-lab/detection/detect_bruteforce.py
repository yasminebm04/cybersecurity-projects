
import csv
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

# Configuration
MAX_ATTEMPTS = 5
TIME_WINDOW = timedelta(minutes=5)

# Locate the CSV file
project_dir = Path(__file__).resolve().parents[1]
log_file = project_dir / "logs" / "sample_security_logs.csv"

# Store events by username and IP address
events = defaultdict(list)

# Read the security logs
with open(log_file, mode="r", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        row["timestamp"] = datetime.strptime(
            row["timestamp"], "%Y-%m-%d %H:%M:%S"
        )

        key = (row["username"], row["source_ip"])
        events[key].append(row)

print("=" * 55)
print("       MINI SOC - BRUTE FORCE DETECTION")
print("=" * 55)

alerts_found = 0

# Analyze each user and IP combination
for (username, ip), user_events in events.items():

    user_events.sort(key=lambda event: event["timestamp"])
    failed_attempts = deque()
    attack_detected = False

    for event in user_events:
        timestamp = event["timestamp"]

        # Remove attempts older than five minutes
        while failed_attempts and (
            timestamp - failed_attempts[0] > TIME_WINDOW
        ):
            failed_attempts.popleft()

        if event["status"] == "failed":
            failed_attempts.append(timestamp)

            # Detect five or more failures in five minutes
            if len(failed_attempts) >= MAX_ATTEMPTS and not attack_detected:
                print("\n[HIGH] Possible brute-force attack detected!")
                print(f"Username: {username}")
                print(f"Source IP: {ip}")
                print(f"Failed attempts: {len(failed_attempts)}")
                print(f"Detection time: {timestamp}")

                attack_detected = True
                alerts_found += 1

        elif event["status"] == "success" and attack_detected:
            print("\n[CRITICAL] Successful login after suspicious attempts!")
            print(f"Username: {username}")
            print(f"Source IP: {ip}")
            print(f"Login time: {timestamp}")
            alerts_found += 1

print("\n" + "=" * 55)
print(f"Investigation completed. Alerts found: {alerts_found}")
print("=" * 55)
