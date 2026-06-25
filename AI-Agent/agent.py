#!/usr/bin/env python3
import os
import time
import json
import subprocess
import threading
from collections import defaultdict
from openai import OpenAI
from parser import parse_snort_alert

class AISecurityHub:

    def __init__(self, config_path="config.json"):
        with open(config_path) as f:
            self.cfg = json.load(f)

        self.client = OpenAI(api_key=self.cfg["openai_api_key"])
        self.running = True
        self.blocked_ips = set()

        # 🔹 ICMP counter (NEW – for flood detection)
        self.icmp_counter = defaultdict(int)

        print("=" * 70)
        print("AI SECURITY HUB (Snort + AI + iptables)")
        print("=" * 70)
        print(f"[INFO] alert file : {self.cfg['snort_alert_path']}")
        print(f"[INFO] interface  : {self.cfg['interface']}")
        print(f"[INFO] auto_block : {self.cfg['auto_block']}")
        print(f"[INFO] dry_run    : {self.cfg['dry_run']}")
        print("=" * 70)

    # ---------------- IPTABLES ----------------
    def block_ip(self, ip: str):
        if ip in self.blocked_ips:
            return

        cmd = f"iptables -I INPUT -s {ip} -j DROP"
        if self.cfg["dry_run"]:
            print(f"[DRY-RUN] {cmd}")
            return

        subprocess.run(cmd, shell=True)
        self.blocked_ips.add(ip)
        print(f"[ACTION] BLOCKED {ip}")

        # 🔹 Auto-unblock after 120 seconds (NEW)
        threading.Timer(120, self.unblock_ip, args=[ip]).start()

    def unblock_ip(self, ip: str):
        cmd = f"iptables -D INPUT -s {ip} -j DROP"
        subprocess.run(cmd, shell=True)
        self.blocked_ips.discard(ip)
        print(f"[ACTION] UNBLOCKED {ip}")

    # ---------------- AI DECISION ----------------
    def ai_decide(self, event: dict):
        prompt = f"""
You are a cybersecurity SOC analyst.
Decide if this source IP should be blocked.

Return ONLY valid JSON:
{{
  "decision": "BLOCK" or "ALLOW",
  "confidence": 0.0-1.0,
  "reason": "short reason"
}}

Event:
{json.dumps(event, indent=2)}
"""

        try:
            r = self.client.chat.completions.create(
                model=self.cfg["openai_model"],
                messages=[
                    {"role": "system", "content": "Return JSON only."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1,
                max_tokens=150
            )

            return json.loads(r.choices[0].message.content)

        except Exception as e:
            print(f"[ERROR] AI failed: {e}")
            return None

    # ---------------- SNORT THREAD ----------------
    def snort_thread(self):
        path = self.cfg["snort_alert_path"]

        if not os.path.exists(path):
            print("[ERROR] alert_fast.txt not found")
            return

        with open(path) as f:
            f.seek(0, 2)  # tail -f

            while self.running:
                line = f.readline()
                if not line:
                    time.sleep(0.2)
                    continue

                event = parse_snort_alert(line)
                if not event:
                    continue

                print("\n" + "=" * 60)
                print("[SNORT ALERT]")
                print(event)
                print("=" * 60)

                src_ip = event.get("src_ip")
                proto = event.get("protocol")
                alert = event.get("alert", "")

                # =====================================================
                # 🔥 DEMO LOGIC (NEW – ICMP FLOOD FORCE BLOCK)
                # =====================================================
                if proto == "ICMP":
                    self.icmp_counter[src_ip] += 1
                    if self.icmp_counter[src_ip] >= 10:
                        print("[DEMO] ICMP FLOOD → FORCE BLOCK 120s")
                        if self.cfg["auto_block"]:
                            self.block_ip(src_ip)
                        self.icmp_counter[src_ip] = 0
                        continue
                # =====================================================

                ai = self.ai_decide(event)
                if not ai:
                    continue

                print(f"[AI] {ai}")

                if (
                    ai["decision"] == "BLOCK"
                    and ai["confidence"] >= 0.7
                    and self.cfg["auto_block"]
                ):
                    self.block_ip(src_ip)

    # ---------------- RUN ----------------
    def run(self):
        if os.geteuid() != 0:
            print("Run as root: sudo venv/bin/python agent.py")
            return

        t = threading.Thread(target=self.snort_thread, daemon=True)
        t.start()

        print("[INFO] system running")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.running = False
            print("[INFO] stopped")

if __name__ == "__main__":
    AISecurityHub().run()
