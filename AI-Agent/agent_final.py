#!/usr/bin/env python3
import os
import sqlite3
import time
import threading
from datetime import datetime
from openai import OpenAI

class AISnortAgent:
    def __init__(self):
        self.db_path = '/home/pi5/snort-dashboard/dashboard.db'
        self.snort_alert_file = '/var/log/snort/alert'
        self.alert_count = 0
        
        try:
            self.client = OpenAI(api_key=os.getenv('OPENAI_API_KEY', 'sk-your-key-here'))
            print("[OK] OpenAI client initialized")
        except:
            print("[WARNING] OpenAI not configured - AI features disabled")
            self.client = None
    
    def send_to_dashboard(self, event):
        """Send pending action to dashboard"""
        try:
            db = sqlite3.connect(self.db_path)
            
            # Create AI suggestion
            ai_command = self.get_ai_suggestion(event)
            
            # Insert pending action
            db.execute('''INSERT INTO pending_actions 
                         (timestamp, alert_msg, source_ip, dest_ip, port, command, status, priority)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                      (datetime.now(), event.get('alert', 'Unknown'),
                       event.get('source_ip', 'N/A'),
                       event.get('dest_ip', 'N/A'),
                       event.get('port', 'N/A'),
                       ai_command,
                       'pending',
                       event.get('priority', 3)))
            
            db.commit()
            db.close()
            
            print(f"[DASHBOARD] Pending action created for {event.get('source_ip')}")
            
        except Exception as e:
            print(f"[ERROR] Failed to send to dashboard: {e}")
    
    def get_ai_suggestion(self, event):
        """Get iptables command from AI"""
        if not self.client:
            return f"iptables -A INPUT -s {event.get('source_ip')} -j DROP"
        
        try:
            source_ip = event.get('source_ip', 'unknown')
            alert_type = event.get('alert', 'unknown')
            
            prompt = f"""Provide ONLY an iptables command to block this threat. NO explanations.
Attack: {alert_type}
Source IP: {source_ip}

If it's a real threat, return: iptables -A INPUT -s {source_ip} -j DROP
If not a threat, return: SAFE"""
            
            response = self.client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.1,
                max_tokens=50
            )
            
            return response.choices[0].message.content.strip()
        
        except:
            return f"iptables -A INPUT -s {event.get('source_ip')} -j DROP"
    
    def monitor_alerts(self):
        """Monitor Snort alerts"""
        print(f"[INFO] Monitoring: {self.snort_alert_file}")
        
        processed = set()
        
        while True:
            try:
                if os.path.exists(self.snort_alert_file):
                    with open(self.snort_alert_file, 'r') as f:
                        for line in f:
                            if '[**]' in line and line not in processed:
                                event = self.parse_alert(line)
                                if event:
                                    self.alert_count += 1
                                    print(f"\n[ALERT #{self.alert_count}] {event.get('source_ip')} - {event.get('alert')}")
                                    self.send_to_dashboard(event)
                                    processed.add(line)
            except:
                pass
            
            time.sleep(2)
    
    def parse_alert(self, line):
        """Parse Snort alert"""
        import re
        
        try:
            msg_match = re.search(r'\[\*\*\].*?\] (.*?) \[\*\*\]', line)
            msg = msg_match.group(1) if msg_match else 'Unknown'
            
            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?->.*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
            
            if ip_match:
                return {
                    'alert': msg,
                    'source_ip': ip_match.group(1),
                    'dest_ip': ip_match.group(2),
                    'port': 'N/A',
                    'protocol': 'ICMP' if 'ICMP' in line else 'TCP',
                    'priority': 3
                }
        except:
            pass
        
        return None
    
    def run(self):
        print("="*60)
        print("  AI SNORT AGENT")
        print("="*60)
        self.monitor_alerts()

if __name__ == '__main__':
    agent = AISnortAgent()
    agent.run()
