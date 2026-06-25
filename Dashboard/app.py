#!/usr/bin/env python3
"""
COMPLETE SNORT AI DASHBOARD - FINAL VERSION
All features integrated: Alerts, Pending Actions, Blocked IPs, Logs, Real-time Updates
"""

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import os
from datetime import datetime
import subprocess
import re
import threading
import time

app = Flask(__name__)
app.config['SECRET_KEY'] = 'snort-final-secure-2024'

DB_PATH = '/home/pi5/snort-dashboard/dashboard.db'
SNORT_ALERT_FILE = '/home/pi5/snort/Alerts/alert_fast.txt'

# ==================== DATABASE INITIALIZATION ====================
def init_db():
    """Create database with all tables"""
    db = sqlite3.connect(DB_PATH)
    
    # Users table
    db.execute('''CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    )''')
    
    # Alerts table
    db.execute('''CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        alert_msg TEXT,
        source_ip TEXT,
        dest_ip TEXT,
        port TEXT,
        protocol TEXT,
        priority INTEGER,
        UNIQUE(timestamp, alert_msg, source_ip)
    )''')
    
    # Pending actions table
    db.execute('''CREATE TABLE IF NOT EXISTS pending_actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        alert_msg TEXT,
        source_ip TEXT,
        dest_ip TEXT,
        port TEXT,
        protocol TEXT,
        command TEXT,
        status TEXT,
        priority INTEGER
    )''')
    
    # Blocked IPs table
    db.execute('''CREATE TABLE IF NOT EXISTS blocked_ips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE,
        reason TEXT,
        blocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        blocked_by TEXT
    )''')
    
    # Activity logs table
    db.execute('''CREATE TABLE IF NOT EXISTS activity_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        action TEXT,
        user TEXT,
        details TEXT
    )''')
    
    # Check if default user exists
    existing_user = db.execute('SELECT * FROM users WHERE username = "admin"').fetchone()
    if not existing_user:
        hashed_pwd = generate_password_hash('admin123')
        db.execute('INSERT INTO users (username, password) VALUES (?, ?)',
                  ('admin', hashed_pwd))
        print("[OK] Default admin user created")
    
    db.commit()
    db.close()

init_db()

# ==================== LOGIN SYSTEM ====================
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin):
    def __init__(self, username):
        self.id = username

@login_manager.user_loader
def load_user(username):
    db = sqlite3.connect(DB_PATH)
    user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    db.close()
    return User(username) if user else None

# ==================== HELPER FUNCTIONS ====================
def log_activity(action, details, user='system'):
    """Log activity to database"""
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute('INSERT INTO activity_logs (action, user, details) VALUES (?, ?, ?)',
                  (action, user, details))
        db.commit()
        db.close()
    except:
        pass

def add_pending_action(alert_data, command):
    """Add pending action for user approval"""
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute('''INSERT INTO pending_actions 
                     (alert_msg, source_ip, dest_ip, port, protocol, command, status, priority)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (alert_data.get('alert', 'Unknown'),
                   alert_data.get('source_ip', 'N/A'),
                   alert_data.get('dest_ip', 'N/A'),
                   alert_data.get('port', 'N/A'),
                   alert_data.get('protocol', 'N/A'),
                   command,
                   'pending',
                   alert_data.get('priority', 3)))
        db.commit()
        db.close()
        return True
    except:
        return False

def add_alert(alert_data):
    """Add alert to database"""
    try:
        db = sqlite3.connect(DB_PATH)
        db.execute('''INSERT INTO alerts 
                     (alert_msg, source_ip, dest_ip, port, protocol, priority)
                     VALUES (?, ?, ?, ?, ?, ?)''',
                  (alert_data.get('alert', 'Unknown'),
                   alert_data.get('source_ip', 'N/A'),
                   alert_data.get('dest_ip', 'N/A'),
                   alert_data.get('port', 'N/A'),
                   alert_data.get('protocol', 'N/A'),
                   alert_data.get('priority', 3)))
        db.commit()
        db.close()
        return True
    except:
        return False

def parse_snort_alert(line):
    """Parse Snort alert line"""
    try:
        # Extract alert message
        msg_match = re.search(r'\[\*\*\].*?\] (.*?) \[\*\*\]', line)
        alert_msg = msg_match.group(1) if msg_match else 'Unknown'
        
        # Extract IPs
        ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?->.*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
        
        if ip_match:
            return {
                'alert': alert_msg,
                'source_ip': ip_match.group(1),
                'dest_ip': ip_match.group(2),
                'port': 'N/A',
                'protocol': 'ICMP' if 'ICMP' in line else 'TCP' if 'TCP' in line else 'UDP',
                'priority': 3
            }
    except:
        pass
    return None

def get_statistics():
    """Get dashboard statistics"""
    try:
        db = sqlite3.connect(DB_PATH)
        total_alerts = db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]
        pending = db.execute('SELECT COUNT(*) FROM pending_actions WHERE status = "pending"').fetchone()[0]
        blocked = db.execute('SELECT COUNT(*) FROM blocked_ips').fetchone()[0]
        today = db.execute('SELECT COUNT(*) FROM alerts WHERE date(timestamp) = date("now")').fetchone()[0]
        db.close()
        
        snort_status = 'running' if subprocess.run(['pgrep', '-x', 'snort'], capture_output=True).returncode == 0 else 'stopped'
        
        return {
            'total_alerts': total_alerts,
            'pending_actions': pending,
            'blocked_ips': blocked,
            'alerts_today': today,
            'snort_status': snort_status
        }
    except:
        return {'total_alerts': 0, 'pending_actions': 0, 'blocked_ips': 0, 'alerts_today': 0, 'snort_status': 'unknown'}

# ==================== BACKGROUND MONITORING ====================
def monitor_snort_alerts():
    """Monitor Snort alert file for new alerts"""
    print("[INFO] Starting Snort alert monitor...")
    processed_lines = set()
    
    while True:
        try:
            if os.path.exists(SNORT_ALERT_FILE):
                with open(SNORT_ALERT_FILE, 'r') as f:
                    for line in f:
                        if '[**]' in line and line not in processed_lines:
                            alert = parse_snort_alert(line)
                            if alert:
                                # Add to alerts
                                add_alert(alert)
                                
                                # Create pending action with AI suggestion
                                command = f"iptables -A INPUT -s {alert['source_ip']} -j DROP"
                                add_pending_action(alert, command)
                                
                                print(f"[ALERT] {alert['source_ip']} - {alert['alert']}")
                                
                                processed_lines.add(line)
        except Exception as e:
            print(f"[ERROR] Monitoring error: {e}")
        
        time.sleep(2)

# Start monitoring thread
monitor_thread = threading.Thread(target=monitor_snort_alerts, daemon=True)
monitor_thread.start()

# ==================== ROUTES ====================
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        db = sqlite3.connect(DB_PATH)
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        db.close()
        
        if user and check_password_hash(user[2], password):
            login_user(User(username))
            log_activity('login', f'User {username} logged in', username)
            flash('✅ Login successful!', 'success')
            return redirect(url_for('dashboard'))
        
        flash('❌ Invalid credentials', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    username = current_user.id
    logout_user()
    log_activity('logout', f'User {username} logged out', username)
    flash('Logged out', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    stats = get_statistics()
    return render_template('dashboard.html', stats=stats)

@app.route('/alerts')
@login_required
def alerts():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    alerts_list = db.execute('SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 100').fetchall()
    db.close()
    return render_template('alerts.html', alerts=alerts_list)

@app.route('/pending')
@login_required
def pending():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    actions = db.execute('SELECT * FROM pending_actions WHERE status = "pending" ORDER BY timestamp DESC').fetchall()
    db.close()
    return render_template('pending.html', actions=actions)

@app.route('/approve/<int:action_id>', methods=['POST'])
@login_required
def approve_action(action_id):
    db = sqlite3.connect(DB_PATH)
    action = db.execute('SELECT * FROM pending_actions WHERE id = ?', (action_id,)).fetchone()
    
    if action:
        command = action[7]  # command column
        try:
            result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                db.execute('UPDATE pending_actions SET status = "approved" WHERE id = ?', (action_id,))
                
                # Add to blocked IPs
                if action[3]:  # source_ip
                    db.execute('INSERT OR IGNORE INTO blocked_ips (ip_address, reason, blocked_by) VALUES (?, ?, ?)',
                              (action[3], action[2], current_user.id))
                
                log_activity('approve_action', f'Approved blocking {action[3]}', current_user.id)
                flash(f'✅ Action approved! {action[3]} blocked.', 'success')
            else:
                flash(f'❌ Failed to execute', 'danger')
        except Exception as e:
            flash(f'❌ Error: {e}', 'danger')
    
    db.commit()
    db.close()
    return redirect(url_for('pending'))

@app.route('/reject/<int:action_id>', methods=['POST'])
@login_required
def reject_action(action_id):
    db = sqlite3.connect(DB_PATH)
    action = db.execute('SELECT * FROM pending_actions WHERE id = ?', (action_id,)).fetchone()
    
    db.execute('UPDATE pending_actions SET status = "rejected" WHERE id = ?', (action_id,))
    db.commit()
    
    log_activity('reject_action', f'Rejected action {action_id}', current_user.id)
    flash('❌ Action rejected', 'info')
    db.close()
    return redirect(url_for('pending'))

@app.route('/blocked-ips')
@login_required
def blocked_ips():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    blocked = db.execute('SELECT * FROM blocked_ips ORDER BY blocked_at DESC').fetchall()
    db.close()
    return render_template('blocked_ips.html', blocked_ips=blocked)

@app.route('/block-manual', methods=['POST'])
@login_required
def block_manual():
    """Manually block an IP address"""
    ip = request.form.get('ip')
    reason = request.form.get('reason', 'Manual block')
    
    if ip:
        try:
            command = f"iptables -A INPUT -s {ip} -j DROP"
            result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
            
            if result.returncode == 0:
                db = sqlite3.connect(DB_PATH)
                db.execute('INSERT OR IGNORE INTO blocked_ips (ip_address, reason, blocked_by) VALUES (?, ?, ?)',
                          (ip, reason, current_user.id))
                db.commit()
                db.close()
                
                log_activity('manual_block', f'Manually blocked {ip}', current_user.id)
                flash(f'✅ IP {ip} blocked!', 'success')
            else:
                flash(f'❌ Failed to block IP', 'danger')
        except Exception as e:
            flash(f'❌ Error: {e}', 'danger')
    
    return redirect(url_for('blocked_ips'))

@app.route('/unblock/<ip>', methods=['POST'])
@login_required
def unblock_ip(ip):
    try:
        command = f"iptables -D INPUT -s {ip} -j DROP"
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
        
        if result.returncode == 0:
            db = sqlite3.connect(DB_PATH)
            db.execute('DELETE FROM blocked_ips WHERE ip_address = ?', (ip,))
            db.commit()
            db.close()
            
            log_activity('unblock', f'Unblocked {ip}', current_user.id)
            flash(f'✅ IP {ip} unblocked!', 'success')
        else:
            flash(f'❌ Failed to unblock', 'danger')
    except Exception as e:
        flash(f'❌ Error: {e}', 'danger')
    
    return redirect(url_for('blocked_ips'))

@app.route('/logs')
@login_required
def logs():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    logs_list = db.execute('SELECT * FROM activity_logs ORDER BY timestamp DESC LIMIT 100').fetchall()
    db.close()
    return render_template('logs.html', logs=logs_list)

@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html')

@app.route('/api/stats')
@login_required
def api_stats():
    return jsonify(get_statistics())

# ==================== RUN ====================
if __name__ == '__main__':
    print("="*60)
    print("  🛡️  SNORT AI SECURITY DASHBOARD - FINAL")
    print("="*60)
    print("  http://192.168.1.2:5000")
    print("  admin / admin123")
    print("="*60)
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
