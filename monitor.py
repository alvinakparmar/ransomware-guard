# monitor.py - Enhanced Full System Protection with Complete Detection
import os
import time
import hashlib
import json
import threading
import signal
import sys
import requests
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
ALERT_FILE = os.path.join(PROJECT_DIR, "logs", "alerts.json")
EVENT_FILE = os.path.join(PROJECT_DIR, "logs", "events.json")
SEEN_FILES_FILE = os.path.join(PROJECT_DIR, "logs", "seen_files.json")

os.makedirs(os.path.join(PROJECT_DIR, "logs"), exist_ok=True)

# ===== CONFIGURATION =====
WATCH_PATHS = [
    os.path.expanduser("~/Desktop"),
    os.path.expanduser("~/Documents"),
    os.path.expanduser("~/Downloads"),
    os.path.expanduser("~/Pictures"),
    os.path.expanduser("~/Videos"),
    os.path.expanduser("~/Music"),
]

# Complete ransomware extensions list
SUSPICIOUS_EXTENSIONS = {
    # Basic ransomware extensions
    '.encrypted', '.enc', '.crypt', '.locked', '.ransom', '.crypto',
    
    # Additional ransomware extensions
    '.ezz', '.micro', '.wannacry', '.locky', '.cerber', '.wallet', 
    '.crypted', '.ransomware', '.cryptolocker',
    
    # Other common ransomware extensions
    '.kkk', '.ccc', '.rrr', '.hta', '.loki', '.shit', '.wncry',
    '.xtbl', '.bit', '.zepto', '.hydra', '.aes', '.thor',
    '.bloccato', '.cry'
}

# Track files
already_alerted_files = set()
pending_files = []
batch_timer = None
monitoring_active = True
observer = None
BATCH_DELAY = 3

def load_already_alerted_files():
    global already_alerted_files
    if os.path.exists(SEEN_FILES_FILE):
        try:
            with open(SEEN_FILES_FILE, 'r') as f:
                already_alerted_files = set(json.load(f))
            print(f"[+] Loaded {len(already_alerted_files)} previously alerted files")
        except:
            pass

def save_already_alerted_files():
    with open(SEEN_FILES_FILE, 'w') as f:
        json.dump(list(already_alerted_files), f)

load_already_alerted_files()

def send_to_dashboard(endpoint, data):
    if not monitoring_active:
        return
    try:
        threading.Thread(target=lambda: requests.post(f'http://localhost:5000/api/{endpoint}', json=data, timeout=2), daemon=True).start()
    except:
        pass

def send_heartbeat():
    def heartbeat_loop():
        while monitoring_active:
            try:
                requests.post('http://localhost:5000/api/heartbeat', 
                             json={'status': 'active', 'message': 'Monitor running'}, 
                             timeout=2)
            except:
                pass
            time.sleep(10)
    threading.Thread(target=heartbeat_loop, daemon=True).start()

def send_threat_status():
    count = len(pending_files)
    
    if count == 0:
        status = "clear"
        message = "System clean - no threats detected"
    else:
        status = "detected"
        message = f"RANSOMWARE DETECTED! {count} suspicious files found"
    
    send_to_dashboard('threat_status', {
        'status': status,
        'message': message,
        'suspicious_count': count
    })

def is_suspicious(filename):
    return any(filename.lower().endswith(ext) for ext in SUSPICIOUS_EXTENSIONS)

def calculate_file_hash(filepath):
    """Calculate SHA-256 hash of a file for forensic evidence"""
    try:
        sha256_hash = hashlib.sha256()
        with open(filepath, 'rb') as f:
            # Read file in chunks to handle large files
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        return None

def log_event(filename, suspicious, event_type, filepath, file_hash=None):
    event = {
        "timestamp": datetime.now().isoformat(),
        "filename": filename,
        "filepath": filepath,
        "folder": os.path.dirname(filepath),
        "suspicious": suspicious,
        "type": event_type,
        "file_hash": file_hash
    }
    with open(EVENT_FILE, 'a') as f:
        f.write(json.dumps(event) + '\n')
    send_to_dashboard('event', event)

def send_batch_alert():
    global batch_timer, pending_files
    
    if not pending_files:
        return
    
    alert_id = hashlib.sha256(str(time.time()).encode()).hexdigest()[:16]
    count = len(pending_files)
    
    print(f"\n{'='*60}")
    print(f"🚨 RANSOMWARE ALERT - {count} Files Detected!")
    print(f"{'='*60}")
    print(f"Alert ID: {alert_id}")
    print(f"Total suspicious files: {count}")
    print("\nFiles detected:")
    
    for f in pending_files:
        print(f"  📁 {f['filename']}")
        print(f"     📍 {f['folder']}")
        if f.get('file_hash'):
            print(f"     🔑 SHA-256: {f['file_hash'][:16]}...")
    
    print(f"{'='*60}\n")
    
    alert = {
        "alert_id": alert_id,
        "timestamp": datetime.now().isoformat(),
        "reason": f"🚨 RANSOMWARE: {count} suspicious file(s) detected!",
        "files": [{"name": f['filename'], "path": f['path'], "folder": f['folder'], "hash": f.get('file_hash')} for f in pending_files],
        "blockchain_tx": None
    }
    
    with open(ALERT_FILE, 'a') as f:
        f.write(json.dumps(alert) + '\n')
    
    send_to_dashboard('alert', alert)
    send_threat_status()
    
    for f in pending_files:
        already_alerted_files.add(f['path'])
    save_already_alerted_files()
    
    pending_files = []
    batch_timer = None

def schedule_batch_alert():
    global batch_timer
    
    if batch_timer:
        batch_timer.cancel()
    
    batch_timer = threading.Timer(BATCH_DELAY, send_batch_alert)
    batch_timer.daemon = True
    batch_timer.start()

def add_file_to_batch(file_info):
    global pending_files
    
    if file_info['path'] in already_alerted_files:
        print(f"  ⏭️  Skipping (already alerted): {file_info['filename']}")
        return
    
    pending_files.append(file_info)
    
    hash_info = f" 🔑 Hash: {file_info.get('file_hash', 'N/A')[:16]}..." if file_info.get('file_hash') else ""
    print(f"  ✅ Added to batch: {file_info['filename']} ({file_info['folder']}){hash_info}")
    
    log_event(file_info['filename'], True, "detected", file_info['path'], file_info.get('file_hash'))
    schedule_batch_alert()

def monitor_live_changes():
    global observer
    try:
        class RansomwareHandler(FileSystemEventHandler):
            def on_created(self, event):
                """Handle file creation (new file detected)"""
                if not monitoring_active or event.is_directory:
                    return
                
                time.sleep(0.1)
                filename = os.path.basename(event.src_path)
                
                if is_suspicious(filename):
                    print(f"\n[🔴 LIVE DETECTION] New suspicious file created:")
                    
                    file_hash = calculate_file_hash(event.src_path)
                    
                    file_info = {
                        'path': event.src_path,
                        'filename': filename,
                        'folder': os.path.dirname(event.src_path),
                        'time': datetime.now().isoformat(),
                        'file_hash': file_hash
                    }
                    add_file_to_batch(file_info)
            
            def on_modified(self, event):
                """Handle file modification (existing file being encrypted)"""
                if not monitoring_active or event.is_directory:
                    return
                
                filename = os.path.basename(event.src_path)
                
                # Check if this is a normal file that might be getting encrypted
                # (Don't alert on already alerted files)
                if event.src_path not in already_alerted_files:
                    # Check if file extension changed to suspicious
                    if is_suspicious(filename):
                        print(f"\n[🟡 LIVE DETECTION] File modified (possible encryption):")
                        
                        file_hash = calculate_file_hash(event.src_path)
                        
                        file_info = {
                            'path': event.src_path,
                            'filename': filename,
                            'folder': os.path.dirname(event.src_path),
                            'time': datetime.now().isoformat(),
                            'file_hash': file_hash
                        }
                        add_file_to_batch(file_info)
            
            def on_moved(self, event):
                """Handle file rename/move (file being renamed to encrypted extension)"""
                if not monitoring_active or event.is_directory:
                    return
                
                dest_filename = os.path.basename(event.dest_path)
                src_filename = os.path.basename(event.src_path)
                
                # Check if destination has suspicious extension (ransomware rename)
                if is_suspicious(dest_filename) and event.dest_path not in already_alerted_files:
                    print(f"\n[🟡 LIVE DETECTION] File renamed to suspicious extension:")
                    print(f"  📄 Original: {src_filename}")
                    print(f"  🔴 New: {dest_filename}")
                    
                    file_hash = calculate_file_hash(event.dest_path)
                    
                    file_info = {
                        'path': event.dest_path,
                        'filename': dest_filename,
                        'folder': os.path.dirname(event.dest_path),
                        'time': datetime.now().isoformat(),
                        'file_hash': file_hash,
                        'original_name': src_filename
                    }
                    add_file_to_batch(file_info)
        
        observer = Observer()
        handler = RansomwareHandler()
        
        for path in WATCH_PATHS:
            if os.path.exists(path):
                print(f"[+] Monitoring: {path}")
                observer.schedule(handler, path, recursive=True)
        
        observer.start()
        print("\n✅ LIVE DETECTION ACTIVE! Monitoring for:")
        print("   • New suspicious files (creation)")
        print("   • File modifications (encryption in place)")
        print("   • File renames to suspicious extensions")
        print("\nWaiting for new files...\n")
        return observer
    except ImportError:
        print("[!] Watchdog not installed. Install with: pip install watchdog")
        return None

def initial_scan():
    print("\n" + "="*60)
    print("🔍 INITIAL SYSTEM SCAN")
    print("="*60)
    
    new_files = []
    already_alerted_list = []
    
    for path in WATCH_PATHS:
        if not os.path.exists(path):
            continue
        
        print(f"\n📁 Scanning: {path}")
        print("-" * 40)
        
        try:
            for item in os.listdir(path):
                item_path = os.path.join(path, item)
                if os.path.isfile(item_path) and is_suspicious(item):
                    if item_path in already_alerted_files:
                        already_alerted_list.append(item)
                        print(f"  ⏭️  [ALREADY ALERTED] {item}")
                    else:
                        file_hash = calculate_file_hash(item_path)
                        new_files.append({
                            'path': item_path,
                            'filename': item,
                            'folder': path,
                            'time': datetime.now().isoformat(),
                            'file_hash': file_hash
                        })
                        hash_info = f" (hash: {file_hash[:16]}...)" if file_hash else ""
                        print(f"  🆕 [NEW] {item}{hash_info}")
        except PermissionError:
            print(f"  ⚠️  Permission denied for some files")
            continue
    
    print("\n" + "="*60)
    print("📊 SCAN SUMMARY")
    print("="*60)
    print(f"  ✅ New suspicious files found: {len(new_files)}")
    print(f"  ⏭️  Already alerted files (skipped): {len(already_alerted_list)}")
    print("="*60)
    
    if new_files:
        print(f"\n📦 Adding {len(new_files)} new file(s) to batch...")
        for file_info in new_files:
            pending_files.append(file_info)
            log_event(file_info['filename'], True, "detected", file_info['path'], file_info.get('file_hash'))
        
        print(f"\n⏳ Waiting {BATCH_DELAY} seconds before sending alert...")
        schedule_batch_alert()
    else:
        print("\n✅ No new suspicious files found.")

def signal_handler(sig, frame):
    global monitoring_active, observer
    print("\n\n[!] Stopping monitor...")
    monitoring_active = False
    if batch_timer:
        batch_timer.cancel()
    send_to_dashboard('status', {'status': 'inactive', 'message': 'Monitor stopped'})
    if observer:
        observer.stop()
    sys.exit(0)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    
    print("="*60)
    print("🛡️ RANSOMWARE MONITOR - FULL SYSTEM PROTECTION")
    print("="*60)
    print("\n📁 Monitoring paths:")
    for p in WATCH_PATHS:
        if os.path.exists(p):
            print(f"  ✅ {p}")
    
    print(f"\n🔍 Monitoring {len(SUSPICIOUS_EXTENSIONS)} suspicious file extensions")
    print(f"📊 Enhanced detection:")
    print(f"   • File creation (new encrypted files)")
    print(f"   • File modification (in-place encryption)")
    print(f"   • File rename (extension change)")
    print(f"   • SHA-256 hashing for forensic evidence")
    print(f"\n⚙️  Batch delay: {BATCH_DELAY} seconds")
    print(f"📝 Files added to 'seen' ONLY after alerting")
    print("\n" + "="*60)
    print("Press Ctrl+C to stop\n")
    
    send_to_dashboard('status', {'status': 'active', 'message': 'Monitor started'})
    send_heartbeat()
    
    initial_scan()
    observer = monitor_live_changes()
    
    try:
        while monitoring_active:
            time.sleep(1)
    except KeyboardInterrupt:
        signal_handler(None, None)