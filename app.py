# app.py - Flask backend with Database Integration (Fixed)
from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import json
import os
import secrets
import threading
import time
import webbrowser
from datetime import datetime, timedelta

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)

# Database Configuration - SQLite for local, PostgreSQL for production
DATABASE_URL = os.environ.get('DATABASE_URL', 'sqlite:///users.db')
if DATABASE_URL and DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = DATABASE_URL.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URL
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize Database
db = SQLAlchemy(app)

# ===== DATABASE MODELS =====
class User(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    wallet_address = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Alert(db.Model):
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.String(50), unique=True, nullable=False)
    user_email = db.Column(db.String(120), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    reason = db.Column(db.Text, nullable=False)
    files = db.Column(db.Text, nullable=True)
    blockchain_tx = db.Column(db.String(100), nullable=True)
    stored_by = db.Column(db.String(100), nullable=True)

# Create tables
with app.app_context():
    db.create_all()
    print("[+] Database tables created successfully")

# ===== FILE PATHS =====
ALERT_FILE = "logs/alerts.json"
EVENT_FILE = "logs/events.json"

os.makedirs("logs", exist_ok=True)
os.makedirs("templates", exist_ok=True)

# ===== BLOCKCHAIN CONFIGURATION =====
CONTRACT_ADDRESS = "0x67cb01AdD7bca8a46ff8AFE988B1E0D1ccfb9fbD"
CONTRACT_ABI = [
    {"inputs": [{"internalType": "string", "name": "_alertId", "type": "string"}, 
                {"internalType": "string", "name": "_reason", "type": "string"}, 
                {"internalType": "string", "name": "_evidence", "type": "string"}], 
     "name": "storeAlert", "outputs": [], "stateMutability": "nonpayable", "type": "function"},
    {"inputs": [], "name": "getAlertCount", "outputs": [{"internalType": "uint256", "name": "", "type": "uint256"}], 
     "stateMutability": "view", "type": "function"}
]

# ===== PAGE ROUTES =====
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/home')
def home():
    return render_template('index.html')

@app.route('/login')
def login_page():
    return render_template('login.html')

@app.route('/dashboard')
def dashboard_page():
    if 'user' not in session:
        return redirect('/login')
    return render_template('dashboard.html', contract_address=CONTRACT_ADDRESS, user=session['user'])

# ===== AUTH ROUTES =====
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')
        wallet_address = data.get('wallet_address', '')
        
        if not email or not password:
            return jsonify({'success': False, 'error': 'Email and password required'})
        
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            return jsonify({'success': False, 'error': 'Email already registered'})
        
        new_user = User(email=email, wallet_address=wallet_address)
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        
        session['user'] = email
        session.permanent = True
        
        return jsonify({'success': True, 'message': 'Registration successful', 'redirect': '/dashboard'})
    
    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')
        remember = data.get('remember', False)
        
        user = User.query.filter_by(email=email).first()
        if not user:
            return jsonify({'success': False, 'error': 'User not found'})
        
        if not user.check_password(password):
            return jsonify({'success': False, 'error': 'Invalid password'})
        
        user.last_login = datetime.utcnow()
        db.session.commit()
        
        session['user'] = email
        if remember:
            session.permanent = True
        
        return jsonify({'success': True, 'message': 'Login successful', 'redirect': '/dashboard'})
    
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/logout', methods=['POST'])
def logout():
    session.pop('user', None)
    return jsonify({'success': True})

@app.route('/api/check_auth', methods=['GET'])
def check_auth():
    if 'user' in session:
        return jsonify({'authenticated': True, 'user': session['user']})
    return jsonify({'authenticated': False})

# ===== API ENDPOINTS =====
@app.route('/api/stats')
def get_stats():
    if 'user' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    alerts = []
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE, 'r') as f:
            alerts = [json.loads(line) for line in f if line.strip()]
    
    events = []
    if os.path.exists(EVENT_FILE):
        with open(EVENT_FILE, 'r') as f:
            events = [json.loads(line) for line in f if line.strip()]
    
    blockchain_stored = len([a for a in alerts if a.get('blockchain_tx')])
    
    return jsonify({
        'total_alerts': len(alerts),
        'total_events': len(events),
        'blockchain_alerts': blockchain_stored,
        'contract_address': CONTRACT_ADDRESS
    })

@app.route('/api/alerts')
def get_alerts():
    if 'user' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    alerts = []
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE, 'r') as f:
            for line in f:
                try:
                    alerts.append(json.loads(line))
                except:
                    pass
    return jsonify(alerts[-50:])

@app.route('/api/events')
def get_events():
    if 'user' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    events = []
    if os.path.exists(EVENT_FILE):
        with open(EVENT_FILE, 'r') as f:
            for line in f:
                try:
                    events.append(json.loads(line))
                except:
                    pass
    return jsonify(events[-50:])

@app.route('/api/heartbeat', methods=['POST'])
def receive_heartbeat():
    return jsonify({'status': 'received'})

@app.route('/api/alert', methods=['POST'])
def receive_alert():
    data = request.json
    print(f"[ALERT] Received: {data.get('alert_id', 'unknown')}")
    
    if 'user' in session:
        try:
            new_alert = Alert(
                alert_id=data.get('alert_id'),
                user_email=session['user'],
                reason=data.get('reason', ''),
                files=json.dumps(data.get('files', [])),
                blockchain_tx=data.get('blockchain_tx')
            )
            db.session.add(new_alert)
            db.session.commit()
        except Exception as e:
            print(f"Database error: {e}")
    
    socketio.emit('new_alert', data)
    return jsonify({'status': 'received'})

@app.route('/api/event', methods=['POST'])
def receive_event():
    data = request.json
    socketio.emit('new_event', data)
    return jsonify({'status': 'received'})

@app.route('/api/status', methods=['POST'])
def receive_status():
    data = request.json
    socketio.emit('monitor_status', data)
    return jsonify({'status': 'received'})

@app.route('/api/threat_status', methods=['GET', 'POST'])
def threat_status():
    if request.method == 'POST':
        data = request.json
        socketio.emit('threat_status_update', data)
        return jsonify({'status': 'received'})
    return jsonify({'status': 'clear', 'message': 'System ready'})

@app.route('/api/contract_abi', methods=['GET'])
def get_contract_abi():
    return jsonify({
        'address': CONTRACT_ADDRESS,
        'abi': CONTRACT_ABI
    })

@app.route('/api/store_on_blockchain', methods=['POST'])
def api_store_on_blockchain():
    data = request.json
    alert_id = data.get('alert_id')
    tx_hash = data.get('tx_hash')
    user_address = data.get('user_address')
    
    if not tx_hash:
        return jsonify({'success': False, 'error': 'Transaction hash required'})
    
    alerts = []
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE, 'r') as f:
            alerts = [json.loads(line) for line in f if line.strip()]
    
    for alert in alerts:
        if alert.get('alert_id') == alert_id:
            alert['blockchain_tx'] = tx_hash
            alert['stored_by'] = user_address
            break
    
    with open(ALERT_FILE, 'w') as f:
        for alert in alerts:
            f.write(json.dumps(alert) + '\n')
    
    db_alert = Alert.query.filter_by(alert_id=alert_id).first()
    if db_alert:
        db_alert.blockchain_tx = tx_hash
        db_alert.stored_by = user_address
        db.session.commit()
    
    socketio.emit('blockchain_update', {'alert_id': alert_id, 'tx_hash': tx_hash, 'user': user_address})
    
    return jsonify({'success': True, 'tx_hash': tx_hash})

@app.route('/api/clear_logs', methods=['POST'])
def api_clear_logs():
    if 'user' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    if os.path.exists(ALERT_FILE):
        os.rename(ALERT_FILE, f"logs/alerts_backup_{int(time.time())}.json")
    if os.path.exists(EVENT_FILE):
        os.rename(EVENT_FILE, f"logs/events_backup_{int(time.time())}.json")
    
    seen_file = "logs/seen_files.json"
    if os.path.exists(seen_file):
        os.remove(seen_file)
    
    return jsonify({'success': True, 'message': 'Logs cleared'})

# WebSocket events
@socketio.on('connect')
def handle_connect():
    print(f"Client connected: {request.sid}")

@socketio.on('disconnect')
def handle_disconnect():
    print(f"Client disconnected: {request.sid}")

def open_browser():
    time.sleep(1.5)
    webbrowser.open("http://localhost:5000")

if __name__ == '__main__':
    print("="*60)
    print("🛡️ RANSOMWARE DETECTOR - READY")
    print("="*60)
    print(f"📊 Database: {'PostgreSQL' if 'postgresql' in DATABASE_URL else 'SQLite'}")
    print("📍 Homepage: http://localhost:5000")
    print("📍 Login: http://localhost:5000/login")
    print("📍 Dashboard: http://localhost:5000/dashboard")
    print("="*60)
    print("Make sure monitor.py is running in another terminal!")
    print("="*60)
    print("🛡️ Developed by Alvina Parmar")
    print("="*60)
    
    threading.Thread(target=open_browser, daemon=True).start()
    # REMOVED the problematic allow_unsafe_werkzeug parameter
    socketio.run(app, debug=True, port=5000, host='0.0.0.0')