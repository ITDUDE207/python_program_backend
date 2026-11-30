from flask import Flask, request, jsonify
from flask_cors import CORS
from upstash_redis import Redis
import hashlib, json, os
from datetime import datetime

app = Flask(__name__)
CORS(app)  # Allows GitHub Pages to talk to Vercel

# Connects automatically using Vercel Environment Variables
redis = Redis.from_env()

def hash_password(password):
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

def current_timestamp():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def load_users():
    data = redis.get('accounts_json')
    if data:
        return json.loads(data) if isinstance(data, str) else data
    
    # Initialize default accounts if empty
    default_users = {
        'noah': {
            'password_hash': hash_password('noah'),
            'bio': 'Original admin account.',
            'notes': [],
            'inbox': [],
            'created_at': current_timestamp(),
            'last_login': None,
        }
    }
    save_users(default_users)
    return default_users

def save_users(users):
    redis.set('accounts_json', json.dumps(users))

@app.route('/api/command', methods=['POST'])
def handle_command():
    data = request.json
    cmd = data.get('command')
    user = data.get('current_user')
    args = data.get('args', {})
    users = load_users()

    if cmd == 'signin':
        uname = args.get('username')
        pw = args.get('password')
        if uname not in users or hash_password(pw) != users[uname]['password_hash']:
            return jsonify({'success': False, 'output': 'Invalid username or password.'})
        
        users[uname]['last_login'] = current_timestamp()
        save_users(users)
        unread = sum(1 for m in users[uname]['inbox'] if not m['read'])
        msg = f"Welcome, {uname}!"
        if unread > 0:
            msg += f"\nYou have {unread} unread message(s). Type 'inbox' to view."
        return jsonify({'success': True, 'user': uname, 'output': msg})

    elif cmd == 'users':
        if not user:
            return jsonify({'success': False, 'output': 'You must sign in first.'})
        lines = ['--- Registered Users ---']
        for u, info in users.items():
            tag = ' (you)' if u == user else ''
            lines.append(f"- {u}{tag}: {info['bio']}")
        return jsonify({'success': True, 'output': '\n'.join(lines)})

    # Add your other commands (signup, addnote, sendmsg, inbox, etc.) here...

    return jsonify({'success': False, 'output': 'Unknown command.'})
