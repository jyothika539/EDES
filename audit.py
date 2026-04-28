"""
Audit Trail Module for Encrypted Digital Evidence Storage
- Logs all system actions
- Provides audit log retrieval
"""

import lmdb
import json
import os
from datetime import datetime

# Database configuration
DB_PATH = './evidence_db'
DB_MAP_SIZE = 1024 * 1024 * 100  # 100MB
AUDIT_DB = b'audit_logs'

# Action types
ACTION_LOGIN = 'LOGIN'
ACTION_LOGOUT = 'LOGOUT'
ACTION_UPLOAD = 'UPLOAD'
ACTION_DOWNLOAD = 'DOWNLOAD'
ACTION_VIEW = 'VIEW'
ACTION_VERIFY = 'VERIFY'
ACTION_ACCESS_REQUEST = 'ACCESS_REQUEST'
ACTION_ACCESS_GRANT = 'ACCESS_GRANT'
ACTION_ACCESS_REVOKE = 'ACCESS_REVOKE'
ACTION_SIGNUP = 'SIGNUP'
ACTION_DELETE = 'DELETE'


def get_env():
    """Get or create LMDB environment"""
    os.makedirs(DB_PATH, exist_ok=True)
    env = lmdb.open(DB_PATH, map_size=DB_MAP_SIZE, max_dbs=10)
    return env


def log_action(username: str, action: str, details: dict = None, ip_address: str = None) -> bool:
    """
    Log an action to the audit trail
    
    Args:
        username: User performing the action
        action: Type of action (use ACTION_* constants)
        details: Additional details about the action
        ip_address: IP address of the user
    
    Returns:
        True if logged successfully
    """
    env = get_env()
    try:
        with env.begin(write=True) as txn:
            audit_db = env.open_db(AUDIT_DB, txn=txn, create=True)
            
            # Generate unique log ID based on timestamp
            timestamp = datetime.now()
            log_id = f"{timestamp.timestamp()}:{username}:{action}"
            
            log_entry = {
                'username': username,
                'action': action,
                'details': details or {},
                'ip_address': ip_address,
                'timestamp': timestamp.isoformat(),
                'date': timestamp.strftime('%Y-%m-%d'),
                'time': timestamp.strftime('%H:%M:%S')
            }
            
            txn.put(log_id.encode(), json.dumps(log_entry).encode(), db=audit_db)
            return True
    except Exception as e:
        print(f"Audit log error: {e}")
        return False
    finally:
        env.close()


def get_all_logs() -> list:
    """Get all audit logs, sorted by timestamp (newest first)"""
    env = get_env()
    logs = []
    try:
        with env.begin() as txn:
            audit_db = env.open_db(AUDIT_DB, txn=txn, create=True)
            cursor = txn.cursor(db=audit_db)
            for key, value in cursor:
                log = json.loads(value.decode())
                log['id'] = key.decode()
                logs.append(log)
        
        # Sort by timestamp (newest first)
        logs.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        return logs
    finally:
        env.close()


def get_logs_by_user(username: str) -> list:
    """Get all logs for a specific user"""
    all_logs = get_all_logs()
    return [log for log in all_logs if log.get('username') == username]


def get_logs_by_action(action: str) -> list:
    """Get all logs for a specific action type"""
    all_logs = get_all_logs()
    return [log for log in all_logs if log.get('action') == action]


def get_logs_by_date(date_str: str) -> list:
    """Get all logs for a specific date (YYYY-MM-DD format)"""
    all_logs = get_all_logs()
    return [log for log in all_logs if log.get('date') == date_str]


def get_logs_for_evidence(evidence_id: str) -> list:
    """Get all logs related to specific evidence"""
    all_logs = get_all_logs()
    return [log for log in all_logs if log.get('details', {}).get('evidence_id') == evidence_id]


def get_recent_logs(limit: int = 50) -> list:
    """Get most recent logs"""
    all_logs = get_all_logs()
    return all_logs[:limit]


def get_user_activity(username: str, limit: int = 20) -> list:
    """Get recent activity for a specific user"""
    user_logs = get_logs_by_user(username)
    return user_logs[:limit]


def format_log_message(log: dict) -> str:
    """Format a log entry for display"""
    action_messages = {
        ACTION_LOGIN: "logged in",
        ACTION_LOGOUT: "logged out",
        ACTION_UPLOAD: "uploaded evidence",
        ACTION_DOWNLOAD: "downloaded evidence",
        ACTION_VIEW: "viewed evidence",
        ACTION_VERIFY: "verified evidence integrity",
        ACTION_ACCESS_REQUEST: "requested access",
        ACTION_ACCESS_GRANT: "granted access",
        ACTION_ACCESS_REVOKE: "revoked access",
        ACTION_SIGNUP: "created account",
        ACTION_DELETE: "deleted evidence"
    }
    
    action = log.get('action', 'unknown')
    message = action_messages.get(action, action)
    details = log.get('details', {})
    
    if 'evidence_id' in details:
        message += f" (Evidence: {details['evidence_id']})"
    if 'target_user' in details:
        message += f" for user: {details['target_user']}"
    
    return f"{log.get('username', 'Unknown')} {message}"
