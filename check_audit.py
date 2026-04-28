import audit

def check_audit():
    print("--- Recent Audit Logs ---")
    logs = audit.get_recent_logs(20)
    if not logs:
        print("No logs found.")
    for log in logs:
        print(f"[{log['timestamp']}] User: {log['username']}, Action: {log['action']}, Details: {log['details']}")

if __name__ == "__main__":
    check_audit()
