"""
Encrypted Digital Evidence Storage with Controlled Access Verification
Main Flask Application
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
import uuid
from datetime import datetime
import io

# Local imports
import crypto_utils
import db_utils
import audit
from access_control import login_required, admin_required, operator_required, has_evidence_access

app = Flask(__name__)
app.secret_key = 'dev_secret_key_123' # Use static key for development persistence

# Configuration
EVIDENCE_STORAGE_PATH = './evidence_storage'
ALLOWED_EXTENSIONS = {'pdf', 'png', 'jpg', 'jpeg', 'doc', 'docx', 'txt', 'zip'}

os.makedirs(EVIDENCE_STORAGE_PATH, exist_ok=True)


def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


# ==================== PUBLIC ROUTES ====================

@app.route('/')
def home():
    """Home page"""
    return render_template('home.html')


# ==================== ADMIN ROUTES ====================

@app.route('/admin/signup', methods=['GET', 'POST'])
def admin_signup():
    """Admin signup page"""
    if request.method == 'POST':
        # Personal Information
        full_name = request.form.get('full_name', '').strip()
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        phone = request.form.get('phone', '').strip()
        
        # Security Credentials
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        admin_key = request.form.get('admin_key', '')
        
        # Validate admin key
        if admin_key != 'ADMIN_SECRET_2024':
            flash('Invalid admin registration key.', 'danger')
            return render_template('admin/signup.html')
        
        if not username or not password or not full_name:
            flash('Required fields are missing.', 'danger')
            return render_template('admin/signup.html')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('admin/signup.html')
        
        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return render_template('admin/signup.html')
        
        # Create user
        password_hash = generate_password_hash(password)
        if db_utils.create_user(username, password_hash, 'admin',
                              full_name=full_name,
                              email=email,
                              phone=phone):
            
            audit.log_action(username, audit.ACTION_SIGNUP, 
                           {'role': 'admin', 'full_name': full_name}, request.remote_addr)
            flash('Admin account created successfully. Please login.', 'success')
            return redirect(url_for('admin_login'))
        else:
            flash('Username already exists.', 'danger')
    
    return render_template('admin/signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Unified login page for all roles"""
    # If already logged in, redirect to appropriate dashboard
    if 'user' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        else:
            return redirect(url_for('operator_dashboard'))
            
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        print(f"DEBUG: Login attempt for user: {username}", flush=True)
        
        user = db_utils.get_user(username)
        
        if not user:
            print(f"DEBUG: User {username} not found in DB", flush=True)
            flash('Invalid username or password.', 'danger')
        elif not check_password_hash(user['password_hash'], password):
            print(f"DEBUG: Password mismatch for user: {username}", flush=True)
            flash('Invalid username or password.', 'danger')
        else:
            print(f"DEBUG: Login successful for user: {username}, Role: {user['role']}", flush=True)
            session['user'] = username
            session['role'] = user['role']
            audit.log_action(username, audit.ACTION_LOGIN, 
                           {'role': user['role']}, request.remote_addr)
            flash(f'Welcome back, {username}!', 'success')
            
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            else:
                return redirect(url_for('operator_dashboard'))
    
    return render_template('login.html')


@app.route('/operator/forgot-password', methods=['GET', 'POST'])
def operator_forgot_password():
    """Operator forgot password page"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        user = db_utils.get_user(username)
        if not user or user['role'] != 'operator':
            flash('Invalid operator username.', 'danger')
            return render_template('operator/forgot_password.html')
            
        if not new_password or new_password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('operator/forgot_password.html')
            
        if len(new_password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return render_template('operator/forgot_password.html')
            
        password_hash = generate_password_hash(new_password)
        if db_utils.update_user_password(username, password_hash):
            audit.log_action(username, 'PASSWORD_RESET', 
                           {'role': 'operator'}, request.remote_addr)
            flash('Password updated successfully. Please login.', 'success')
            return redirect(url_for('login'))
        else:
            flash('Failed to update password.', 'danger')
            
    return render_template('operator/forgot_password.html')


@app.route('/admin/login')
def admin_login():
    """Redirect to unified login"""
    return redirect(url_for('login'))


@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    """Admin dashboard"""
    evidence_list = db_utils.get_all_evidence()
    pending_requests = db_utils.get_pending_requests()
    recent_logs = audit.get_recent_logs(10)
    operators = db_utils.get_users_by_role('operator')
    
    stats = {
        'total_evidence': len(evidence_list),
        'pending_requests': len(pending_requests),
        'total_operators': len(operators),
        'recent_activities': len(recent_logs)
    }
    
    return render_template('admin/dashboard.html', stats=stats, 
                          recent_logs=recent_logs, pending_requests=pending_requests)


@app.route('/admin/upload', methods=['GET', 'POST'])
@admin_required
def admin_upload():
    """Evidence upload page"""
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return render_template('admin/evidence_upload.html')
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected.', 'danger')
            evidence_list = db_utils.get_all_evidence()
            return render_template('admin/evidence_upload.html', evidence_list=evidence_list)
        
        if file and allowed_file(file.filename):
            # Generate unique evidence ID
            evidence_id = str(uuid.uuid4())
            original_filename = secure_filename(file.filename)
            
            # Read file data
            file_data = file.read()
            
            # Generate encryption key
            encryption_key = crypto_utils.generate_encryption_key()
            
            # Encrypt the file
            encrypted_data = crypto_utils.encrypt_data(file_data, encryption_key)
            
            # Compute hash of encrypted data
            file_hash = crypto_utils.compute_sha256_hash(encrypted_data)
            
            # Save encrypted file
            encrypted_filename = f"{evidence_id}.enc"
            encrypted_path = os.path.join(EVIDENCE_STORAGE_PATH, encrypted_filename)
            with open(encrypted_path, 'wb') as f:
                f.write(encrypted_data)
            
            # Store metadata in database
            metadata = {
                'original_filename': original_filename,
                'encrypted_filename': encrypted_filename,
                'file_hash': file_hash,
                'file_size': len(file_data),
                'encrypted_size': len(encrypted_data),
                'uploaded_by': session['user'],
                'description': request.form.get('description', ''),
                'case_number': request.form.get('case_number', ''),
                'evidence_type': request.form.get('evidence_type', 'document')
            }
            
            db_utils.store_evidence_metadata(evidence_id, metadata)
            
            # Store encryption key
            db_utils.store_encryption_key(evidence_id, encryption_key)
            
            # Log the action
            audit.log_action(session['user'], audit.ACTION_UPLOAD, {
                'evidence_id': evidence_id,
                'original_filename': original_filename,
                'file_size': len(file_data)
            }, request.remote_addr)
            
            flash(f'Evidence uploaded successfully. ID: {evidence_id}', 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid file type.', 'danger')
    
    evidence_list = db_utils.get_all_evidence()
    return render_template('admin/evidence_upload.html', evidence_list=evidence_list)


@app.route('/admin/access-control')
@admin_required
def admin_access_control():
    """Access control management page"""
    evidence_list = db_utils.get_all_evidence()
    operators = db_utils.get_users_by_role('operator')
    pending_requests = db_utils.get_pending_requests()
    
    # Get permissions for each evidence
    for evidence in evidence_list:
        permissions = db_utils.get_evidence_permissions(evidence['id'])
        evidence['permitted_users'] = permissions.get('users', [])
    
    return render_template('admin/access_control.html', 
                          evidence_list=evidence_list, 
                          operators=operators,
                          pending_requests=pending_requests)


@app.route('/admin/grant-access', methods=['POST'])
@admin_required
def grant_access():
    """Grant access to operator"""
    evidence_id = request.form.get('evidence_id')
    username = request.form.get('username')
    
    if evidence_id and username:
        db_utils.grant_permission(evidence_id, username)
        audit.log_action(session['user'], audit.ACTION_ACCESS_GRANT, {
            'evidence_id': evidence_id,
            'target_user': username
        }, request.remote_addr)
        flash(f'Access granted to {username}.', 'success')
    else:
        flash('Invalid request.', 'danger')
    
    return redirect(url_for('admin_access_control'))


@app.route('/admin/revoke-access', methods=['POST'])
@admin_required
def revoke_access():
    """Revoke access from operator"""
    evidence_id = request.form.get('evidence_id')
    username = request.form.get('username')
    
    if evidence_id and username:
        db_utils.revoke_permission(evidence_id, username)
        audit.log_action(session['user'], audit.ACTION_ACCESS_REVOKE, {
            'evidence_id': evidence_id,
            'target_user': username
        }, request.remote_addr)
        flash(f'Access revoked from {username}.', 'success')
    else:
        flash('Invalid request.', 'danger')
    
    return redirect(url_for('admin_access_control'))


@app.route('/admin/approve-request/<request_id>')
@admin_required
def approve_request(request_id):
    """Approve access request"""
    requests = db_utils.get_all_access_requests()
    request_data = next((r for r in requests if r['id'] == request_id), None)
    
    if request_data:
        db_utils.update_request_status(request_id, 'approved')
        db_utils.grant_permission(request_data['evidence_id'], request_data['username'])
        audit.log_action(session['user'], audit.ACTION_ACCESS_GRANT, {
            'evidence_id': request_data['evidence_id'],
            'target_user': request_data['username'],
            'request_id': request_id
        }, request.remote_addr)
        flash('Access request approved.', 'success')
    else:
        flash('Request not found.', 'danger')
    
    return redirect(url_for('admin_access_control'))


@app.route('/admin/deny-request/<request_id>')
@admin_required
def deny_request(request_id):
    """Deny access request"""
    db_utils.update_request_status(request_id, 'denied')
    flash('Access request denied.', 'warning')
    return redirect(url_for('admin_access_control'))


@app.route('/admin/audit-logs')
@admin_required
def admin_audit_logs():
    """View all audit logs"""
    logs = audit.get_all_logs()
    return render_template('admin/audit_logs.html', logs=logs)


@app.route('/admin/verification')
@admin_required
def admin_verification():
    """Evidence integrity verification page"""
    evidence_list = db_utils.get_all_evidence()
    return render_template('admin/verification.html', evidence_list=evidence_list)


@app.route('/admin/verify/<evidence_id>')
@admin_required
def verify_evidence(evidence_id):
    """Verify evidence integrity"""
    metadata = db_utils.get_evidence_metadata(evidence_id)
    
    if not metadata:
        flash('Evidence not found.', 'danger')
        return redirect(url_for('admin_verification'))
    
    # Read encrypted file
    encrypted_path = os.path.join(EVIDENCE_STORAGE_PATH, metadata['encrypted_filename'])
    
    if not os.path.exists(encrypted_path):
        flash('Encrypted file not found. Evidence may be corrupted.', 'danger')
        audit.log_action(session['user'], audit.ACTION_VERIFY, {
            'evidence_id': evidence_id,
            'result': 'FILE_NOT_FOUND'
        }, request.remote_addr)
        return redirect(url_for('admin_verification'))
    
    with open(encrypted_path, 'rb') as f:
        encrypted_data = f.read()
    
    # Compute current hash
    current_hash = crypto_utils.compute_sha256_hash(encrypted_data)
    stored_hash = metadata['file_hash']
    
    # Compare hashes
    is_valid = current_hash == stored_hash
    
    audit.log_action(session['user'], audit.ACTION_VERIFY, {
        'evidence_id': evidence_id,
        'result': 'VALID' if is_valid else 'TAMPERED',
        'stored_hash': stored_hash[:16] + '...',
        'computed_hash': current_hash[:16] + '...'
    }, request.remote_addr)
    
    if is_valid:
        flash(f'✓ Evidence integrity verified. Hash matches: {current_hash[:32]}...', 'success')
    else:
        flash(f'✗ INTEGRITY VIOLATION! Evidence may have been tampered with.', 'danger')
    
    return redirect(url_for('admin_verification'))


@app.route('/admin/settings')
@admin_required
def admin_settings():
    """Admin settings page"""
    user = db_utils.get_user(session['user'])
    return render_template('admin/settings.html', user=user)


@app.route('/admin/download/<evidence_id>')
@admin_required
def admin_download(evidence_id):
    """Download decrypted evidence"""
    metadata = db_utils.get_evidence_metadata(evidence_id)
    
    if not metadata:
        flash('Evidence not found.', 'danger')
        return redirect(url_for('admin_dashboard'))
    
    # Get encryption key
    encryption_key = db_utils.get_encryption_key(evidence_id)
    
    # Read encrypted file
    encrypted_path = os.path.join(EVIDENCE_STORAGE_PATH, metadata['encrypted_filename'])
    with open(encrypted_path, 'rb') as f:
        encrypted_data = f.read()
    
    # Decrypt file
    decrypted_data = crypto_utils.decrypt_data(encrypted_data, encryption_key)
    
    # Log download
    audit.log_action(session['user'], audit.ACTION_DOWNLOAD, {
        'evidence_id': evidence_id,
        'original_filename': metadata['original_filename']
    }, request.remote_addr)
    
    # Send file
    return send_file(
        io.BytesIO(decrypted_data),
        download_name=metadata['original_filename'],
        as_attachment=True
    )


# ==================== OPERATOR ROUTES ====================

@app.route('/operator/signup', methods=['GET', 'POST'])
def operator_signup():
    """Operator signup page"""
    departments = ['Forensics', 'Cyber Security', 'Incident Response', 'Network Operations', 'Audit & Compliance']
    assignments = ['In-House Investigation', 'External Audit', 'Routine Check', 'Emergency Response']

    if request.method == 'POST':
        # Personal Information
        full_name = request.form.get('full_name', '').strip()
        username = request.form.get('operator_id', '').strip() # Using Operator ID as username
        email = request.form.get('email', '').strip()
        phone = request.form.get('phone', '').strip()
        
        # Assignment Details
        department = request.form.get('department', '')
        assignment = request.form.get('assignment', '')
        supervisor = request.form.get('supervisor', '').strip()
        
        # Security Credentials
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        
        # Validation
        if not username or not password or not full_name or not email:
            flash('Required fields are missing.', 'danger')
            return render_template('operator/signup.html', departments=departments, assignments=assignments)
        
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('operator/signup.html', departments=departments, assignments=assignments)
        
        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return render_template('operator/signup.html', departments=departments, assignments=assignments)
        
        # Create user with additional details
        password_hash = generate_password_hash(password)
        if db_utils.create_user(username, password_hash, 'operator',
                              full_name=full_name,
                              email=email,
                              phone=phone,
                              department=department,
                              assignment=assignment,
                              supervisor=supervisor):
            
            audit.log_action(username, audit.ACTION_SIGNUP, {
                'role': 'operator', 
                'full_name': full_name,
                'department': department
            }, request.remote_addr)
            
            flash('Operator account created successfully. Please login.', 'success')
            return redirect(url_for('operator_login'))
        else:
            flash('Operator ID already exists.', 'danger')
    
    return render_template('operator/signup.html', departments=departments, assignments=assignments)


@app.route('/operator/login')
def operator_login():
    """Redirect to unified login"""
    return redirect(url_for('login'))


@app.route('/operator/dashboard')
@operator_required
def operator_dashboard():
    """Operator dashboard"""
    username = session['user']
    
    # Get accessible evidence
    accessible_evidence = db_utils.get_user_accessible_evidence(username)
    
    # Get user's requests
    my_requests = db_utils.get_user_requests(username)
    
    # Get recent activity
    recent_activity = audit.get_user_activity(username, 10)
    
    stats = {
        'accessible_evidence': len(accessible_evidence),
        'pending_requests': len([r for r in my_requests if r['status'] == 'pending']),
        'total_requests': len(my_requests)
    }
    
    return render_template('operator/dashboard.html', 
                          stats=stats, 
                          evidence_list=accessible_evidence,
                          recent_activity=recent_activity)


@app.route('/operator/request-access', methods=['GET', 'POST'])
@operator_required
def operator_request_access():
    """Request access to evidence"""
    if request.method == 'POST':
        evidence_id = request.form.get('evidence_id')
        reason = request.form.get('reason', '')
        
        if evidence_id:
            db_utils.create_access_request(evidence_id, session['user'], reason)
            audit.log_action(session['user'], audit.ACTION_ACCESS_REQUEST, {
                'evidence_id': evidence_id,
                'reason': reason
            }, request.remote_addr)
            flash('Access request submitted.', 'success')
        else:
            flash('Invalid request.', 'danger')
        
        return redirect(url_for('operator_request_access'))
    
    # Get all evidence (for request selection)
    all_evidence = db_utils.get_all_evidence()
    
    # Get user's accessible evidence
    accessible = db_utils.get_user_accessible_evidence(session['user'])
    accessible_ids = [e['id'] for e in accessible]
    
    # Filter out already accessible evidence
    requestable_evidence = [e for e in all_evidence if e['id'] not in accessible_ids]
    
    # Get user's requests
    my_requests = db_utils.get_user_requests(session['user'])
    
    return render_template('operator/request_access.html', 
                          evidence_list=requestable_evidence,
                          my_requests=my_requests)


@app.route('/operator/view/<evidence_id>')
@operator_required
def operator_view_evidence(evidence_id):
    """View evidence details"""
    username = session['user']
    
    # Check permission
    if not has_evidence_access(username, evidence_id):
        flash('Access denied.', 'danger')
        return redirect(url_for('operator_dashboard'))
    
    metadata = db_utils.get_evidence_metadata(evidence_id)
    
    if not metadata:
        flash('Evidence not found.', 'danger')
        return redirect(url_for('operator_dashboard'))
    
    # Log view action
    audit.log_action(username, audit.ACTION_VIEW, {
        'evidence_id': evidence_id
    }, request.remote_addr)
    
    return render_template('operator/view_evidence.html', 
                          evidence=metadata, 
                          evidence_id=evidence_id)


@app.route('/operator/download/<evidence_id>')
@operator_required
def operator_download(evidence_id):
    """Download decrypted evidence"""
    username = session['user']
    
    # Check permission
    if not has_evidence_access(username, evidence_id):
        flash('Access denied.', 'danger')
        return redirect(url_for('operator_dashboard'))
    
    metadata = db_utils.get_evidence_metadata(evidence_id)
    
    if not metadata:
        flash('Evidence not found.', 'danger')
        return redirect(url_for('operator_dashboard'))
    
    # Get encryption key
    encryption_key = db_utils.get_encryption_key(evidence_id)
    
    # Read encrypted file
    encrypted_path = os.path.join(EVIDENCE_STORAGE_PATH, metadata['encrypted_filename'])
    with open(encrypted_path, 'rb') as f:
        encrypted_data = f.read()
    
    # Decrypt file
    decrypted_data = crypto_utils.decrypt_data(encrypted_data, encryption_key)
    
    # Log download
    audit.log_action(username, audit.ACTION_DOWNLOAD, {
        'evidence_id': evidence_id,
        'original_filename': metadata['original_filename']
    }, request.remote_addr)
    
    # Send file
    return send_file(
        io.BytesIO(decrypted_data),
        download_name=metadata['original_filename'],
        as_attachment=True
    )


@app.route('/operator/activity')
@operator_required
def operator_activity():
    """View operator's activity history"""
    logs = audit.get_logs_by_user(session['user'])
    return render_template('operator/activity_history.html', logs=logs)


# ==================== COMMON ROUTES ====================

@app.route('/logout')
def logout():
    """Logout user"""
    if 'user' in session:
        audit.log_action(session['user'], audit.ACTION_LOGOUT, {}, request.remote_addr)
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('home'))


if __name__ == '__main__':
    # Initialize database
    db_utils.init_databases()
    print("=" * 60)
    print("Encrypted Digital Evidence Storage System")
    print("=" * 60)
    print("Server starting on http://127.0.0.1:5000")
    print("Admin registration key: ADMIN_SECRET_2024")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=5000)
