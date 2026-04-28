"""
Access Control Module for Encrypted Digital Evidence Storage
- Role-based access control
- Permission management wrapper
"""

from functools import wraps
from flask import session, redirect, url_for, flash
import db_utils


# Role definitions
ROLE_ADMIN = 'admin'
ROLE_OPERATOR = 'operator'


def login_required(f):
    """Decorator to require login for a route"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """Decorator to require admin role for a route"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != ROLE_ADMIN:
            flash('Admin access required.', 'danger')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function


def operator_required(f):
    """Decorator to require operator role for a route"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') not in [ROLE_OPERATOR, ROLE_ADMIN]:
            flash('Operator or Admin access required.', 'danger')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function



def has_evidence_access(username: str, evidence_id: str) -> bool:
    """
    Check if user has access to evidence
    
    Args:
        username: Username to check
        evidence_id: Evidence ID to check access for
    
    Returns:
        True if user has access
    """
    # Get user role
    user = db_utils.get_user(username)
    if not user:
        return False
    
    # Admins have access to all evidence
    if user.get('role') == ROLE_ADMIN:
        return True
    
    # Operators need explicit permission
    return db_utils.check_permission(evidence_id, username)


def grant_evidence_access(evidence_id: str, username: str, granted_by: str) -> bool:
    """
    Grant access to evidence
    
    Args:
        evidence_id: Evidence to grant access to
        username: User to grant access to
        granted_by: Admin granting the access
    
    Returns:
        True if successful
    """
    # Verify the user granting access is admin
    admin = db_utils.get_user(granted_by)
    if not admin or admin.get('role') != ROLE_ADMIN:
        return False
    
    # Verify target user exists and is operator
    target_user = db_utils.get_user(username)
    if not target_user:
        return False
    
    return db_utils.grant_permission(evidence_id, username)


def revoke_evidence_access(evidence_id: str, username: str, revoked_by: str) -> bool:
    """
    Revoke access to evidence
    
    Args:
        evidence_id: Evidence to revoke access from
        username: User to revoke access from
        revoked_by: Admin revoking the access
    
    Returns:
        True if successful
    """
    # Verify the user revoking access is admin
    admin = db_utils.get_user(revoked_by)
    if not admin or admin.get('role') != ROLE_ADMIN:
        return False
    
    return db_utils.revoke_permission(evidence_id, username)


def get_accessible_evidence(username: str) -> list:
    """Get all evidence accessible to a user"""
    user = db_utils.get_user(username)
    if not user:
        return []
    
    if user.get('role') == ROLE_ADMIN:
        return db_utils.get_all_evidence()
    
    return db_utils.get_user_accessible_evidence(username)


def can_manage_access(username: str) -> bool:
    """Check if user can manage access permissions"""
    user = db_utils.get_user(username)
    return user and user.get('role') == ROLE_ADMIN


def get_evidence_access_list(evidence_id: str) -> list:
    """Get list of users with access to evidence"""
    permissions = db_utils.get_evidence_permissions(evidence_id)
    return permissions.get('users', [])
