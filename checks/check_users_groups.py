"""Check: Users, groups, and authentication details"""
import os

def run_check():
    findings = []
    
    # Check /etc/passwd and /etc/group exist
    if os.path.exists('/etc/passwd'):
        try:
            with open('/etc/passwd', 'r') as f:
                passwd_lines = f.readlines()
                user_count = len(passwd_lines)
            findings.append({
                'id': 'users_count',
                'title': 'User accounts',
                'severity': 'INFO',
                'description': f'Found {user_count} user accounts in /etc/passwd',
                'recommendation': None
            })
        except Exception as e:
            findings.append({
                'id': 'users_count',
                'title': 'User accounts',
                'severity': 'INFO',
                'description': f'Could not read /etc/passwd: {e}',
                'recommendation': None
            })
    
    # Check for accounts without passwords
    if os.path.exists('/etc/shadow'):
        try:
            with open('/etc/shadow', 'r') as f:
                lines = f.readlines()
                no_password = [l.split(':')[0] for l in lines if l.split(':')[1].strip() in ('', '!')]
                if no_password:
                    findings.append({
                        'id': 'no_password_accounts',
                        'title': 'Accounts without passwords',
                        'severity': 'WARNING',
                        'description': f'Found accounts without passwords: {", ".join(no_password[:5])}',
                        'recommendation': 'Set passwords for all active user accounts.'
                    })
        except Exception:
            pass
    
    # Check /etc/group exists
    if os.path.exists('/etc/group'):
        try:
            with open('/etc/group', 'r') as f:
                group_lines = f.readlines()
                group_count = len(group_lines)
            findings.append({
                'id': 'groups_count',
                'title': 'System groups',
                'severity': 'INFO',
                'description': f'Found {group_count} groups in /etc/group',
                'recommendation': None
            })
        except Exception:
            pass
    
    return findings if findings else [{
        'id': 'users_groups',
        'title': 'Users and groups',
        'severity': 'INFO',
        'description': 'User and group check completed',
        'recommendation': None
    }]
