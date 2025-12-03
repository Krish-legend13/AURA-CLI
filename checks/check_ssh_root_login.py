"""Check: SSH PermitRootLogin setting in sshd_config (if present)"""
import os

def _read_sshd_config(path='/etc/ssh/sshd_config'):
    if not os.path.exists(path):
        return None
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception:
        return None

def run_check():
    content = _read_sshd_config()
    if content is None:
        return {
            'id': 'ssh_root_login',
            'title': 'SSH PermitRootLogin',
            'severity': 'INFO',
            'description': '/etc/ssh/sshd_config not found or unreadable',
            'recommendation': None
        }

    # Find PermitRootLogin setting
    for line in content.splitlines():
        line_stripped = line.strip()
        if not line_stripped or line_stripped.startswith('#'):
            continue
        if 'PermitRootLogin' in line_stripped:
            parts = line_stripped.split()
            if len(parts) >= 2:
                val = parts[1].lower()
                if val in ('no', 'prohibit-password', 'without-password'):
                    return {
                        'id': 'ssh_root_login',
                        'title': 'SSH PermitRootLogin',
                        'severity': 'INFO',
                        'description': f'PermitRootLogin set to {val}',
                        'recommendation': 'Ensure root login is disabled for SSH.'
                    }
                else:
                    return {
                        'id': 'ssh_root_login',
                        'title': 'SSH PermitRootLogin',
                        'severity': 'WARNING',
                        'description': f'PermitRootLogin set to {val}',
                        'recommendation': 'Disable root SSH login or use key-based auth and restrict access.'
                    }

    # Default: not explicitly set
    return {
        'id': 'ssh_root_login',
        'title': 'SSH PermitRootLogin',
        'severity': 'INFO',
        'description': 'PermitRootLogin not explicitly set in sshd_config',
        'recommendation': 'Consider setting PermitRootLogin no to prevent root SSH login.'
    }
