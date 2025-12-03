"""Check: /etc/sudoers and /etc/sudoers.d permissions"""
import os

def run_check():
    files = ['/etc/sudoers']
    sudoers_d = '/etc/sudoers.d'
    if os.path.isdir(sudoers_d):
        try:
            for entry in os.listdir(sudoers_d):
                files.append(os.path.join(sudoers_d, entry))
        except Exception:
            pass

    problems = []
    for f in files:
        try:
            if not os.path.exists(f):
                continue
            st = os.stat(f)
            # writable by group or others
            if st.st_mode & 0o022:
                problems.append(f)
        except Exception:
            continue

    if not problems:
        return {
            'id': 'sudoers_permissions',
            'title': 'Sudoers file permissions',
            'severity': 'INFO',
            'description': 'No writable sudoers files detected',
            'recommendation': None
        }

    desc = f"Writable sudoers files: {', '.join(problems)}"
    return {
        'id': 'sudoers_permissions',
        'title': 'Sudoers file permissions',
        'severity': 'CRITICAL',
        'description': desc,
        'recommendation': 'Restrict permissions on sudoers files to root (chmod 440).'
    }
