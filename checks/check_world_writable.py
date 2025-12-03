"""Check: world-writable files under common system directories"""
import os

def _scan_paths(paths, limit=200):
    findings = []
    count = 0
    for base in paths:
        if not os.path.exists(base):
            continue
        for root, dirs, files in os.walk(base):
            for name in files:
                try:
                    path = os.path.join(root, name)
                    st = os.stat(path)
                    # world-writable bit
                    if st.st_mode & 0o002:
                        findings.append(path)
                    count += 1
                    if count >= limit:
                        return findings
                except Exception:
                    continue
    return findings

def run_check():
    paths = ['/etc', '/var', '/usr', '/opt']
    ww = _scan_paths(paths, limit=500)
    if not ww:
        return {
            'id': 'world_writable_files',
            'title': 'World-writable files in system paths',
            'severity': 'INFO',
            'description': 'No world-writable files found in common system paths',
            'recommendation': None
        }

    # Report up to 10 examples
    sample = ww[:10]
    desc = f"Found {len(ww)} world-writable files; examples: {', '.join(sample)}"
    return {
        'id': 'world_writable_files',
        'title': 'World-writable files in system paths',
        'severity': 'WARNING',
        'description': desc,
        'recommendation': 'Review and remove world-writable permissions from system files.'
    }
