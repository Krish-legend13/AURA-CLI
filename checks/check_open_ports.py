"""Check: Report listening network ports (best-effort)"""
try:
    import psutil
    PSUTIL_AVAILABLE = True
except Exception:
    PSUTIL_AVAILABLE = False

def run_check():
    ports = []
    try:
        if PSUTIL_AVAILABLE:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN':
                    laddr = conn.laddr
                    port = laddr.port if laddr else None
                    if port and port not in ports:
                        ports.append(port)
        else:
            # fallback: do not try to run netstat here to keep portable
            ports = []

        if not ports:
            return {
                'id': 'listening_ports',
                'title': 'Listening network ports',
                'severity': 'INFO',
                'description': 'No listening ports discovered or psutil not available',
                'recommendation': 'Install psutil for improved port detection.'
            }

        sample = ','.join(str(p) for p in sorted(ports)[:10])
        return {
            'id': 'listening_ports',
            'title': 'Listening network ports',
            'severity': 'INFO',
            'description': f'Listening ports: {sample}',
            'recommendation': 'Review listening services and restrict if unneeded.'
        }
    except Exception as e:
        return {
            'id': 'listening_ports',
            'title': 'Listening network ports',
            'severity': 'INFO',
            'description': f'Port detection failed: {e}',
            'recommendation': None
        }
