"""Check: Report kernel version and warn if older than a threshold"""
import platform

def run_check():
    try:
        uname = platform.uname()
        kernel = uname.release
        # quick parse major.minor
        parts = kernel.split('.')
        major = int(parts[0]) if parts and parts[0].isdigit() else 0
        minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

        severity = 'INFO'
        recommendation = None
        if major < 4:
            severity = 'WARNING'
            recommendation = 'Consider upgrading kernel to a supported version.'

        return {
            'id': 'kernel_version',
            'title': 'Kernel version',
            'severity': severity,
            'description': f'Kernel: {kernel}',
            'recommendation': recommendation
        }
    except Exception as e:
        return {
            'id': 'kernel_version',
            'title': 'Kernel version',
            'severity': 'INFO',
            'description': f'Could not determine kernel: {e}',
            'recommendation': None
        }
