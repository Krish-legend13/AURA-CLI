"""Check: Available disk space on root partition"""
import shutil

def run_check():
    try:
        total, used, free = shutil.disk_usage('/')
        # free in GB
        free_gb = free / (1024**3)
        severity = 'INFO'
        description = f"Free disk space on '/': {free_gb:.1f} GB"
        recommendation = None

        if free_gb < 1:
            severity = 'CRITICAL'
            recommendation = 'Free up disk space on root partition.'
        elif free_gb < 5:
            severity = 'WARNING'
            recommendation = 'Consider cleaning logs or removing unused files.'

        return {
            'id': 'disk_space_root',
            'title': 'Root partition disk space',
            'severity': severity,
            'description': description,
            'recommendation': recommendation
        }
    except Exception as e:
        return {
            'id': 'disk_space_root',
            'title': 'Root partition disk space',
            'severity': 'INFO',
            'description': f'Could not determine disk space: {e}',
            'recommendation': None
        }
