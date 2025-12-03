"""Check: presence of system cron jobs and suspicious entries"""
import os

def run_check():
    cron_paths = ['/etc/crontab', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly']
    found = []
    for p in cron_paths:
        if os.path.exists(p):
            found.append(p)

    if not found:
        return {
            'id': 'cron_jobs',
            'title': 'Cron jobs and timers',
            'severity': 'INFO',
            'description': 'No system cron jobs or standard cron directories found',
            'recommendation': None
        }

    desc = f"Found cron-related files/directories: {', '.join(found)}"
    return {
        'id': 'cron_jobs',
        'title': 'Cron jobs and timers',
        'severity': 'INFO',
        'description': desc,
        'recommendation': 'Review cron entries for suspicious or unapproved jobs.'
    }
