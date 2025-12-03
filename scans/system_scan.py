import subprocess
import os

class SystemScanner:
    def __init__(self):
        self.findings = []
    
    def run_security_audit(self):
        """Run system security audit"""
        print("[*] Starting system security audit...")
        
        results = {
            'scan_type': 'system',
            'findings': [],
            'checks_performed': []
        }
        
        # Run various system checks
        self._check_file_permissions(results)
        self._check_sudo_status(results)
        self._check_ssh_config(results)
        self._check_users_groups(results)
        
        return results
    
    def _check_file_permissions(self, results):
        """Check critical file permissions"""
        critical_files = [
            '/etc/passwd',
            '/etc/shadow', 
            '/etc/sudoers',
            '/etc/ssh/sshd_config'
        ]
        
        for file_path in critical_files:
            if os.path.exists(file_path):
                try:
                    stat_info = os.stat(file_path)
                    permissions = oct(stat_info.st_mode)[-3:]
                    
                    if file_path == '/etc/shadow' and permissions != '640':
                        results['findings'].append({
                            'severity': 'CRITICAL',
                            'title': f'Insecure permissions on {file_path}',
                            'description': f'Permissions are {permissions}, should be 640',
                            'recommendation': f'Run: sudo chmod 640 {file_path}'
                        })
                    elif permissions not in ['600', '644', '640']:
                        results['findings'].append({
                            'severity': 'WARNING',
                            'title': f'Review permissions on {file_path}',
                            'description': f'Current permissions: {permissions}'
                        })
                        
                except Exception as e:
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': f'Could not check {file_path}',
                        'description': str(e)
                    })
    
    def _check_sudo_status(self, results):
        """Check sudo configuration"""
        try:
            cmd = "sudo -n true"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'Sudo access available',
                    'description': 'User has sudo privileges'
                })
            else:
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'Limited sudo access',
                    'description': 'User may have limited sudo privileges'
                })
                
        except Exception as e:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'Sudo check failed',
                'description': str(e)
            })
    
    def _check_ssh_config(self, results):
        """Check SSH configuration"""
        ssh_config = '/etc/ssh/sshd_config'
        if os.path.exists(ssh_config):
            try:
                with open(ssh_config, 'r') as f:
                    content = f.read().lower()
                
                checks = [
                    ('PasswordAuthentication yes', 'WARNING', 'SSH password authentication enabled'),
                    ('PermitRootLogin yes', 'CRITICAL', 'SSH root login enabled'),
                    ('Protocol 1', 'CRITICAL', 'SSH Protocol 1 enabled')
                ]
                
                for check, severity, message in checks:
                    if check in content:
                        results['findings'].append({
                            'severity': severity,
                            'title': message,
                            'description': f'Found {check} in SSH config',
                            'recommendation': f'Disable {check.split()[0]} in {ssh_config}'
                        })
                        
            except Exception as e:
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'SSH config check failed',
                    'description': str(e)
                })
    
    def _check_users_groups(self, results):
        """Check user and group configuration"""
        try:
            # Check for users with UID 0 (other than root)
            cmd = "getent passwd | awk -F: '$3 == 0 {print $1}'"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            users_with_uid0 = [line.strip() for line in result.stdout.split('\n') if line.strip() and line.strip() != 'root']
            
            if users_with_uid0:
                results['findings'].append({
                    'severity': 'CRITICAL',
                    'title': 'Non-root users with UID 0',
                    'description': f'Users with root UID: {", ".join(users_with_uid0)}',
                    'recommendation': 'Change UID for these users or remove them'
                })
                
        except Exception as e:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'User/group check failed',
                'description': str(e)
            })