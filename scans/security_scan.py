import subprocess
import re
import os
import pwd
import grp

class SecurityScanner:
    def __init__(self):
        self.findings = []
    
    def run_vulnerability_assessment(self, target=None, intensive=False):
        """Run comprehensive system security audit like Lynis"""
        print("[*] Starting comprehensive system security audit...")
        
        results = {
            'scan_type': 'system_security',
            'findings': [],
            'tests_performed': []
        }
        
        # System information gathering
        self._gather_system_info(results)
        
        # Security checks (Lynis-style)
        self._check_boot_services(results)
        self._check_kernel_parameters(results)
        self._check_file_permissions(results)
        self._check_user_security(results)
        self._check_ssh_security(results)
        self._check_network_security(results)
        self._check_logging_auditing(results)
        self._check_malware_prevention(results)
        
        if intensive:
            self._check_database_security(results)
            self._check_webserver_security(results)
            self._check_mail_security(results)
        
        return results
    
    def _gather_system_info(self, results):
        """Gather basic system information"""
        try:
            # OS information
            with open('/etc/os-release', 'r') as f:
                os_info = f.read()
            
            # Kernel version
            kernel = os.uname().release
            
            # Hostname
            hostname = os.uname().nodename
            
            results['system_info'] = {
                'hostname': hostname,
                'kernel': kernel,
                'os_info': os_info[:500]  # Limit size
            }
            
        except Exception as e:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'System info collection partial',
                'description': f'Could not gather all system info: {str(e)}'
            })
    
    def _check_boot_services(self, results):
        """Check boot services and runlevel"""
        try:
            # Check if systemd is available
            cmd = "systemctl list-unit-files --type=service --state=enabled | head -20"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode == 0:
                enabled_services = len([line for line in result.stdout.split('\n') if '.service' in line])
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'Boot services check',
                    'description': f'Found {enabled_services} enabled services'
                })
        except Exception as e:
            pass
    
    def _check_kernel_parameters(self, results):
        """Check important kernel security parameters"""
        important_params = {
            'kernel.randomize_va_space': '2',
            'net.ipv4.ip_forward': '0',
            'net.ipv4.conf.all.accept_redirects': '0',
            'net.ipv4.conf.all.send_redirects': '0'
        }
        
        for param, expected_value in important_params.items():
            try:
                cmd = f"sysctl {param}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0:
                    current_value = result.stdout.split('=')[1].strip()
                    if current_value != expected_value:
                        results['findings'].append({
                            'severity': 'WARNING',
                            'title': f'Kernel parameter {param} misconfigured',
                            'description': f'Current: {current_value}, Expected: {expected_value}',
                            'recommendation': f'Add {param} = {expected_value} to /etc/sysctl.conf'
                        })
            except Exception:
                pass
    
    def _check_file_permissions(self, results):
        """Check critical file permissions"""
        critical_files = [
            ('/etc/passwd', '644'),
            ('/etc/shadow', '640'), 
            ('/etc/gshadow', '640'),
            ('/etc/group', '644'),
            ('/etc/sudoers', '440')
        ]
        
        for file_path, expected_perm in critical_files:
            if os.path.exists(file_path):
                try:
                    stat_info = os.stat(file_path)
                    permissions = oct(stat_info.st_mode)[-3:]
                    
                    if permissions != expected_perm:
                        results['findings'].append({
                            'severity': 'CRITICAL' if 'shadow' in file_path else 'WARNING',
                            'title': f'Insecure permissions on {file_path}',
                            'description': f'Permissions are {permissions}, should be {expected_perm}',
                            'recommendation': f'Run: sudo chmod {expected_perm} {file_path}'
                        })
                except Exception:
                    pass
    
    def _check_user_security(self, results):
        """Check user account security"""
        try:
            # Check for empty passwords
            cmd = "awk -F: '($2 == \"\") {print $1}' /etc/shadow"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.stdout.strip():
                results['findings'].append({
                    'severity': 'CRITICAL',
                    'title': 'Accounts with empty passwords',
                    'description': f'Users: {result.stdout.strip()}',
                    'recommendation': 'Set passwords for these accounts or lock them'
                })
            
            # Check password aging
            cmd = "awk -F: '($5 > 90) {print $1}' /etc/shadow"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.stdout.strip():
                results['findings'].append({
                    'severity': 'WARNING',
                    'title': 'Passwords not expiring',
                    'description': 'Some passwords never expire',
                    'recommendation': 'Set password expiration policy'
                })
                
        except Exception as e:
            pass
    
    def _check_ssh_security(self, results):
        """Check SSH server security"""
        ssh_config = '/etc/ssh/sshd_config'
        if os.path.exists(ssh_config):
            try:
                with open(ssh_config, 'r') as f:
                    content = f.read().lower()
                
                checks = [
                    ('PasswordAuthentication yes', 'WARNING', 'SSH password authentication enabled'),
                    ('PermitRootLogin yes', 'CRITICAL', 'SSH root login enabled'),
                    ('Protocol 1', 'CRITICAL', 'SSH Protocol 1 enabled'),
                    ('X11Forwarding yes', 'WARNING', 'SSH X11 forwarding enabled')
                ]
                
                for check, severity, message in checks:
                    if check in content and not any(line.strip().startswith('#') for line in content.split('\n') if check in line):
                        results['findings'].append({
                            'severity': severity,
                            'title': message,
                            'description': f'Found {check} in SSH config',
                            'recommendation': f'Disable in {ssh_config}'
                        })
                        
            except Exception:
                pass
    
    def _check_network_security(self, results):
        """Check network security settings"""
        try:
            # Check firewall status
            for cmd in ["ufw status", "iptables -L", "firewall-cmd --state"]:
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0:
                    if "inactive" in result.stdout.lower() or "not running" in result.stdout.lower():
                        results['findings'].append({
                            'severity': 'WARNING',
                            'title': 'Firewall not active',
                            'description': 'System firewall is not enabled',
                            'recommendation': 'Enable and configure firewall'
                        })
                    break
                    
            # Check listening services
            cmd = "ss -tuln | grep LISTEN"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.returncode == 0:
                listening_services = len(result.stdout.strip().split('\n'))
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'Network services listening',
                    'description': f'Found {listening_services} listening services'
                })
                
        except Exception:
            pass
    
    def _check_logging_auditing(self, results):
        """Check logging and auditing configuration"""
        try:
            # Check if auditd is running
            cmd = "systemctl is-active auditd"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            if result.stdout.strip() != 'active':
                results['findings'].append({
                    'severity': 'WARNING',
                    'title': 'Audit daemon not running',
                    'description': 'System auditing may not be enabled',
                    'recommendation': 'Install and enable auditd'
                })
                
            # Check logrotate configuration
            if os.path.exists('/etc/logrotate.conf'):
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'Log rotation configured',
                    'description': 'System logs are being rotated'
                })
                
        except Exception:
            pass
    
    def _check_malware_prevention(self, results):
        """Check malware prevention tools"""
        tools = ['rkhunter', 'chkrootkit', 'clamav', 'aide']
        found_tools = []
        
        for tool in tools:
            try:
                subprocess.run(['which', tool], capture_output=True, check=True)
                found_tools.append(tool)
            except subprocess.CalledProcessError:
                pass
        
        if found_tools:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'Security tools installed',
                'description': f'Found: {", ".join(found_tools)}'
            })
        else:
            results['findings'].append({
                'severity': 'WARNING',
                'title': 'No security tools detected',
                'description': 'Consider installing malware scanners',
                'recommendation': 'Install tools like rkhunter, chkrootkit, or clamav'
            })
    
    def _check_database_security(self, results):
        """Check database security (if intensive)"""
        # Check if common databases are running
        databases = ['mysql', 'postgresql', 'mongodb']
        for db in databases:
            try:
                cmd = f"systemctl is-active {db}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.stdout.strip() == 'active':
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': f'{db} service running',
                        'description': f'Database {db} is active',
                        'recommendation': f'Secure {db} configuration'
                    })
            except Exception:
                pass
    
    def _check_webserver_security(self, results):
        """Check web server security (if intensive)"""
        webservers = ['apache2', 'nginx', 'httpd']
        for server in webservers:
            try:
                cmd = f"systemctl is-active {server}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.stdout.strip() == 'active':
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': f'{server} service running',
                        'description': f'Web server {server} is active',
                        'recommendation': f'Secure {server} configuration'
                    })
            except Exception:
                pass
    
    def _check_mail_security(self, results):
        """Check mail server security (if intensive)"""
        mail_servers = ['postfix', 'sendmail', 'exim']
        for server in mail_servers:
            try:
                cmd = f"systemctl is-active {server}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.stdout.strip() == 'active':
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': f'{server} service running',
                        'description': f'Mail server {server} is active',
                        'recommendation': f'Secure {server} configuration'
                    })
            except Exception:
                pass