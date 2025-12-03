"""
CIS Benchmark Implementation for AUDIT Tool
Center for Internet Security Benchmarks v1.0
"""

import os
import subprocess
import re

class CISBenchmarks:
    """CIS Security Benchmarks Implementation"""
    
    def __init__(self):
        self.benchmarks = {
            'level1': self.get_level1_benchmarks(),
            'level2': self.get_level2_benchmarks(),
            'level3': self.get_level3_benchmarks()
        }
    
    def get_level1_benchmarks(self):
        """CIS Level 1 - Basic Security"""
        return [
            # Initial Setup
            {
                'id': 'CIS-1.1.1',
                'title': 'Ensure mounting of cramfs filesystems is disabled',
                'check': self.check_cramfs_disabled,
                'remediation': 'Run: echo "install cramfs /bin/true" >> /etc/modprobe.d/cramfs.conf'
            },
            {
                'id': 'CIS-1.1.2',
                'title': 'Ensure mounting of freevxfs filesystems is disabled',
                'check': self.check_freevxfs_disabled,
                'remediation': 'Run: echo "install freevxfs /bin/true" >> /etc/modprobe.d/freevxfs.conf'
            },
            # Services
            {
                'id': 'CIS-2.1.1',
                'title': 'Ensure time synchronization is in use',
                'check': self.check_time_synchronization,
                'remediation': 'Install and enable chrony or systemd-timesyncd'
            },
            {
                'id': 'CIS-2.2.1',
                'title': 'Ensure X Window System is not installed',
                'check': self.check_x11_not_installed,
                'remediation': 'Remove X11 packages: apt remove xserver-xorg*'
            },
            # Network Configuration
            {
                'id': 'CIS-3.1.1',
                'title': 'Ensure IP forwarding is disabled',
                'check': self.check_ip_forwarding_disabled,
                'remediation': 'Set net.ipv4.ip_forward = 0 in /etc/sysctl.conf'
            },
            {
                'id': 'CIS-3.2.1',
                'title': 'Ensure source routed packets are not accepted',
                'check': self.check_source_route_disabled,
                'remediation': 'Set net.ipv4.conf.all.accept_source_route = 0 in /etc/sysctl.conf'
            }
        ]
    
    def get_level2_benchmarks(self):
        """CIS Level 2 - Enhanced Security"""
        level2 = self.get_level1_benchmarks()  # Include Level 1
        
        # Additional Level 2 checks
        level2.extend([
            # Logging and Auditing
            {
                'id': 'CIS-4.1.1',
                'title': 'Ensure auditing is enabled',
                'check': self.check_audit_enabled,
                'remediation': 'Install and enable auditd: apt install auditd && systemctl enable auditd'
            },
            {
                'id': 'CIS-4.1.2',
                'title': 'Ensure auditd service is enabled',
                'check': self.check_auditd_service,
                'remediation': 'Enable auditd: systemctl enable auditd && systemctl start auditd'
            },
            # Access, Authentication and Authorization
            {
                'id': 'CIS-5.1.1',
                'title': 'Ensure cron daemon is enabled',
                'check': self.check_cron_enabled,
                'remediation': 'Enable cron: systemctl enable cron'
            },
            {
                'id': 'CIS-5.2.1',
                'title': 'Ensure permissions on /etc/ssh/sshd_config are configured',
                'check': self.check_sshd_config_permissions,
                'remediation': 'Run: chmod 600 /etc/ssh/sshd_config'
            },
            # System Maintenance
            {
                'id': 'CIS-6.1.1',
                'title': 'Ensure permissions on /etc/passwd are configured',
                'check': self.check_passwd_permissions,
                'remediation': 'Run: chmod 644 /etc/passwd'
            },
            {
                'id': 'CIS-6.1.2',
                'title': 'Ensure permissions on /etc/passwd- are configured',
                'check': self.check_passwd_backup_permissions,
                'remediation': 'Run: chmod 600 /etc/passwd-'
            }
        ])
        
        return level2
    
    def get_level3_benchmarks(self):
        """CIS Level 3 - Maximum Security"""
        level3 = self.get_level2_benchmarks()  # Include Level 1 & 2
        
        # Additional Level 3 checks
        level3.extend([
            # Advanced Security
            {
                'id': 'CIS-7.1.1',
                'title': 'Ensure AppArmor is installed',
                'check': self.check_apparmor_installed,
                'remediation': 'Install AppArmor: apt install apparmor apparmor-utils'
            },
            {
                'id': 'CIS-7.1.2',
                'title': 'Ensure AppArmor is enabled in the bootloader configuration',
                'check': self.check_apparmor_enabled,
                'remediation': 'Update GRUB: update-grub'
            },
            # Advanced Network Security
            {
                'id': 'CIS-3.5.1',
                'title': 'Ensure DCCP is disabled',
                'check': self.check_dccp_disabled,
                'remediation': 'Run: echo "install dccp /bin/true" >> /etc/modprobe.d/dccp.conf'
            },
            {
                'id': 'CIS-3.5.2',
                'title': 'Ensure SCTP is disabled',
                'check': self.check_sctp_disabled,
                'remediation': 'Run: echo "install sctp /bin/true" >> /etc/modprobe.d/sctp.conf'
            }
        ])
        
        return level3
    
    # Check implementation methods
    def check_cramfs_disabled(self):
        try:
            result = subprocess.run(['modprobe', '-n', '-v', 'cramfs'], capture_output=True, text=True)
            return 'install /bin/true' in result.stdout or 'install /bin/false' in result.stdout
        except:
            return False
    
    def check_freevxfs_disabled(self):
        try:
            result = subprocess.run(['modprobe', '-n', '-v', 'freevxfs'], capture_output=True, text=True)
            return 'install /bin/true' in result.stdout or 'install /bin/false' in result.stdout
        except:
            return False
    
    def check_time_synchronization(self):
        for service in ['chrony', 'systemd-timesyncd', 'ntp', 'ntpd']:
            try:
                result = subprocess.run(['systemctl', 'is-active', service], capture_output=True, text=True)
                if result.stdout.strip() == 'active':
                    return True
            except:
                continue
        return False
    
    def check_x11_not_installed(self):
        try:
            result = subprocess.run(['dpkg', '-l', 'xserver-xorg*'], capture_output=True, text=True)
            return result.returncode != 0 or 'no packages found' in result.stdout
        except:
            return True
    
    def check_ip_forwarding_disabled(self):
        try:
            result = subprocess.run(['sysctl', 'net.ipv4.ip_forward'], capture_output=True, text=True)
            return 'net.ipv4.ip_forward = 0' in result.stdout
        except:
            return False
    
    def check_source_route_disabled(self):
        try:
            result = subprocess.run(['sysctl', 'net.ipv4.conf.all.accept_source_route'], capture_output=True, text=True)
            return 'net.ipv4.conf.all.accept_source_route = 0' in result.stdout
        except:
            return False
    
    def check_audit_enabled(self):
        try:
            result = subprocess.run(['systemctl', 'is-enabled', 'auditd'], capture_output=True, text=True)
            return result.stdout.strip() in ['enabled', 'masked']
        except:
            return False
    
    def check_auditd_service(self):
        try:
            result = subprocess.run(['systemctl', 'is-active', 'auditd'], capture_output=True, text=True)
            return result.stdout.strip() == 'active'
        except:
            return False
    
    def check_cron_enabled(self):
        for service in ['cron', 'crond']:
            try:
                result = subprocess.run(['systemctl', 'is-enabled', service], capture_output=True, text=True)
                if result.stdout.strip() in ['enabled', 'masked']:
                    return True
            except:
                continue
        return False
    
    def check_sshd_config_permissions(self):
        ssh_config = '/etc/ssh/sshd_config'
        if os.path.exists(ssh_config):
            try:
                stat_info = os.stat(ssh_config)
                permissions = oct(stat_info.st_mode)[-3:]
                return permissions in ['600', '644']
            except:
                return False
        return False
    
    def check_passwd_permissions(self):
        if os.path.exists('/etc/passwd'):
            try:
                stat_info = os.stat('/etc/passwd')
                permissions = oct(stat_info.st_mode)[-3:]
                return permissions == '644'
            except:
                return False
        return False
    
    def check_passwd_backup_permissions(self):
        if os.path.exists('/etc/passwd-'):
            try:
                stat_info = os.stat('/etc/passwd-')
                permissions = oct(stat_info.st_mode)[-3:]
                return permissions in ['600', '644']
            except:
                return False
        return False
    
    def check_apparmor_installed(self):
        try:
            result = subprocess.run(['dpkg', '-l', 'apparmor'], capture_output=True, text=True)
            return result.returncode == 0 and 'apparmor' in result.stdout
        except:
            return False
    
    def check_apparmor_enabled(self):
        try:
            result = subprocess.run(['aa-status'], capture_output=True, text=True)
            return result.returncode == 0 and 'apparmor module is loaded' in result.stdout
        except:
            return False
    
    def check_dccp_disabled(self):
        try:
            result = subprocess.run(['modprobe', '-n', '-v', 'dccp'], capture_output=True, text=True)
            return 'install /bin/true' in result.stdout or 'install /bin/false' in result.stdout
        except:
            return False
    
    def check_sctp_disabled(self):
        try:
            result = subprocess.run(['modprobe', '-n', '-v', 'sctp'], capture_output=True, text=True)
            return 'install /bin/true' in result.stdout or 'install /bin/false' in result.stdout
        except:
            return False
    
    def run_cis_check(self, benchmark):
        """Run a single CIS check"""
        try:
            passed = benchmark['check']()
            return {
                'id': benchmark['id'],
                'title': benchmark['title'],
                'passed': passed,
                'remediation': benchmark['remediation'] if not passed else None
            }
        except Exception as e:
            return {
                'id': benchmark['id'],
                'title': benchmark['title'],
                'passed': False,
                'error': str(e),
                'remediation': 'Check failed to execute'
            }
    
    def run_cis_audit(self, level='2'):
        """Run comprehensive CIS audit for specified level"""
        benchmarks = self.benchmarks.get(level, self.benchmarks['level2'])
        
        results = {
            'cis_level': level,
            'total_checks': len(benchmarks),
            'passed_checks': 0,
            'failed_checks': 0,
            'checks': []
        }
        
        print(f"\n[*] Running CIS Level {level} Audit...")
        print(f"[*] Checking {len(benchmarks)} benchmarks...")
        
        for benchmark in benchmarks:
            check_result = self.run_cis_check(benchmark)
            results['checks'].append(check_result)
            
            if check_result['passed']:
                results['passed_checks'] += 1
                print(f"  [✓] {benchmark['id']}: {benchmark['title']}")
            else:
                results['failed_checks'] += 1
                print(f"  [✗] {benchmark['id']}: {benchmark['title']}")
        
        results['compliance_score'] = (results['passed_checks'] / results['total_checks']) * 100
        
        print(f"\n[+] CIS Level {level} Audit Complete:")
        print(f"    Total Checks: {results['total_checks']}")
        print(f"    Passed: {results['passed_checks']}")
        print(f"    Failed: {results['failed_checks']}")
        print(f"    Compliance Score: {results['compliance_score']:.1f}%")
        
        return results