import subprocess
import socket
import platform

class NetworkScanner:
    def __init__(self):
        self.findings = []
        self.host_os = platform.system().lower()
    
    def comprehensive_scan(self, target=None, intensive=False, specific_ports=None):
        """Run comprehensive network scan"""
        print("[*] Starting network scan...")
        
        results = {
            'scan_type': 'network',
            'findings': [],
            'services': [],
            'open_ports': []
        }
        
        # Basic network discovery
        self._run_network_discovery(target, results)
        
        # Port scanning
        self._run_port_scan(target, specific_ports, intensive, results)
        
        return results
    
    def _run_network_discovery(self, target, results):
        """Run network discovery"""
        try:
            if target:
                # Ping target with OS-specific commands
                if self.host_os == 'windows':
                    cmd = f"ping -n 2 {target}"
                else:
                    cmd = f"ping -c 2 -W 2 {target}"
                
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                
                if result.returncode == 0:
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': 'Target is reachable',
                        'description': f'Target {target} responded to ping'
                    })
                else:
                    results['findings'].append({
                        'severity': 'WARNING',
                        'title': 'Target not reachable via ICMP',
                        'description': f'Target {target} did not respond to ping. May be blocking ICMP.'
                    })
                
                # Try DNS resolution
                try:
                    ip_address = socket.gethostbyname(target)
                    results['host_info'] = {'resolved_ip': ip_address}
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': 'DNS resolution successful',
                        'description': f'Target {target} resolved to {ip_address}'
                    })
                except socket.gaierror:
                    results['findings'].append({
                        'severity': 'WARNING',
                        'title': 'DNS resolution failed',
                        'description': f'Could not resolve {target}'
                    })
            
        except Exception as e:
            results['findings'].append({
                'severity': 'WARNING',
                'title': 'Network discovery failed',
                'description': str(e)
            })
    
    def _run_port_scan(self, target, specific_ports, intensive, results):
        """Run port scanning"""
        try:
            if not target:
                target = 'localhost'
            
            # Common ports to check
            common_ports = [21, 22, 23, 25, 53, 80, 110, 443, 993, 995, 3306, 5432, 8080, 8443]
            
            if specific_ports:
                try:
                    ports = [int(p.strip()) for p in specific_ports.split(',')]
                    common_ports = ports
                except ValueError:
                    pass
            
            print(f"[*] Scanning ports on {target}...")
            open_ports_found = 0
            
            for port in common_ports:
                if self._check_port_open(target, port):
                    service = self._guess_service(port)
                    port_info = {
                        'port': port,
                        'service': service,
                        'state': 'open'
                    }
                    
                    results['open_ports'].append(port_info)
                    open_ports_found += 1
                    
                    severity = self._determine_port_severity(port, service)
                    
                    results['findings'].append({
                        'severity': severity,
                        'title': f'Open port: {port}/{service}',
                        'description': f'Port {port} ({service}) is open on {target}',
                        'recommendation': self._get_port_recommendation(port, service)
                    })
            
            if open_ports_found == 0:
                results['findings'].append({
                    'severity': 'INFO',
                    'title': 'No open ports found',
                    'description': f'No common ports open on {target}'
                })
                        
        except Exception as e:
            results['findings'].append({
                'severity': 'CRITICAL',
                'title': 'Port scan failed',
                'description': f'Error during port scanning: {str(e)}'
            })
    
    def _check_port_open(self, host, port, timeout=2):
        """Check if a specific port is open"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((host, port))
                return result == 0
        except:
            return False
    
    def _guess_service(self, port):
        """Guess service name based on port number"""
        common_services = {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
            80: 'http', 110: 'pop3', 443: 'https', 993: 'imaps', 995: 'pop3s',
            3306: 'mysql', 5432: 'postgresql', 8080: 'http-alt', 8443: 'https-alt'
        }
        return common_services.get(port, 'unknown')
    
    def _determine_port_severity(self, port, service):
        """Determine severity level based on port and service"""
        critical_ports = [21, 23, 135, 139, 445]  # FTP, Telnet, SMB
        warning_ports = [22, 25, 53, 80, 443, 3306, 5432]  # SSH, SMTP, DNS, HTTP, HTTPS, DB
        
        if port in critical_ports:
            return 'CRITICAL'
        elif port in warning_ports:
            return 'WARNING'
        else:
            return 'INFO'
    
    def _get_port_recommendation(self, port, service):
        """Get security recommendations for open ports"""
        recommendations = {
            21: 'Consider using SFTP/SCP instead of FTP',
            22: 'Ensure SSH uses key-based authentication and strong ciphers',
            23: 'Disable Telnet - use SSH instead',
            25: 'Ensure SMTP server is properly secured',
            53: 'Secure DNS server against cache poisoning',
            80: 'Consider redirecting to HTTPS',
            443: 'Ensure TLS is properly configured',
            3306: 'Secure MySQL database access',
            5432: 'Secure PostgreSQL database access'
        }
        return recommendations.get(port, 'Review service configuration and access controls')