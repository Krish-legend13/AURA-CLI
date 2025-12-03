import uuid
from datetime import datetime

# Import available scanners with fallbacks
try:
    from scans.network_scan import NetworkScanner
    NETWORK_SCANNER_AVAILABLE = True
except ImportError:
    NETWORK_SCANNER_AVAILABLE = False
    print("[!] Network scanner not available")

try:
    from scans.security_scan import SecurityScanner
    SECURITY_SCANNER_AVAILABLE = True
except ImportError:
    SECURITY_SCANNER_AVAILABLE = False
    print("[!] Security scanner not available")

try:
    from scans.system_scan import SystemScanner
    SYSTEM_SCANNER_AVAILABLE = True
except ImportError:
    SYSTEM_SCANNER_AVAILABLE = False
    print("[!] System scanner not available")

class AuditScanner:
    def __init__(self):
        self.scan_id = str(uuid.uuid4())[:8]
        
        # Initialize available scanners
        if NETWORK_SCANNER_AVAILABLE:
            self.network_scanner = NetworkScanner()
        else:
            self.network_scanner = None
            
        if SECURITY_SCANNER_AVAILABLE:
            self.security_scanner = SecurityScanner()
        else:
            self.security_scanner = None
            
        if SYSTEM_SCANNER_AVAILABLE:
            self.system_scanner = SystemScanner()
        else:
            self.system_scanner = None
        
        # Load checks from checks package
        self.checks = self._discover_checks()
    
    def run_full_audit(self, target=None, intensive=False, quick=False):
        """Run comprehensive security audit"""
        print(f"\n[+] Starting full security audit (Scan ID: {self.scan_id})")
        
        results = {
            'scan_id': self.scan_id,
            'timestamp': datetime.now().isoformat(),
            'summary': {},
            'findings': []
        }
        
        # Network scanning
        if self.network_scanner:
            print("[*] Running network scan...")
            network_results = self.network_scanner.comprehensive_scan(
                target=target,
                intensive=intensive
            )
            results['network'] = network_results
            results['findings'].extend(network_results.get('findings', []))
        else:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'Network scan skipped',
                'description': 'Network scanner not available'
            })
        
        # Vulnerability scanning
        if self.security_scanner:
            print("[*] Running vulnerability scan...")
            vuln_results = self.security_scanner.run_vulnerability_assessment(
                target=target,
                intensive=intensive
            )
            results['vulnerabilities'] = vuln_results
            results['findings'].extend(vuln_results.get('findings', []))
        else:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'Vulnerability scan skipped',
                'description': 'Security scanner not available'
            })
        
        # System security checks
        # Run built-in system scanner if available
        if self.system_scanner:
            print("[*] Running system security checks (system scanner)...")
            system_results = self.system_scanner.run_security_audit()
            results['system'] = system_results
            results['findings'].extend(system_results.get('findings', []))
        else:
            results['findings'].append({
                'severity': 'INFO',
                'title': 'System scan skipped',
                'description': 'System scanner not available'
            })

        # Run checks discovered in checks/ to emulate Lynis-like checks
        if self.checks:
            print("[*] Running checks framework...")
            results['checks'] = []
            for check_fn in self.checks:
                try:
                    finding = check_fn()
                    if finding:
                        results['checks'].append(finding)
                        # normalize severity to CRITICAL/WARNING/INFO
                        if 'severity' not in finding:
                            finding['severity'] = 'INFO'
                        results['findings'].append(finding)
                except Exception as e:
                    results['findings'].append({
                        'severity': 'INFO',
                        'title': 'Check failed',
                        'description': f'Exception running check: {e}'
                    })
        
        # Run CIS benchmarks if available
        cis_results = self.run_cis_audit()
        if cis_results:
            results['cis_audit'] = cis_results
            results['findings'].extend(cis_results.get('findings', []))
        
        self._generate_summary(results)
        return results
    
    def run_custom_scan(self, network_scan=False, vuln_scan=False, 
                       system_scan=False, ports=None, intensive=False):
        """Run customized security scan based on user selection"""
        print(f"\n[+] Starting custom security scan (Scan ID: {self.scan_id})")
        
        results = {
            'scan_id': self.scan_id,
            'timestamp': datetime.now().isoformat(),
            'summary': {},
            'findings': []
        }
        
        if network_scan and self.network_scanner:
            print("[*] Running network scan...")
            results['network'] = self.network_scanner.comprehensive_scan(specific_ports=ports, intensive=intensive)
            results['findings'].extend(results['network'].get('findings', []))
        
        if vuln_scan and self.security_scanner:
            print("[*] Running vulnerability scan...")
            results['vulnerabilities'] = self.security_scanner.run_vulnerability_assessment(intensive=intensive)
            results['findings'].extend(results['vulnerabilities'].get('findings', []))
        
        if system_scan and self.system_scanner:
            print("[*] Running system security checks...")
            results['system'] = self.system_scanner.run_security_audit()
            results['findings'].extend(results['system'].get('findings', []))

        # If system_scan or generic custom-scan, also run checks framework
        if system_scan or (not network_scan and not vuln_scan and not system_scan):
            if self.checks:
                results.setdefault('checks', [])
                for check_fn in self.checks:
                    try:
                        finding = check_fn()
                        if finding:
                            results['checks'].append(finding)
                            if 'severity' not in finding:
                                finding['severity'] = 'INFO'
                            results['findings'].append(finding)
                    except Exception as e:
                        results['findings'].append({
                            'severity': 'INFO',
                            'title': 'Check failed',
                            'description': f'Exception running check: {e}'
                        })
            
            # Run CIS benchmarks for system scans
            if system_scan:
                cis_results = self.run_cis_audit()
                if cis_results:
                    results['cis_audit'] = cis_results
                    results['findings'].extend(cis_results.get('findings', []))
        
        self._generate_summary(results)
        return results
    
    def run_cis_audit(self, level='2'):
        """Run CIS compliance audit"""
        print(f"[*] Running CIS Level {level} Compliance Audit...")
        
        try:
            # Try to import CIS benchmarks
            from checks.cis_benchmarks import CISBenchmarks
            cis = CISBenchmarks()
            cis_results = cis.run_cis_audit(level)
            
            # Convert CIS results to our findings format
            findings = []
            for check in cis_results['checks']:
                severity = 'INFO' if check['passed'] else 'WARNING'
                
                finding = {
                    'severity': severity,
                    'title': f"CIS {check['id']}: {check['title']}",
                    'description': 'Compliant' if check['passed'] else 'Non-compliant',
                    'cis_id': check['id'],
                    'cis_level': level,
                    'passed': check['passed']
                }
                
                if not check['passed'] and 'remediation' in check:
                    finding['recommendation'] = check['remediation']
                
                findings.append(finding)
            
            return {
                'scan_id': self.scan_id,
                'timestamp': datetime.now().isoformat(),
                'scan_type': 'cis_audit',
                'cis_level': level,
                'summary': {
                    'total_checks': cis_results['total_checks'],
                    'passed_checks': cis_results['passed_checks'],
                    'failed_checks': cis_results['failed_checks'],
                    'compliance_score': cis_results['compliance_score']
                },
                'findings': findings
            }
            
        except ImportError as e:
            print(f"[!] CIS benchmarks module not available: {e}")
            return None
        except Exception as e:
            print(f"[!] Error running CIS audit: {e}")
            return None
    
    def _generate_summary(self, results):
        """Generate scan summary"""
        total_findings = len(results['findings'])
        critical_count = len([f for f in results['findings'] if f['severity'] == 'CRITICAL'])
        warning_count = len([f for f in results['findings'] if f['severity'] == 'WARNING'])
        
        # Calculate CIS compliance if available
        cis_compliance = 0
        if 'cis_audit' in results:
            cis_summary = results['cis_audit'].get('summary', {})
            if cis_summary:
                cis_compliance = cis_summary.get('compliance_score', 0)
        
        results['summary'] = {
            'total_findings': total_findings,
            'critical': critical_count,
            'warnings': warning_count,
            'info': total_findings - critical_count - warning_count,
            'cis_compliance': cis_compliance,
            'risk_level': 'HIGH' if critical_count > 0 else 'MEDIUM' if warning_count > 0 else 'LOW'
        }

    def _discover_checks(self):
        """Discover check modules under the `checks` package and return
        a list of callables that execute the check (run_check)."""
        checks = []
        try:
            import pkgutil
            import importlib
            import checks as checks_pkg

            for finder, name, ispkg in pkgutil.iter_modules(checks_pkg.__path__):
                try:
                    module = importlib.import_module(f"checks.{name}")
                    if hasattr(module, 'run_check'):
                        checks.append(module.run_check)
                except Exception:
                    # skip problematic modules
                    continue
        except Exception:
            pass

        return checks