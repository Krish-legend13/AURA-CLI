#!/usr/bin/env python3
import argparse
import sys
import os
import random
import time
import platform
import subprocess

# Add current directory to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from core.banner import show_banner
    from core.scanner import AuditScanner
    from core.reporter import ReportGenerator
except ImportError as e:
    print(f"Import error: {e}")
    print("Make sure all core files exist.")
    sys.exit(1)

def show_interactive_menu():
    """Display interactive menu and handle user selection"""
    import os
    
    # Clear screen
    os.system('cls' if os.name == 'nt' else 'clear')
    
    # Show banner
    show_banner()
    
    # Try to import colorama for colored output
    try:
        from colorama import Fore, Style, init
        init(autoreset=True)
        COLORAMA_AVAILABLE = True
    except ImportError:
        COLORAMA_AVAILABLE = False
        class FallbackColors:
            GREEN = ''
            YELLOW = ''
            CYAN = ''
            RED = ''
            RESET_ALL = ''
        Fore = FallbackColors()
        Style = FallbackColors()
    
    scanner = AuditScanner()
    
    while True:
        # Display menu
        if COLORAMA_AVAILABLE:
            print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
            print(f"{Fore.GREEN}                    MAIN MENU{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
        else:
            print("="*60)
            print("                    MAIN MENU")
            print("="*60 + "\n")
        
        # Menu options (only 2 main options now)
        menu_items = [
            "Custom Scan",
            "Full Scan"
        ]
        
        # Display menu
        print(f"{' ' * 5}{'Option':<30}")
        print("-" * 60)
        for i, item in enumerate(menu_items, 1):
            print(f"{' ' * 5}{i}. {item}")
        
        print("\n" + "-" * 60)
        if COLORAMA_AVAILABLE:
            print(f"{Fore.YELLOW}Q : Exit{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}B : Clear Screen{Style.RESET_ALL}")
        else:
            print("Q : Exit")
            print("B : Clear Screen")
        print("-" * 60)
        
        # Get user input
        try:
            choice = input(f"\n{Fore.GREEN if COLORAMA_AVAILABLE else ''}Main Menu | Enter selection > {Style.RESET_ALL if COLORAMA_AVAILABLE else ''}").strip().upper()
            
            if choice == 'Q':
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.YELLOW}[+] Exiting...{Style.RESET_ALL}")
                else:
                    print("\n[+] Exiting...")
                break
            elif choice == 'B':
                os.system('cls' if os.name == 'nt' else 'clear')
                show_banner()
                continue
            elif choice == '1':
                # Custom Scan with user input
                os.system('cls' if os.name == 'nt' else 'clear')
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
                    print(f"{Fore.GREEN}              CUSTOM SCAN CONFIGURATION{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
                else:
                    print("\n" + "="*60)
                    print("              CUSTOM SCAN CONFIGURATION")
                    print("="*60 + "\n")
                
                try:
                    # Display scan type options
                    print("Select scan types to perform (separate multiple choices with commas):")
                    print("  1. Network Discovery")
                    print("  2. Vulnerability Scanner")
                    print("  3. Local Files Scanner")
                    print("  4. CIS Benchmarks Scan")
                    print("  5. All Scans")
                    
                    scan_choices = input("\nEnter your choices (default: 1 - Network Discovery): ").strip()
                    if not scan_choices:
                        scan_choices = "1"
                    
                    # Parse user choices
                    choices = [choice.strip() for choice in scan_choices.split(',')]
                    
                    # Determine which scans to run
                    network_scan = '1' in choices or '5' in choices
                    vuln_scan = '2' in choices or '5' in choices
                    system_scan = '3' in choices or '5' in choices
                    cis_scan = '4' in choices or '5' in choices
                    
                    # Get ports from user if network scan is selected
                    ports = None
                    if network_scan:
                        ports_input = input("Enter ports to scan (default: 80,443,22): ").strip()
                        ports = ports_input if ports_input else "80,443,22"                    
                    # Get output format
                    print("\nOutput format options:")
                    print("  1. pdf")
                    print("  2. txt")
                    print("  3. html")
                    print("  4. json")
                    output_choice = input("Select output format (default: 1 - pdf): ").strip()
                    
                    output_formats = {'1': 'pdf', '2': 'txt', '3': 'html', '4': 'json'}
                    output_format = output_formats.get(output_choice, 'pdf')
                    
                    # Build command string for display
                    scan_types = []
                    if network_scan:
                        scan_types.append("network")
                    if vuln_scan:
                        scan_types.append("vulnerability")
                    if system_scan:
                        scan_types.append("system")
                    if cis_scan:
                        scan_types.append("cis")
                    
                    command_str = f"custom-scan --{' --'.join(scan_types)}" + (f" --ports {ports}" if ports else "")
                    print(f"\n{Fore.CYAN if COLORAMA_AVAILABLE else ''}[+] Executing: {command_str} --output {output_format}{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}\n")
                    
                    results = scanner.run_custom_scan(
                        network_scan=network_scan,
                        vuln_scan=vuln_scan,
                        system_scan=system_scan,
                        ports=ports,
                        intensive=False
                    )
                    
                    # If CIS scan was specifically requested, run it separately
                    if cis_scan and not system_scan:
                        cis_results = scanner.run_cis_audit()
                        if cis_results:
                            if 'findings' not in results:
                                results['findings'] = []
                            results['cis_audit'] = cis_results
                            results['findings'].extend(cis_results.get('findings', []))
                    
                    generate_report(results, output_format)
                    input(f"\n{Fore.GREEN if COLORAMA_AVAILABLE else ''}[+] Press Enter to continue...{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                except Exception as e:
                    print(f"{Fore.RED if COLORAMA_AVAILABLE else ''}[!] Error: {e}{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                    input(f"\n{Fore.YELLOW if COLORAMA_AVAILABLE else ''}[+] Press Enter to continue...{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                os.system('cls' if os.name == 'nt' else 'clear')
                show_banner()
                
            elif choice == '2':
                # Full Scan with user input
                os.system('cls' if os.name == 'nt' else 'clear')
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
                    print(f"{Fore.GREEN}               FULL SCAN CONFIGURATION{Style.RESET_ALL}")
                    print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}\n")
                else:
                    print("\n" + "="*60)
                    print("               FULL SCAN CONFIGURATION")
                    print("="*60 + "\n")
                
                try:
                    # Get target
                    target_input = input("Enter target (default: localhost): ").strip()
                    target = target_input if target_input else "localhost"
                    
                    # Get output format
                    print("\nOutput format options:")
                    print("  1. pdf")
                    print("  2. txt")
                    print("  3. html")
                    print("  4. json")
                    output_choice = input("Select output format (default: 1 - pdf): ").strip()
                    
                    output_formats = {'1': 'pdf', '2': 'txt', '3': 'html', '4': 'json'}
                    output_format = output_formats.get(output_choice, 'pdf')
                    
                    print(f"\n{Fore.CYAN if COLORAMA_AVAILABLE else ''}[+] Executing: full-scan --target {target} --output {output_format}{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                    print(f"{Fore.CYAN if COLORAMA_AVAILABLE else ''}[+] Equivalent command: python audit.py audit system{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}\n")
                    
                    results = scanner.run_full_audit(
                        target=target,
                        intensive=False
                    )
                    generate_report(results, output_format)
                    input(f"\n{Fore.GREEN if COLORAMA_AVAILABLE else ''}[+] Press Enter to continue...{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                except Exception as e:
                    print(f"{Fore.RED if COLORAMA_AVAILABLE else ''}[!] Error: {e}{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                    input(f"\n{Fore.YELLOW if COLORAMA_AVAILABLE else ''}[+] Press Enter to continue...{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
                os.system('cls' if os.name == 'nt' else 'clear')
                show_banner()
                
            else:
                if COLORAMA_AVAILABLE:
                    print(f"\n{Fore.RED}[!] Invalid selection. Please choose 1-2, Q to quit, or B to clear screen.{Style.RESET_ALL}")
                else:
                    print("\n[!] Invalid selection. Please choose 1-2, Q to quit, or B to clear screen.")
                time.sleep(1)
                os.system('cls' if os.name == 'nt' else 'clear')
                show_banner()
                
        except KeyboardInterrupt:
            if COLORAMA_AVAILABLE:
                print(f"\n\n{Fore.YELLOW}[+] Exiting...{Style.RESET_ALL}")
            else:
                print("\n\n[+] Exiting...")
            break
        except Exception as e:
            if COLORAMA_AVAILABLE:
                print(f"\n{Fore.RED}[!] Error: {e}{Style.RESET_ALL}")
            else:
                print(f"\n[!] Error: {e}")
            input(f"\n{Fore.YELLOW if COLORAMA_AVAILABLE else ''}[+] Press Enter to continue...{Style.RESET_ALL if COLORAMA_AVAILABLE else ''}")
            os.system('cls' if os.name == 'nt' else 'clear')
            show_banner()

def main():
    show_banner()
    
    parser = argparse.ArgumentParser(
        description='AUDIT - Cross-Platform Security Auditing Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python3 audit.py full-scan --target example.com --output pdf
  python3 audit.py custom-scan --network --system --output json
  python3 audit.py custom-scan --vulnerability --ports 22,80,443 --output txt
  python3 audit.py cis --level 2 --output pdf
        '''
    )
    
    # Main commands
    subparsers = parser.add_subparsers(dest='command', help='Available commands', metavar='COMMAND')
    
    # One-command overall scan
    overall_parser = subparsers.add_parser('full-scan', 
                                         help='Run comprehensive security audit (Lynis-style)',
                                         description='Perform a complete system security audit similar to Lynis')
    overall_parser.add_argument('--target', 
                              help='Target IP or hostname (default: local system)',
                              default='localhost')
    overall_parser.add_argument('--output', 
                              choices=['json', 'html', 'pdf', 'txt'], 
                              default='pdf',
                              help='Output format (default: pdf)')
    overall_parser.add_argument('--intensive', 
                              action='store_true', 
                              help='Run intensive scans (includes database, web server, and mail server checks)')
    
    # Custom scan command
    custom_parser = subparsers.add_parser('custom-scan', 
                                        help='Run customized security scans',
                                        description='Run specific types of security scans based on your needs')
    custom_parser.add_argument('--network', 
                             action='store_true', 
                             help='Run network security scans')
    custom_parser.add_argument('--vulnerability', 
                             action='store_true', 
                             help='Run vulnerability assessment')
    custom_parser.add_argument('--system', 
                             action='store_true', 
                             help='Run system security audit (Lynis-style)')
    custom_parser.add_argument('--ports', 
                             help='Specific ports to scan (e.g., 22,80,443,1-1000)')
    custom_parser.add_argument('--output', 
                             choices=['json', 'html', 'pdf', 'txt'], 
                             default='pdf',
                              help='Output format (default: pdf)')
    custom_parser.add_argument('--intensive',
                             action='store_true',
                             help='Run intensive scans')
    
    # CIS Compliance Audit
    cis_parser = subparsers.add_parser('cis',
                                      help='Run CIS compliance audit',
                                      description='Center for Internet Security compliance audit')
    cis_parser.add_argument('--level', 
                           choices=['1', '2', '3'], 
                           default='2',
                           help='CIS compliance level (default: 2)')
    cis_parser.add_argument('--output', 
                           choices=['json', 'html', 'pdf', 'txt'], 
                           default='pdf',
                           help='Output format (default: pdf)')
    
    # Report command
    report_parser = subparsers.add_parser('generate-report', 
                                        help='Generate report from previous scan',
                                        description='Generate reports from previously completed scans')
    report_parser.add_argument('--scan-id', 
                             help='Scan ID to generate report for')
    report_parser.add_argument('--format', 
                             choices=['json', 'html', 'pdf', 'txt'], 
                             default='pdf',
                             help='Report format (default: pdf)')
    
    # List scans command
    list_parser = subparsers.add_parser('list-scans',
                                      help='List previous scans',
                                      description='Show a list of previously completed security scans')
    
    # Version command
    version_parser = subparsers.add_parser('version',
                                         help='Show version information',
                                         description='Display tool version and system information')
    
    # Interactive menu command
    interactive_parser = subparsers.add_parser('menu',
                                             help='Launch interactive menu',
                                             description='Launch interactive menu to select commands')

    # Lynis-style alias: audit system
    audit_parser = subparsers.add_parser('audit',
                                        help='Lynis-style audit command',
                                        description='Alias for system audit (compat: "audit system")')
    audit_parser.add_argument('action', nargs='?', choices=['system'], help='Action to perform (system)')
    audit_parser.add_argument('--profile', help='Profile to apply for checks (not implemented)', default=None)
    
    args = parser.parse_args()
    
    if not args.command:
        # Launch interactive menu if no command provided
        show_interactive_menu()
        return
    
    scanner = AuditScanner()
    
    try:
        if args.command == 'full-scan':
            print(f"\n[+] Starting comprehensive security audit...")
            print(f"[+] Target: {args.target}")
            print(f"[+] Output format: {args.output.upper()}")
            if args.intensive:
                print("[+] Intensive mode: ENABLED")
            print("[+] Equivalent command: python audit.py audit system")
            
            results = scanner.run_full_audit(
                target=args.target,
                intensive=args.intensive
            )
            generate_report(results, args.output)
            
        elif args.command == 'custom-scan':
            scan_types = []
            if args.network:
                scan_types.append("network")
            if args.vulnerability:
                scan_types.append("vulnerability") 
            if args.system:
                scan_types.append("system")
            
            if not scan_types:
                print("\n[!] Please specify at least one scan type (--network, --vulnerability, or --system)")
                custom_parser.print_help()
                return
            
            print(f"\n[+] Starting customized security scan...")
            print(f"[+] Scan types: {', '.join(scan_types)}")
            print(f"[+] Output format: {args.output.upper()}")
            if args.ports:
                print(f"[+] Ports to scan: {args.ports}")
            if args.intensive:
                print("[+] Intensive mode: ENABLED")
            
            results = scanner.run_custom_scan(
                network_scan=args.network,
                vuln_scan=args.vulnerability,
                system_scan=args.system,
                ports=args.ports,
                intensive=args.intensive
            )
            generate_report(results, args.output)
            
        elif args.command == 'cis':
            print(f"\n[+] Starting CIS Compliance Audit - Level {args.level}")
            print(f"[+] Output format: {args.output.upper()}")
            
            # Run CIS audit using the scanner's method
            results = scanner.run_cis_audit(level=args.level)
            if results:
                generate_report(results, args.output)
            else:
                print(f"[!] CIS audit failed or CIS benchmarks module not found")
                print(f"[!] Make sure checks/cis_benchmarks.py exists")
            
        elif args.command == 'generate-report':
            if not args.scan_id:
                print("\n[!] Please specify a scan ID with --scan-id")
                report_parser.print_help()
                return
            
            print(f"\n[+] Generating report for scan: {args.scan_id}")
            ReportGenerator.generate_from_scan_id(args.scan_id, args.format)
            
        elif args.command == 'list-scans':
            list_previous_scans()
            
        elif args.command == 'version':
            show_version_info()
            
        elif args.command == 'menu':
            show_interactive_menu()
        elif args.command == 'audit':
            # support 'audit system' to behave like full-scan
            if getattr(args, 'action', None) == 'system' or args.action is None:
                print("\n[+] Running lynis-style 'audit system' (alias to full-scan)")
                results = scanner.run_full_audit(target='localhost', intensive=False)
                generate_report(results, 'txt')
            else:
                print("\n[!] Unknown audit action. Use: audit system")
            
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Error: {e}")
        sys.exit(1)

def generate_report(results, format):
    """Generate and display report"""
    print(f"\n[+] Generating {format.upper()} report...")
    reporter = ReportGenerator(results)
    report_path = reporter.generate_report(format)
    
    if report_path:
        print(f"[+] Report generated successfully!")
        print(f"[+] File: {report_path}")
        print(f"[+] Scan ID: {results.get('scan_id', 'N/A')}")
        
    else:
        print(f"[!] Failed to generate report")

def list_previous_scans():
    """List previous scan reports"""
    reports_dir = "reports"
    if not os.path.exists(reports_dir):
        print("\n[!] No previous scans found")
        return
    
    reports = []
    for filename in os.listdir(reports_dir):
        if filename.startswith('audit_scan_'):
            filepath = os.path.join(reports_dir, filename)
            stat = os.stat(filepath)
            file_time = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(stat.st_mtime))
            
            # Extract scan ID from filename
            scan_id = filename.replace('audit_scan_', '').replace('.json', '').replace('.txt', '').replace('.pdf', '').replace('.html', '')
            
            reports.append({
                'scan_id': scan_id,
                'filename': filename,
                'modified': file_time,
                'size': stat.st_size
            })
    
    if not reports:
        print("\n[!] No previous scans found")
        return
    
    print(f"\n[+] Previous Scans ({len(reports)} found):")
    print("-" * 80)
    print(f"{'Scan ID':<12} {'Type':<8} {'Size':<10} {'Modified':<20}")
    print("-" * 80)
    
    for report in sorted(reports, key=lambda x: x['modified'], reverse=True):
        file_type = report['filename'].split('.')[-1].upper()
        size_kb = f"{report['size'] / 1024:.1f}KB"
        print(f"{report['scan_id']:<12} {file_type:<8} {size_kb:<10} {report['modified']:<20}")

def detect_os_info():
    """Detect OS distribution and version"""
    try:
        # Try to read /etc/os-release for detailed info
        if os.path.exists('/etc/os-release'):
            with open('/etc/os-release', 'r') as f:
                content = f.read()
            
            # Parse OS name
            os_name = "Unknown Linux"
            if 'NAME=' in content:
                for line in content.split('\n'):
                    if line.startswith('NAME='):
                        os_name = line.split('=')[1].strip().strip('"')
                        break
            
            # Parse OS version
            os_version = "Unknown"
            if 'VERSION=' in content:
                for line in content.split('\n'):
                    if line.startswith('VERSION='):
                        os_version = line.split('=')[1].strip().strip('"')
                        break
            elif 'VERSION_ID=' in content:
                for line in content.split('\n'):
                    if line.startswith('VERSION_ID='):
                        os_version = line.split('=')[1].strip().strip('"')
                        break
            
            return f"{os_name} {os_version}"
        
        # Fallback to platform module
        else:
            return f"{platform.system()} {platform.release()}"
            
    except Exception as e:
        # Final fallback
        return f"{platform.system()} {platform.release()}"

def show_version_info():
    """Display version and system information"""
    # Detect OS info
    os_info = detect_os_info()
    
    print(f"\n[+] AUDIT Security Tool")
    print(f"[+] Version: 2.0.0")
    print(f"[+] Detected OS: {os_info}")
    print(f"\n[+] System Information:")
    print(f"    Platform: {platform.system()} {platform.release()}")
    print(f"    Architecture: {platform.machine()}")
    print(f"    Python: {platform.python_version()}")
    
    # Check available tools
    tools = ['nmap', 'ss', 'netstat', 'ufw', 'systemctl', 'iptables', 'firewall-cmd']
    available_tools = []
    
    for tool in tools:
        try:
            subprocess.run(['which', tool], capture_output=True, check=True)
            available_tools.append(tool)
        except subprocess.CalledProcessError:
            pass
    
    print(f"    Available tools: {', '.join(available_tools) if available_tools else 'None'}")
    
    # Check security features
    print(f"\n[+] Security Features:")
    print(f"    ✓ Comprehensive system security auditing")
    print(f"    ✓ Network vulnerability scanning") 
    print(f"    ✓ Lynis-style system checks")
    print(f"    ✓ File permission auditing")
    print(f"    ✓ User account security")
    print(f"    ✓ SSH configuration review")
    print(f"    ✓ Kernel parameter checking")
    print(f"    ✓ Professional PDF reporting")
    print(f"    ✓ Cross-Linux distribution support")
    
    # Check report directory
    reports_dir = "reports"
    if os.path.exists(reports_dir):
        report_count = len([f for f in os.listdir(reports_dir) if f.startswith('audit_scan_')])
        print(f"\n[+] Storage:")
        print(f"    Previous scans: {report_count}")
    else:
        print(f"\n[+] Storage:")
        print(f"    Previous scans: 0")

if __name__ == '__main__':
    main()