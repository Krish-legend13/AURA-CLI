import random
import time
import platform
import os

# Define the raw ANSI escape code for True Color (RGB 0, 128, 128)
# This code represents a deep teal, which is a Turquoise-Navy blend.
TURQUOISE_NAVY_BLEND_CODE = '\033[38;2;0;128;128m'

# Try to import colorama, but provide fallback if not available
try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    # Define fallback colors as empty strings
    class FallbackColors:
        RED = ''
        GREEN = '' 
        YELLOW = ''
        BLUE = ''
        MAGENTA = ''
        CYAN = ''
        WHITE = ''
        # Changed the name to conform to Python variable rules
        Turquoise_Navy_Blend = '' 
        RESET_ALL = ''
    Fore = FallbackColors()
    Style = FallbackColors()

class BannerGenerator:
    def __init__(self):
        self.banners = [
            """
               ______           
    /\  | |  | |  __ \     /\    
   /  \ | |  | | |__) |   /  \   
  / /\ \| |  | |  _ /    / /\ \  
 / ____ \ |__| | | \ \  / ____ \ 
/_/    \_\____/|_|  \_\/_/    \_\
                                
            """,
            """
 █████╗ ██╗   ██╗██████╗  █████╗ 
██╔══██╗██║   ██║██╔══██╗██╔══██╗
███████║██║   ██║██████╔╝███████║
██╔══██║██║   ██║██╔══██╗██╔══██║
██║  ██║╚██████╔╝██║  ██║██║  ██║
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
                                
            """,
            """
═══════════════════════════════════════════════
             A U R A  
    Audit & Unified Risk Analyzer
═══════════════════════════════════════════════
            """,
            """
✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦
    Audit & Unified Risk Analyzer
✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦ ✦
            """,
            """
  ▄████████ ███    █▄    ▄████████   ▄████████ 
  ███   ███ ███    ███   ███   ███   ███   ███ 
  ███   ███ ███    ███   ███   ███   ███   ███ 
  ███   ███ ███    ███  ▄███▄▄▄██▀  ███   ███ 
▀██████████ ███    ███ ▀▀███▀▀▀▀▀  ▀███████████ 
  ███   ███ ███    ███ ▀███████████  ███   ███ 
  ███   ███ ███    ███   ███   ███   ███   ███ 
  ███   █▀  ████████▀    ███   ███   ███   █▀  
                                          
          
            """,            # Banner 6 - Magnifying glass with AURA
            """
                                                   
                :                               
                Ef      j.                      
             .. E#t     EW,                   ..
            ;W, E#t     E##j                 ;W,
           j##, E#t     E###D.              j##,
          G###, E#t fi  E#jG#W;            G###,
        :E####, E#t L#j E#t t##f         :E####,
       ;W#DG##, E#t L#L E#t  :K#E:      ;W#DG##,
      j###DW##, E#tf#E: E#KDDDD###i    j###DW##,
     G##i,,G##, E###f   E#f,t#Wi,,,   G##i,,G##,
   :K#K:   L##, E#K,    E#t  ;#W:   :K#K:   L##,
  ;##D.    L##, EL      DWi   ,KK: ;##D.    L##,
  ,,,      .,,  :                  ,,,      .,, 
            """,
            """
                   
     **     **     ** *******       **    
    ****   /**    /**/**////**     ****   
   **//**  /**    /**/**   /**    **//**  
  **  //** /**    /**/*******    **  //** 
 **********/**    /**/**///**   **********
/**//////**/**    /**/**  //** /**//////**
/**     /**//******* /**   //**/**     /**
//      //  ///////  //     // //      // 
            """,
            """
     e      888   | 888~-_        e      
    d8b     888   | 888   \      d8b     
   /Y88b    888   | 888    |    /Y88b    
  /  Y88b   888   | 888   /    /  Y88b   
 /____Y88b  Y88   | 888_-~    /____Y88b  
/      Y88b  "8__/  888 ~-_  /      Y88b 
            """,
            # Banner 7 - Modern magnifier style
            """
      ╭────────────────────────╮
      │    ⌕  A U R A          │
      │                        │
      │  Audit & Unified       │
      │    Risk Analyzer       │
      ╰────────────────────────╯
            """,
            # Banner 8 - Circular magnifying glass
            """
        ╭─────────────────────╮
        │    🔍  A U R A      |
        │                     │
        │  Audit & Unified    │
        │    Risk Analyzer    │
        ╰─────────────────────╯
            """,
            # Banner 9 - Professional audit style
            """
    ╔════════════════════════════════════╗
    ║        ○                           ║
    ║       ╱ ╲      A U R A             ║
    ║      ( ∩ )                         ║
    ║       ╲ ╱                          ║
    ║        ○    Audit & Unified        ║
    ║             Risk Analyzer          ║
    ╚════════════════════════════════════╝
            """,
            """
      [.       [..     [..[.......          [.       
     [. ..     [..     [..[..    [..       [. ..     
    [.  [..    [..     [..[..    [..      [.  [..    
   [..   [..   [..     [..[. [..         [..   [..   
  [...... [..  [..     [..[..  [..      [...... [..  
 [..       [.. [..     [..[..    [..   [..       [.. 
[..         [..  [.....   [..      [..[..         [..
                                                     
Audit & Unified Risk Analyzer
""",
            # Banner 10 - Sleek magnifier design
            """
      ┌─────────────────────────────┐
      │  🔍  A U R A                │
      │                             │
      │  Audit & Unified            │
      │    Risk Analyzer            │
      └─────────────────────────────┘
            """
        ]
        
        # Start with standard colorama colors
        self.colors = [Fore.RED, Fore.GREEN, Fore.YELLOW, Fore.BLUE, 
                       Fore.MAGENTA, Fore.CYAN, Fore.WHITE]
        
        # 🌟 Add the custom color to the list
        if COLORAMA_AVAILABLE:
            # Append the raw ANSI escape code string
            self.colors.append(TURQUOISE_NAVY_BLEND_CODE)
        else:
            # Append the fallback empty string defined in FallbackColors
            self.colors.append(Fore.Turquoise_Navy_Blend)
    
    def detect_os_info(self):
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
    
    def get_random_banner(self):
        banner = random.choice(self.banners)
        color = random.choice(self.colors)
        return f"{color}{banner}{Style.RESET_ALL}"
    
    def animate_banner(self):
        """Animated banner display"""
        banner = random.choice(self.banners)
        color = random.choice(self.colors)
        
        lines = banner.strip().split('\n')
        for line in lines:
            # Center align each line
            centered_line = line.center(60)
            if COLORAMA_AVAILABLE:
                print(f"{color}{centered_line}{Style.RESET_ALL}")
            else:
                print(centered_line)
            time.sleep(0.1)

def show_banner():
    banner_gen = BannerGenerator()
    os_info = banner_gen.detect_os_info()
    
    print("\n" + "="*60)
    banner_gen.animate_banner()
    print("="*60)
    if COLORAMA_AVAILABLE:
        print(f"{Fore.CYAN}Version: 2.0.0 | Detected OS: {os_info}{Style.RESET_ALL}")
    else:
        print(f"Version: 2.0.0 | Detected OS: {os_info}")
    print("="*60 + "\n")

# This allows the function to be imported
if __name__ == "__main__":
    show_banner()