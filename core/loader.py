import itertools
import time
import threading
from colorama import Fore, Style

class Loader:
    def __init__(self, desc="Loading", end="Done!", timeout=0.1):
        self.desc = desc
        self.end = end
        self.timeout = timeout
        self._thread = None
        self._running = False
        
        self.animations = {
            'dots': itertools.cycle(['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷']),
            'lines': itertools.cycle(['|', '/', '-', '\\']),
            'arrows': itertools.cycle(['←', '↖', '↑', '↗', '→', '↘', '↓', '↙']),
            'bouncing': itertools.cycle(['[    ]', '[=   ]', '[==  ]', '[=== ]', '[ ===]', '[  ==]', '[   =]', '[    ]']),
            'binary': itertools.cycle(['001', '010', '011', '100', '101', '110', '111'])
        }
    
    def start(self, animation_type='dots', color=Fore.YELLOW):
        self._running = True
        animation = self.animations.get(animation_type, self.animations['dots'])
        
        def animate():
            while self._running:
                print(f"\r{color}{next(animation)} {self.desc}...{Style.RESET_ALL}", end="", flush=True)
                time.sleep(self.timeout)
        
        self._thread = threading.Thread(target=animate)
        self._thread.start()
    
    def stop(self, success=True):
        self._running = False
        if self._thread:
            self._thread.join()
        
        status_color = Fore.GREEN if success else Fore.RED
        status_msg = self.end if success else "Failed!"
        print(f"\r{status_color}✓ {status_msg}{Style.RESET_ALL}" + " " * 30)

def loading_animation(desc="Processing", animation_type='dots', func=None, *args, **kwargs):
    """Decorator for loading animation"""
    def wrapper():
        loader = Loader(desc=desc)
        loader.start(animation_type)
        
        try:
            if func:
                result = func(*args, **kwargs)
                loader.stop(success=True)
                return result
        except Exception as e:
            loader.stop(success=False)
            raise e
    
    return wrapper

# Example usage
if __name__ == "__main__":
    loader = Loader("Scanning network")
    loader.start('bouncing', Fore.CYAN)
    time.sleep(3)
    loader.stop()