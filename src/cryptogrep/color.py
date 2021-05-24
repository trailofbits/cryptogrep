from enum import Enum

from colorama import Fore, Style


import sys

if sys.stdout.isatty():
    USE_COLOR = True
else:
    USE_COLOR = False


class Color(str, Enum):
    RED = Fore.RED
    BLUE = Fore.BLUE
    GREEN = Fore.GREEN
    YELLOW = Fore.YELLOW

    def __len__(self):
        return len(bytes(self, "utf8")) + len(bytes(Style.RESET_ALL, "utf8"))

    def __call__(self, *args):
        message = " ".join([str(arg) for arg in args])
        if USE_COLOR:
            return self + message + Style.RESET_ALL
        else:
            return message
