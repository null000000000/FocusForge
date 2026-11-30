"""Main entry point to launch FocusForge UI + background enforcement daemon."""

import sys
from focusforge.ui.app import launch_ui

if __name__ == "__main__":
    smoke = "--smoke-check" in sys.argv
    launch_ui(smoke_check=smoke)
