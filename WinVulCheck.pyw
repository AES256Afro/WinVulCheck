"""Double-click to open the WinVulCheck window (pythonw: no console)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wvs.gui import main  # noqa: E402

if __name__ == '__main__':
    sys.exit(main())
