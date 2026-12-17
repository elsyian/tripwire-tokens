"""Allow ``python -m tripwire``."""

import sys

from tripwire.cli import main

if __name__ == "__main__":
    sys.exit(main())
