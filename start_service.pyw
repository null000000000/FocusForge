"""Background-only launcher (no console window when run via pythonw.exe)."""

import signal
import time
from focusforge.service.daemon import FocusForgeDaemon


def main() -> None:
    daemon = FocusForgeDaemon()
    daemon.start()
    stop = False

    def _handle_sig(_sig: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        while not stop:
            time.sleep(1.0)
    finally:
        daemon.stop()


if __name__ == "__main__":
    main()
