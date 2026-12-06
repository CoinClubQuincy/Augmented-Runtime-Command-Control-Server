"""Attribution Information required by Exhibit B of ARC's license (CPAL-1.0).

Section 14 of the Common Public Attribution License requires every graphical
interface that runs ARC, or a Larger Work containing it, to display this
information prominently when it is launched or a session starts. Keep these
values identical to Exhibit B in LICENSE; tests/test_attribution.py checks it.
"""

COPYRIGHT = "Copyright (c) 2026 R. Quincy Jones"
PHRASE = "ARC — Originally developed by R. Quincy Jones."
URL = "https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server"
LICENSE_ID = "CPAL-1.0"


def banner() -> str:
    """One line suitable for a status bar, splash screen or about box."""
    return f"{PHRASE} {COPYRIGHT} · {URL}"
