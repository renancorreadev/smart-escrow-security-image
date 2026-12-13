#!/opt/venvs/wake/bin/python
"""Wake entry point that accepts Solidity compilers newer than the ones the installed Wake knows.

Wake hard-codes the highest Solidity version it accepts (0.8.38 in Wake 5.0.0), and refuses to compile anything newer
even though its compiler manager can download it. SEC_WAKE_MAX_SOLC raises that ceiling (default below). The AST of a
patch release is the one Wake already parses; drop this wrapper once Wake supports the version natively.
"""

import os
import sys

from wake.config import wake_config
from wake.core.solidity_version import SolidityVersion

DEFAULT_MAX_SOLC = "0.8.39"

_builtin = wake_config.WakeConfig.max_solidity_version
_wanted = SolidityVersion.fromstring(os.environ.get("SEC_WAKE_MAX_SOLC", DEFAULT_MAX_SOLC))


def _max_solidity_version(self) -> SolidityVersion:
    builtin = _builtin.fget(self)
    return _wanted if _wanted > builtin else builtin


wake_config.WakeConfig.max_solidity_version = property(_max_solidity_version)

from wake.cli.__main__ import main  # noqa: E402  (after the patch)

if __name__ == "__main__":
    sys.exit(main())
