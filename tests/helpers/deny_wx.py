"""Run a program with memory that is never writable and executable.

The same kernel switch as systemd's MemoryDenyWriteExecute=, for suites that
run without systemd.
"""

import ctypes
import os
import sys

PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN = 65, 1

if ctypes.CDLL(None).prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) != 0:
    sys.exit('PR_SET_MDWE failed')
os.execvp(sys.argv[1], sys.argv[1:])
