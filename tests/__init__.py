# Tests make temp files and folders with the umask they run under. The code refuses
# group / other writable state files (core/statefile.py, homed, ...), as it should, so
# under Fedora's umask 0002 for a login user 27 tests failed. Same umask everywhere:
import os

os.umask(0o022)
