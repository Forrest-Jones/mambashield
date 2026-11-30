# Security policy

MambaShield is a defensive tool. The repository contains **no malware, keylogger,
or offensive code**, and contributions that add any will be rejected. The
simulator only opens localhost sockets and a marker text file. `tests/test_live_simulator.py`
enforces that it never references input-capture APIs.

Report a vulnerability or a detection bypass privately through GitHub Security Advisories
on this repository.
