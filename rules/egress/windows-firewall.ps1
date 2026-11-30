# Block python.exe outbound except through your approved proxy. Run in an elevated PowerShell.
# Adjust the program path; add Allow rules for approved tools first.
New-NetFirewallRule -DisplayName "MambaShield: block python direct egress" -Direction Outbound `
  -Program "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" -Action Block -Profile Any
