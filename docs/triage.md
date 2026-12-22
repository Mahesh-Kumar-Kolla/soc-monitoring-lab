# What I check when a rule fires

**100100 SSH brute force**
1. Is the source IP one of my own machines or a script?
2. Search the same IP for a successful login after the failures (Wazuh rule 5715).
3. If there was a success, treat the account as compromised: block the IP, change the password, check what the user ran.

**100101 Shadow file read**
1. Who ran sudo, and was it planned work or a backup?
2. Check what the same user did just before and after.
3. If not expected, change passwords for the accounts on that machine.

**100102 User added to sudo**
1. Which user was added, and by whom?
2. Was the account created just now? (Wazuh rule 5902)
3. If nobody can explain it, remove the access and look at the login that made the change.

**100103 Root crontab changed**
1. Read the new crontab with `sudo crontab -l`.
2. Look for downloads, scripts in `/tmp` or encoded text.

**100104 Encoded PowerShell**
1. Copy the encoded text and decode it from Base64 (UTF-16).
2. Check the parent process. Word or Outlook starting PowerShell is a bad sign.
3. Look for network connections from the same process in Sysmon event 3.

**100105 LSASS access**
1. Which program opened LSASS, and from which folder?
2. Security tools do this normally. A program in Temp or Downloads does not.
3. If unknown, isolate the machine and reset passwords of users logged in there.

**100106 Failed Windows logons**
1. Is it one user (forgot the password) or many (guessing)?
2. Check the logon type and source address.
3. Look for a successful logon (event 4624) after the failures.

**100107 PowerShell download**
1. What address and file was it?
2. Was the file run afterwards?
3. Check the file hash on VirusTotal.
