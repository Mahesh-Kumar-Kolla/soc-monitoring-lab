#!/bin/sh
# Harmless triggers for rules 100101-100103. Run as root on the Wazuh VM. Cleans up after itself.
for i in $(seq 1 30); do [ "$(systemctl is-active wazuh-manager)" = active ] && break; sleep 1; done
systemctl is-active wazuh-manager; sleep 3
date -u +'%T start'
sudo cat /etc/shadow > /dev/null
id labtest >/dev/null 2>&1 && { echo "labtest exists, stopping"; exit 1; }
useradd -M -s /usr/sbin/nologin labtest && usermod -aG sudo labtest; sleep 1; userdel labtest
if crontab -l >/dev/null 2>&1; then echo "root already has a crontab, skipping"; else echo '# homelab rule test' | crontab -; sleep 1; crontab -r; fi
date -u +'%T done'
id labtest 2>&1; crontab -l 2>&1
