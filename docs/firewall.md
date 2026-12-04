# Firewall handling

Docker published ports can bypass `ufw` rules. PepperTrap therefore documents
iptables rules for the `DOCKER-USER` chain. The Ansible firewall playbook is
opt-in (`peppertrap_manage_firewall=false` by default) and requires explicit
approval.

Recommended rules:

* Allow the configured sender address to TCP 8443.
* Allow the monitoring network to TCP 9090, 9093, 3000 and 3100.
* Drop other inbound traffic to those ports.

Verify that the decoy sees real client addresses. In the Compose demo the decoy
runs on the same bridge network as the sender, so the peer address is the
sender container address. In a real deployment, test with a known source and
confirm the detector heartbeat source IP.
