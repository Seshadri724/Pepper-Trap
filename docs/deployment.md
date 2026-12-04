# Deployment

Requirements on the target host: Linux, Docker and the Compose plugin.

Run the Ansible steps from `deploy/ansible/` unless noted otherwise.

1. Create `deploy/ansible/vars/secrets.yml` from `deploy/ansible/vars/secrets.example.yml`,
   replace the placeholder secrets/HMAC values, set `peppertrap_sender_ip`
   (use `"172.28.0.10"` when `sender` runs on the Compose bridge network defined
   by `docker-compose.deploy.yml.j2`), and encrypt the file:

   ```sh
   cd deploy/ansible
   cp vars/secrets.example.yml vars/secrets.yml
   # Edit vars/secrets.yml (including peppertrap_sender_ip: "172.28.0.10")
   ansible-vault encrypt vars/secrets.yml
   ```

2. Place development or production TLS files (`ca.crt`, `detector.crt`,
   `detector.key`) in `certs/` at the repository root on the controller. For
   local/evaluation deployments you can generate development certificates from
   the repository root:

   ```sh
   python scripts/bootstrap_demo.py
   ```

3. Create your target inventory file (note `deploy/ansible/ansible.cfg` defaults
   to `inventory.example.yml`), then run the deploy playbook with `-i <inventory>`:

   ```sh
   cd deploy/ansible
   ansible-playbook -i <inventory> deploy.yml --ask-vault-pass
   ```

   The playbook pauses for explicit approval unless `-e confirm_deploy=true` is
   passed. To deploy a specific image tag, pass `-e peppertrap_version=<tag>`
   (or set `PEPPERTRAP_VERSION=<tag>`).

4. Verify on the target host (or from the repository root if targeting localhost):

   ```sh
   curl --cacert certs/ca.crt https://127.0.0.1:8443/healthz
   curl http://127.0.0.1:8080/healthz
   ```

Repeated runs should make no unintended changes. Versioned images are referenced
by `PEPPERTRAP_VERSION` (`peppertrap_version`), which defaults to `latest`.
