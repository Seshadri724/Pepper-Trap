# Rollback

A failed health check during deployment automatically restores the previous
version without deleting data. To roll back manually:

```sh
ansible-playbook rollback.yml --ask-vault-pass
```

The previous version is stored in
`/opt/peppertrap/state/previous_version`. Data volumes are not removed by
rollback.
