# Backup and restore

Backup:

```sh
ansible-playbook backup.yml
```

Restore:

```sh
ansible-playbook restore.yml -e restore_from=/path/to/detector.sqlite3 -e confirm_restore=true
```

The detector must be stopped during restore. Data volumes are not deleted by
rollback, but always take a backup before restoring.
