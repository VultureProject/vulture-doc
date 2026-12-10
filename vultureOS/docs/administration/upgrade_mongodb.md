# MongoDB upgrade procedure

This documentation explains how to upgrade MongoDB package using the vlt-admin tool.

## Optional preparation

You can first download all available MongoDB packages in case your bandwidth is limited.
```bash
vlt-admin upgrade-pkg vulture-utils
vlt-admin upgrade-pkg -D
/home/vlt-adm/system/upgrade_mongodb.sh -yD
```

## Upgrade packages

```bash
vlt-admin snapshot -SJHD
vlt-admin upgrade-pkg
```

## Upgrade step

```bash
service vultured stop
jexec mongodb backup -cn BEFORE_36_UPGRADE
jexec mongodb backup -l
/home/vlt-os/env/bin/python /home/vlt-os/vulture_os/manage.py toggle_maintenance --on
/home/vlt-adm/system/upgrade_mongodb.sh -y # repeat this step to upgrade to 7.0
service vultured restart
/home/vlt-os/env/bin/python /home/vlt-os/vulture_os/manage.py toggle_maintenance --off
```

## Sanity checks after MongoDB upgrade

```bash
service vultured status
jexec mongodb service mongod status
/home/vlt-os/env/bin/python /home/vlt-os/vulture_os/manage.py check
```

## Rollback MongoDB to 3.6

If you encounter any issue with later MongoDB versions, you can rollback to MongoDB 3.6 with this procedure:
```bash
sysctl hardening.harden_rtld=0
jexec mongodb sysctl hardening.harden_rtld=0

jexec mongodb service mongod stop
pkg -j mongodb remove -y mongodb70
pkg -j mongodb install -fy mongodb36 snappy-legacy
pkg install -fy vulture-mongodb

sysctl hardening.harden_rtld=1
jexec mongodb sysctl hardening.harden_rtld=1

jexec mongodb backup -l
jexec mongodb rollback <dump_name>
vlt-admin restore -SJHD
```
