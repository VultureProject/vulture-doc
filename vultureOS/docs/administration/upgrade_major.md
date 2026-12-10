# Operating System upgrade procedure

This script is used to upgrade to a new major version. Currently, only 14 and 15 are supported.

## Optional preparation

You can first download OS upgrade archive in case your bandwidth is limited.
```bash
vlt-admin upgrade-major -DV15
```

## Ensure packages are up to date

```bash
vlt-admin snapshot -SJHD
vlt-admin upgrade-pkg vulture-utils
vlt-admin upgrade-os all
vlt-admin upgrade-pkg
```

## Ensure MongoDB is up to date

Run `vlt-admin connect mongodb 'db.version()'` to get the current MongoDB version: 

- command not found? check vulture-utils upgraded correctly
- version <7.x? upgrade mongodb using recommended procedure: [Upgrade MongoDB](./upgrade_mongodb.md)

## Ensure disk capacity is sufficient

Check that the machine has at least 8GB using `zpool list`, recommended 15GB.

## Upgrade step
```bash
vlt-admin upgrade-major -yrV15 # auto reboot, be careful
bectl activate VLT_HBSD15
```

## Sanity checks after OS upgrade

```bash
uname -UK # should show 15xxxxx 15xxxxx
sh
for jail in apache portal mongodb haproxy rsyslog redis; do echo "$jail: $(uname -U)"; done
pkg query '%n-%v %q' | grep -v "FreeBSD:15"
for jail in apache portal mongodb haproxy rsyslog redis; do echo $jail:; pkg -j $jail query '%n-%v %q' | grep -v "FreeBSD:15" || echo "no leftover package"; done
```

## Rollback Operating System

**Note**: if anything does not work as expected, you can rollback to the previous Boot Environment

!!! warning
    Do not use `vlt-admin restore` to rollback to previous major upgrade!

```bash
bectl list -a
zfs list
# activate the last snapshot with the new dataset structure
# or "default" if no snapshot has ever been made
bectl activate VLT_SNAP_<previous_dataset>
```
