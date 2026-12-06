# ordin-image

Disk images (ORD-231). Layer 2 (engine), licensed GPL-3.0-or-later. It installs with `ordin-install`, so `ordind` may never link it.

`image` makes a raw disk image file, which must not exist yet, sparse at the size asked for:

- **The partition table** (`gpt`): a protective MBR and a GUID partition table with its backup, 512-byte sectors, both partitions on MiB boundaries. Partition 1 is the EFI system partition; partition 2 is the root, with the Discoverable Partitions Specification's type for the machine (x86-64 or arm64), so systemd finds both without an fstab. The last MiB holds the backup table.
- **The file systems:** the EFI system partition is FAT32 (`mkfs.fat`), empty, waiting for boot entries (milestone 4). The root is ext4 with fs-verity (`mke2fs -O verity`). Both are formatted at their offsets in the file, before the table is written, which needs no root.
- **The install:** the root partition is attached to a loop device (`losetup`) and mounted, and the first generation installed into it as `ordin install` does as root: owners set, and fs-verity required on every file object and the `/usr` image. `/efi` is made as the EFI system partition's mount point.

Mounting needs root, so `image` runs only as root, after it has checked the sizes and the machine. If anything fails, it unmounts, detaches the loop device and removes the image, or says what it couldn't.

**What it trusts, and how little.**

- The programs (`tools`) are looked for only in `/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`, never on `PATH`, and taken only if nobody but root or the caller could have changed them or any directory above them. They run with an empty environment and no standard input.
- The image is created new (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0600), and every program reaches it through Ordin's open descriptor (`/proc/PID/fd/N`), never through its name. `losetup` turns that back into a name before it opens it, so the loop device is checked, before anything is written through it, to be backed by this very file (inode and device) at the partition's offset and size.
- The root file system is mounted with `fsmount`, detached: it has no path, nobody else can reach it, and the kernel unmounts it when Ordin's descriptors close, however Ordin ends. It is mounted `nosuid,nodev,noexec`, and checked to be the loop device's.
