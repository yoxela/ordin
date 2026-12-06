# ordin-compose

Composing a generation. Layer 2 (engine), licensed GPL-3.0-or-later.

- **`/usr`** (ORD-220): `compose` merges, from the store, the trees of the facets a lock selects for each package into one composefs image, written by `ordin-composefs`. Packages may share a directory only if they agree on its mode, owners and attributes, and a file, symbolic link or hard link only if identical. Owners are numbered from the generation's accounts (`root` is 0), and files of 64 bytes or less are read from the store, checked, and kept inline. The store keeps the image as the generation's `usr.erofs`.

- **The initial `/etc`** (ORD-221): for a first generation, `initial_etc` plans a copy of every installed package's config defaults (each from the package's own `/usr/share/ordin/defaults/<name>/`, a `three-way` default a file and a `drop-in` default a directory), and `write_etc` writes it into a root: built beside it, every file checked as it is copied from the store, nothing followed through a symbolic link, then renamed into place only where the root has no `/etc` or an empty one. Defaults that are setuid, setgid or have capabilities are refused, and the caller says whether owners are set (`Owners::Set`, as root) or left to it.

- **Reading what a generation installs** (ORD-240): `read_lock`, `read_manifest` and `read_trees` read a generation's lock and its packages from the store, checked against their names, and `owners` names the packages a path is from by the same rules: in `/usr`, the trees of the installed facets; in `/etc`, the config defaults as `initial_etc` plans them. Nothing is written and the store's lock isn't taken, so the read-only commands work on a store the caller can't write.

Boot entries come later. The `/etc` merge for every later generation lives in its own crate, which `ordind` never links.
