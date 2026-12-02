# ordin-compose

Composing a generation. Layer 2 (engine), licensed GPL-3.0-or-later.

- **`/usr`** (ORD-220): `compose` merges, from the store, the trees of the facets a lock selects for each package into one composefs image, written by `ordin-composefs`. Packages may share a directory only if they agree on its mode, owners and attributes, and a file, symbolic link or hard link only if identical. Owners are numbered from the generation's accounts (`root` is 0), and files of 64 bytes or less are read from the store, checked, and kept inline. The store keeps the image as the generation's `usr.erofs`.

Boot entries come later. The `/etc` merge lives in its own crate, which `ordind` never links.
