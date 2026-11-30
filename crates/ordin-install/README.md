# ordin-install

Installing packages: importing a verified, trusted `.ordin` file into the object store (ORD-200), and later the whole install (ORD-230). Layer 2 (engine), licensed GPL-3.0-or-later. It reads packages with `ordin-archive`, so `ordind` may never link it.

`import` refuses a package before writing anything unless every byte of it verifies (`Reader::verify`) and it is trusted: signed by one of the given keys, or by a pinned sigstore identity whose bundle verifies against the trusted root. `Trust::Unchecked` skips only the trust check, never the integrity one, and must be asked for by name.

It then writes, in this order: the file objects of the facets asked for, the trees of every facet, the license texts, the signatures, and the manifest last. A package is in the store once its manifest is, so an import that stops early leaves only objects nothing refers to, for `ordin gc` (ORD-201). Every object is checked by the store again as it is written.
