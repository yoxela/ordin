<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 The Ordin Authors -->

# Golden images

Each `<case>.snap` is an insta snapshot holding a composefs dump file (`composefs-dump(5)`) that `tests/golden.rs` makes from the case's entries. Each `<case>.erofs` is what C `mkcomposefs` made of that dump: composefs 1.0.8 (Debian forky's `1.0.8-3`), format version 1. The test checks that the dump still matches the case, and that `ordin-composefs` writes the same bytes as the image.

To make them again, after changing a case, accept the new snapshots, then make the images in a throwaway container from the repository's root:

```
INSTA_UPDATE=always cargo test -p ordin-composefs --test golden
docker run --rm -v "$PWD/crates/ordin-composefs/tests/data:/data" \
  debian:forky@sha256:f3671d5a279b1ae356c7318ce6cdb84c600c2063d708ee97d3cce607bebfb85a \
  sh -c 'apt-get update -qq && apt-get install -y -qq composefs erofs-utils &&
         dpkg -l composefs && cd /data && for s in *.snap; do c=${s%.snap};
           sed "1,/^---\$/d" "$s" > "/tmp/$c.dump" &&
           mkcomposefs --min-version=1 --from-file "/tmp/$c.dump" "$c.erofs" &&
           fsck.erofs "$c.erofs"; done &&
         chown '"$(id -u):$(id -g)"' *.erofs'
```

Check that the package installed is still `composefs 1.0.8-3`. A failing test names the first byte that differs.
