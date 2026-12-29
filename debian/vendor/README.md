# Bundled Python libraries

Installed privately in `/usr/share/smartautopsy/vendor`, because Kali rolling
does not package them. They are unmodified and are not used when running from source.

| Library | Version | Licence | Origin |
|---|---|---|---|
| customtkinter | 6.0.0 | MIT (Roboto fonts: Apache-2.0) | PyPI wheel |
| darkdetect | 0.8.0 | BSD-3-Clause | PyPI wheel |

Left out: `.DS_Store` files, compiled files and the `.dist-info` folders.
The `.dist-info` folders must stay out: dh_python3 could turn their metadata
into a dependency on packages that Kali does not have.

Remove a library here, and add it to `Depends` in `debian/control`, once Kali
rolling provides it.
