# Data sources

Third-party data used in this project since 2026-12-27.

| Source | Added to | Selection | License |
| --- | --- | --- | --- |
| [IPsum](https://github.com/stamparm/ipsum) | `ip-adresses.txt` | IPs on 3 or more public blacklists | Unlicense (public domain) |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | `domains.txt`, `ip-adresses.txt` | Domains and IPs marked ACTIVE | MIT |
| [Scam Blocklist by DurableNapkin](https://github.com/durablenapkin/scamblocklist) | `domains.txt` | All entries | MIT |

Entries matching selected [MISP warning lists](https://github.com/MISP/misp-warninglists) (popular sites, public DNS,
CDN and other shared service ranges), public suffixes, and `.gov`, `.edu` and `.mil` hosts are left out to reduce
false positives. Entries that were in the project before this date have not been rechecked, apart from the ones
removed through `allowlist.txt`.

## Automatic updates

The **Update threat lists** workflow runs `scripts/update_lists.py` every Monday and commits any new entries. It can
also be started by hand from the repository's Actions tab.

- To unblock something, add it to `allowlist.txt`. The next run removes it and keeps it out.
- If a feed is missing, unusually small, or adds an unusually large number of entries, the run fails and nothing changes.
- Entries are only added. Ones that drop out of a feed stay in the lists.

## License notices

### Phishing.Database

```
MIT License

Copyright (c) 2018-2026 Mitchell Krog - github.com/mitchellkrogza
Copyright (c) 2018-2026 Nissar Chababy - github.com/funilrys
Copyright (c) 2018-2026 Phishing.Database Contributors - github.com/Phishing-Database

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Scam Blocklist by DurableNapkin

```
MIT License

Copyright (c) 2019 durablenapkin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
