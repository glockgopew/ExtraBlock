# Sources

Below is a laid-out list of the sources used.

It takes time to find more sources that are compatible with this project, as such, this will expand and contract with time and suggestions. Note that some sources have certain terms that prohibit me from just giving the .txt/file such as NetAPI which requires posting the `https://netapi.com/compromised-urls/` link instead of the actual file under their CC BY 4.0 license. Some were also a grey area so I chose to take the safe side.

Every license is different and I am no lawyer. If you are the maintainer of any list used below and you do not want your source to be used create a Github issue and I will remove your content.

**Modifications:** Source lists are not redistributed as-is. They are merged, converted to adblock format, deduplicated, sorted, have subdomains collapsed and have dead domains removed. Both lists are filtered using the allowlists listed below, and ExtraBlock Lite is further filtered using the top-domain rankings.

**Top Domain Ranking Lists:** The ranking datasets, their scores, and their ranks are never redistributed in this repository or in any published ExtraBlock output. They are queried locally during non-commercial builds solely to skip live DNS checks for known-active domains and to filter ExtraBlock Lite. Each dataset remains subject to its own license and terms of use listed below.


## Sources for ExtraBlock Plus

### Blocklists

| Source | List | License |
| --- | --- | --- |
| AdGuard | [14.txt](https://filters.adtidy.org/extension/chromium/filters/14.txt) | LGPL-3.0 / GPL-3.0 |
| AdGuard | [15.txt](https://filters.adtidy.org/extension/chromium/filters/15.txt) | LGPL-3.0 / GPL-3.0 |
| AdGuard | [16.txt](https://filters.adtidy.org/extension/chromium/filters/16.txt) | LGPL-3.0 / GPL-3.0 |
| AdGuard | [combined_disguised_ads.txt](https://raw.githubusercontent.com/AdguardTeam/cname-trackers/refs/heads/master/data/combined_disguised_ads.txt) | MIT |
| AdVoid | [AdVoid.Core.txt](https://raw.githubusercontent.com/the-advoid/ad-void/refs/heads/main/AdVoid.Core.txt) | GPL-3.0-or-later |
| ammnt/DeadEnd | [inclusions.txt](https://raw.githubusercontent.com/ammnt/DeadEnd/refs/heads/main/inclusions.txt) | GPL-3.0 |
| BadBlock | [badblock_plus.txt](https://badblock.celenity.dev/abp/badblock_plus.txt) | GPL-3.0-or-later |
| cbuijs/accomplist | [anti-track/adblock.txt](https://raw.githubusercontent.com/cbuijs/accomplist/refs/heads/main/anti-track/adblock.txt) | GPL-3.0 |
| DIGITALv7 | [MannyMan-AdBlock.txt](https://raw.githubusercontent.com/DIGITALv7/MannyMan-AdBlock/refs/heads/main/MannyMan-AdBlock.txt) | GPL-3.0 |
| DNSBunker CTI | [adblock.txt](https://raw.githubusercontent.com/DNSBunker/CTI/refs/heads/main/adblock.txt) | GPL-3.0-or-later |
| Fanboy / EasyList | [fanboy-ultimate.txt](https://secure.fanboy.co.nz/r/fanboy-ultimate.txt) | Dual: GPL-3.0-or-later / [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/) |
| Firebog | [Admiral.txt](https://v.firebog.net/hosts/Admiral.txt) | MIT |
| FutaGuard | [LowTechFilter hosts.txt](https://raw.githubusercontent.com/FutaGuard/LowTechFilter/refs/heads/master/hosts.txt) | Apache-2.0 |
| HaGeZi | [doh-vpn-proxy-bypass.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/doh-vpn-proxy-bypass.txt) | GPL-3.0 |
| HaGeZi | [tif.medium.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/tif.medium.txt) | GPL-3.0 |
| HaGeZi (cbuijs) | [ultimate/domains.adblock](https://raw.githubusercontent.com/cbuijs/hagezi/refs/heads/main/lists/ultimate/domains.adblock) | GPL-3.0 |
| ion-lane | [adlist](https://raw.githubusercontent.com/ion-lane/AdGuard_adlist/refs/heads/main/adlist) | MIT |
| NetAPI | [Net API Dashboard](https://netapi.com/compromised-urls/) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| nolovia | [hosts-nolovia.txt](https://raw.githubusercontent.com/parseword/nolovia/refs/heads/master/skel/hosts-nolovia.txt) | Apache-2.0 |
| OISD | [big](https://big.oisd.nl) | GPL-3.0 |
| OISD | [nsfw-small](https://nsfw-small.oisd.nl) | GPL-3.0 |
| Peter Lowe | [pgl.yoyo.org](https://pgl.yoyo.org/adservers/) | [McRae General Public License](https://pgl.yoyo.org/license/) |
| ph00lt0 | [pihole-blocklist.txt](https://raw.githubusercontent.com/ph00lt0/blocklist/refs/heads/master/pihole-blocklist.txt) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| PolishFiltersTeam | [KADhosts.txt](https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| ShadowWhisperer | [ads.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Ads) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [malware.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Malware) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [scam.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Scam) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [tracking.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Tracking) | [The Unlicense](https://unlicense.org/) |
| StevenBlack | [data/StevenBlack/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/refs/heads/master/data/StevenBlack/hosts) | MIT |
| uBlock Origin | [badware.txt](https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/badware.txt) | GPL-3.0 |

### Allowlists
> ExtraBlock Plus uses its own allowlist, [plus_allowlist.txt](https://github.com/glockgopew/ExtraBlock/blob/main/builder/plus_allowlist.txt), built from the Lite allowlists below. Only entries needed for things to work that do not allow tracking or ads are kept; affiliate/referral and click-tracking links, link shorteners, sites' own subdomains that point at trackers, ad and marketing hosts, consent platforms, fingerprinting bot checks and telemetry are left out. Any domain (or subdomain) from the blocklists above that matches an entry is removed from ExtraBlock Plus.

| Source | List | License |
| --- | --- | --- |
| ShadowWhisperer | [whitelist.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Whitelists/Whitelist) (filtered) | [The Unlicense](https://unlicense.org/) |
| AdGuard | [exceptions.txt](https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/Filters/exceptions.txt) (filtered) | GPL-3.0 |
| uBlock Origin | [unbreak.txt](https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/unbreak.txt) (filtered) | GPL-3.0 |


## Sources for ExtraBlock TIF

Security only: malware, phishing, scams, fake shops and other threats. No ad or tracking lists.

| Source | List | License |
| --- | --- | --- |
| APT Watch | [aptw-apt-domains-plain.txt](https://aptwatch.org/blocklists/aptw-apt-domains-plain.txt) | [The Unlicense](https://unlicense.org) |
| bigdargon/hostsVN | [threat/hosts](https://raw.githubusercontent.com/bigdargon/hostsVN/master/extensions/threat/hosts) | MIT |
| black-fox-pl/blocklist | [malware_blocklist.txt](https://raw.githubusercontent.com/black-fox-pl/blocklist/refs/heads/master/malware_blocklist.txt) | GPL-3.0 |
| cbuijs/ut1 | [cryptojacking/domains](https://raw.githubusercontent.com/cbuijs/ut1/master/cryptojacking/domains) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| cbuijs/ut1 | [malware/domains](https://raw.githubusercontent.com/cbuijs/ut1/master/malware/domains) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| cbuijs/ut1 | [phishing/domains](https://raw.githubusercontent.com/cbuijs/ut1/master/phishing/domains) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| cbuijs/ut1 | [stalkerware/domains](https://raw.githubusercontent.com/cbuijs/ut1/master/stalkerware/domains) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| CERT Polska | [domains.txt](https://hole.cert.pl/domains/v2/domains.txt) | [CERT Polska data usage terms](https://cert.pl/lista-ostrzezen) |
| chainapsis/phishing-block-list | [block-list.txt](https://raw.githubusercontent.com/chainapsis/phishing-block-list/refs/heads/main/block-list.txt) | Apache-2.0 |
| didikw/hashbd | [jud0ll.txt](https://raw.githubusercontent.com/didikw/hashbd/refs/heads/main/jud0ll.txt) | MIT |
| DNSBunker CTI | [adblock.txt](https://raw.githubusercontent.com/DNSBunker/CTI/refs/heads/main/adblock.txt) | GPL-3.0-or-later |
| durablenapkin/scamblocklist | [hosts.txt](https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt) | MIT |
| elliotwutingfeng/Ukrainian-EMA-blocklist | [urls-pihole.txt](https://raw.githubusercontent.com/elliotwutingfeng/Ukrainian-EMA-blocklist/main/urls-pihole.txt) | BSD-3-Clause |
| elliotwutingfeng/USOM-Blocklists | [urls_pihole.txt](https://raw.githubusercontent.com/elliotwutingfeng/USOM-Blocklists/refs/heads/main/urls_pihole.txt) | BSD-3-Clause |
| ensmingera/infoblox-tif-blocklist | [infoblox-tif-domains.txt](https://raw.githubusercontent.com/ensmingera/infoblox-tif-blocklist/main/lists/infoblox-tif-domains.txt) | MIT |
| gorkemgun/sgb-blocklist | [domains.txt](https://raw.githubusercontent.com/gorkemgun/sgb-blocklist/refs/heads/main/domains.txt) | MIT |
| HaGeZi | [fake.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/fake.txt) | GPL-3.0 |
| HaGeZi | [tif.medium.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/tif.medium.txt) | GPL-3.0 |
| iam-py-test/my_filters_001 | [antimalware_domains_nopups.txt](https://raw.githubusercontent.com/iam-py-test/my_filters_001/refs/heads/main/Alternative%20list%20formats/antimalware_domains_nopups.txt) | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) |
| Inkrex-dev/SI-CERT-PiHole | [blocklist_domains.txt](https://raw.githubusercontent.com/Inkrex-dev/SI-CERT-PiHole/refs/heads/main/blocklist_domains.txt) | MIT |
| LanikSJ/ubo-filters | [malware-domains.txt](https://raw.githubusercontent.com/LanikSJ/ubo-filters/main/filters/malware-domains.txt) | MIT |
| marco-acorte/antispam-it | [antispam-it.txt](https://raw.githubusercontent.com/marco-acorte/antispam-it/main/antispam-it.txt) | GPL-3.0 |
| NetAPI | [Net API Dashboard](https://netapi.com/compromised-urls/) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| oo12/SMBBB | [blocklist.txt](https://raw.githubusercontent.com/oo12/SMBBB/refs/heads/master/blocklist.txt) | GPL-3.0 |
| phishdestroy/destroylist | [blocklist.txt](https://raw.githubusercontent.com/phishdestroy/destroylist/main/community/blocklist.txt) | MIT |
| phishdestroy/destroylist | [list.txt](https://raw.githubusercontent.com/phishdestroy/destroylist/main/list.txt) | MIT |
| PhishIndex/phishindex-blocklist | [all_domains.txt](https://raw.githubusercontent.com/PhishIndex/phishindex-blocklist/refs/heads/main/Data/Malicious%20Domains/txt/all_domains.txt) | MIT |
| Phishing-Database/phishing | [domains.list](https://raw.githubusercontent.com/Phishing-Database/phishing/refs/heads/master/additions/permanent/domains.list) | MIT |
| Phishing-Database/Phishing.Database | [phishing-domains-ACTIVE.txt](https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt) | MIT |
| PolishFiltersTeam | [KADhosts.txt](https://raw.githubusercontent.com/PolishFiltersTeam/KADhosts/master/KADhosts.txt) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| romainmarcoux/malicious-domains | [full-domains-aa.txt](https://raw.githubusercontent.com/romainmarcoux/malicious-domains/refs/heads/main/full-domains-aa.txt) | MIT |
| romainmarcoux/malicious-domains | [full-domains-ab.txt](https://raw.githubusercontent.com/romainmarcoux/malicious-domains/refs/heads/main/full-domains-ab.txt) | MIT |
| ShadowWhisperer | [malware.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Malware) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [scam.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Scam) | [The Unlicense](https://unlicense.org/) |
| spmedia/Crypto-Scam-and-Crypto-Phishing-Threat-Intel-Feed | [detected_urls.txt](https://raw.githubusercontent.com/spmedia/Crypto-Scam-and-Crypto-Phishing-Threat-Intel-Feed/refs/heads/main/detected_urls.txt) | MIT |
| tweedge | [malicious.txt](https://hosts.tweedge.net/malicious.txt) | Apache-2.0 |
| uBlock Origin | [badware.txt](https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/badware.txt) | GPL-3.0 |
| Zaczero/pihole-phishtank | [hosts.txt](https://raw.githubusercontent.com/Zaczero/pihole-phishtank/main/hosts.txt) | MIT |


## Sources for ExtraBlock Lite

### Blocklists

| Source | List | License |
| --- | --- | --- |
| FutaGuard | [LowTechFilter hosts.txt](https://raw.githubusercontent.com/FutaGuard/LowTechFilter/refs/heads/master/hosts.txt) | Apache-2.0 |
| HaGeZi | [fake.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/fake.txt) | GPL-3.0 |
| OISD | [small](https://small.oisd.nl) | GPL-3.0 |
| ShadowWhisperer | [ads.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Ads) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [malware.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Malware) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [scam.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Scam) | [The Unlicense](https://unlicense.org/) |
| ShadowWhisperer | [tracking.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Lists/Tracking) | [The Unlicense](https://unlicense.org/) |
| StevenBlack | [data/StevenBlack/hosts](https://raw.githubusercontent.com/StevenBlack/hosts/refs/heads/master/data/StevenBlack/hosts) | MIT |
| uBlock Origin | [badware.txt](https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/badware.txt) | GPL-3.0 |

### Allowlists
> These allowlists are used locally during the build to filter ExtraBlock Lite and are never redistributed in the output. Any domain (or subdomain) from the blocklists above that matches an allowlist entry is removed from ExtraBlock Lite.

| Source | List | License |
| --- | --- | --- |
| AdGuard | [exceptions.txt](https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/master/Filters/exceptions.txt) | GPL-3.0 |
| HaGeZi | [whitelist-referral.txt](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-referral.txt) | GPL-3.0 |
| uBlock Origin | [unbreak.txt](https://raw.githubusercontent.com/uBlockOrigin/uAssets/refs/heads/master/filters/unbreak.txt) | GPL-3.0 |
| ShadowWhisperer | [whitelist.txt](https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/refs/heads/master/Whitelists/Whitelist) | [The Unlicense](https://unlicense.org/) |


## Top-Domain Rankings
> DISCLAIMER: No data from the Top-Domain ranking lists are made downloadable off this repo. All links point to the authors website or upstream sources.

| Ranking | Source | License |
| --- | --- | --- |
| BuiltWith | [BuiltWith Website](https://builtwith.com/) | No license stated, free to use, no resale |
| Chrome | [current.csv.gz](https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (CrUX) |
| Majestic | [majestic_million.csv](https://downloads.majestic.com/majestic_million.csv) | [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/) |
| NetAPI | [netapi_top1mln.csv](https://netapi.com/netapi_top1mln.csv) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| Open Page Rank (Keywords Everywhere) | [Open Page Rank Top Domains](https://keywordseverywhere.com/openpagerank/top-domains) | No data license stated |
| Tranco | [Tranco Website](https://tranco-list.eu/) | No license stated, built from other rankings with their own terms |
| Umbrella | [Cisco Umbrella](https://umbrella.cisco.com/) | No license stated, free of charge |
| Cloudflare | [Cloudflare Radar](https://radar.cloudflare.com/domains) | [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/) |
