# ExtraBlock

A (semi) maintained replacement for [1Hosts](https://github.com/badmojr/1Hosts) for blocking advertising, tracking and malicious websites. I personally do not maintain any of the lists that were combined for this project, please report false blocks to the upstream lists.

Two versions are available depending on how aggressive you want your blocking to be, plus a security-only TIF list:

## Extra Lite

Light version of Extra, less aggressive blocking and a integrated allow-list. It uses different, less-aggressive filters and a allow-list to prevent breakages on websites. Extra Lite does **not** block tracking or affiliate links (such as those in emails,) if you want those capabilities use Extra Plus or add [HaGeZi's Referral Blocklist](https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/adblock/blocklist-referral-native.txt). Lite is better if you want care-free blocking or a smaller list. **You *may* need to maintain your own allow-list.**

| Format | File | Compatible Clients | 
| ----- | ----- | ----- | 
| Hosts | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Lite/ExtraBlock_Lite_Hosts.txt) | Listed | 
| Domain | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Lite/ExtraBlock_Lite_Domain.txt) | Listed | 
| Adblock | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Lite/ExtraBlock_Lite_Adblock.txt) | Listed | 

## Extra Plus

Full version with broad filtering for blocking advertising, metrics, tracking, malicious websites, various NSFW sites and other crap. This list includes broad blocking of TLDs (the ".com" of a website). I am willing to remove TLDs as requested. Expect to find false-positives, high memory usage and website breaks. **You must maintain your own allow-list.**

| Format | File | Compatible Clients | 
| ----- | ----- | ----- | 
| Hosts | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Plus/ExtraBlock_Plus_Hosts.txt) | Listed | 
| Domain | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Plus/ExtraBlock_Plus_Domain.txt) | Listed | 
| Adblock | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/Plus/ExtraBlock_Plus_Adblock.txt) | Listed | 

## Extra TIF

Security-only threat intelligence feed (TIF): malware, phishing, scams, fake shops, cryptojacking, stalkerware and other threats. It contains **no** ad or tracking lists, so it is safe to run alongside another ad blocker or on networks where you only want protection, not ad blocking. New sources are checked to be actively updated and GPL-3.0 compatible; see [SOURCES.md](https://github.com/glockgopew/ExtraBlock/blob/main/SOURCES.md#sources-for-extrablock-tif). Some large sources skip the dead-domain check, so expect a larger list than Lite. This list is more-so a experiment, so if you want a updated list I'd go to the source.

| Format | File | Compatible Clients | 
| ----- | ----- | ----- | 
| Hosts | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/TIF/ExtraBlock_TIF_Hosts.txt) | Listed | 
| Domain | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/TIF/ExtraBlock_TIF_Domain.txt) | Listed | 
| Adblock | [Github, Raw](https://raw.githubusercontent.com/glockgopew/ExtraBlock/refs/heads/main/TIF/ExtraBlock_TIF_Adblock.txt) | Listed | 

## Usage Notes

- **Which one to pick**: Start with **Extra Lite** if you want a list for general use or shared/family networks and don't mind occasional troubleshooting. Use **Extra Plus** if you want stricter blocking and don't mind troubleshooting. Use **Extra TIF** if you only want protection from malicious sites, or to add threat blocking on top of another ad blocker.

- **De-duplicated and pruned**: Duplicate rules and redundant subdomains are collapsed, and dead domains are checked and removed to keep the list small. It contains a few Regex rules for clients that support it.

- **How to use**: Copy the raw URL for either `/Lists/ExtraLite/combined.txt` or `/Lists/ExtraPlus/combined.txt` and add it as a filter list wherever you want to use it.

- **Downstream DNS**: It is recommended to set a custom downstream DNS server if you are running this list locally. I personally reccomend [NextDNS](https://nextdns.io) and [Adguard DNS](https://adguard-dns.io/en/public-dns.html). 

- **Update frequency**: The updates are setup to a work off github workflows as of 12/6/2026, so there should be 2-3 updates a day. I will try to get a update pushed every 2-3 days at the minimum.

- **Open source**: Don't want to trust my picks, or want the lists your way? Fork this repo and edit `config.json`, `plus_allowlist.txt` and `combine_blocklists.py` in `builder/`. Some sources are private links stored as repository secrets, so add your own secrets (see `builder/README.md`) or those sources are skipped, and turn on the workflow in your fork's Actions tab. Found a problem? Please open an issue. Everything here is licensed under GPL-3.0.

### Compatible Software

- **Android**: [AdAway](https://adaway.org/), [Blokada](https://blokada.org/), [personalDNSfilter](https://www.zenz-solutions.de/personaldnsfilter-wp/), [RethinkDNS](https://rethinkfirewall.com/), [InviZible Pro](https://invizible.net/en/)

- **PC / Browser**: [uBlock Origin (Recommended, browser)](https://github.com/gorhill/uBlock), [Zen Privacy (Recommended, PC)](https://github.com/irbis-sh/zen-desktop) [AdGuard Home](https://adguard.com/en/adguard-home-overview.html), [dnscrypt-proxy](https://www.dnscrypt.org/)

- **Network / DNS**: [Pi-hole](https://pi-hole.net/), [OpenSnitch](https://github.com/evilsocket/opensnitch), [dnsmasq](http://www.thekelleys.org.uk/dnsmasq/doc.html), [Unbound](https://nlnetlabs.nl/projects/unbound/)

## Feedback & Credits

- Found a false positive or broken site? Open an issue in the repository. I won't guarantee a response since this is just a hobby and I don't maintain the upstream lists.

- Thanks to the [upstream blocklist maintainers](https://github.com/glockgopew/ExtraBlock/blob/main/SOURCES.md) whose work makes these feeds possible, and to [badmojr/1Hosts](https://github.com/badmojr/1Hosts) for the original project. See the full list of credits in the sources file.
