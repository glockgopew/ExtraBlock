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

- **Which one to pick**:
