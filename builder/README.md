# ExtraBlock builder

`extrablock_rs` is the Rust builder for ExtraBlock. It downloads the configured blocklists,
allowlists, and top-domain rankings from `config.json`, merges and deduplicates them in adblock
format, collapses subdomains, filters dead domains via live DNS checks (with a cached `alive`/
`dead` state in `dns_cache.json`), and writes the final Lite, Plus, and TIF lists.

The **Build lists** workflow (`.github/workflows/build-lists.yml`) builds and runs it every
12 hours on GitHub Actions, then commits the generated files to `Lite/`, `Plus/`, and `TIF/`.
(Manual runs also include optional toggles to allow a >20% shrink after removing sources, or to
clear cached dead domains from `dns_cache.json`.)

## Private links

Some sources ask to be linked through their own pages rather than by file (see `SOURCES.md`),
so `config.json` holds `${NAME}` placeholders for them. Each run fills them in from the
repository secret `NAME` on GitHub's runner only: GitHub masks secret values in the run output,
and the saved log has them replaced with `***`. A list whose secret is missing is skipped with
a warning. To hide another link, replace it in `config.json` with `${ANY_NAME}` and add a
secret named `ANY_NAME`.

The optional `CLOUDFLARE_RADAR_TOKEN` secret (a Cloudflare API token with Account > Radar >
Read) adds the Cloudflare Radar top 1M to the top-domain check. It is downloaded once a day and
never committed.

## Legacy Build

The older `combine_blocklists.py` is no longer being maintained by myself. It works and will function, giving you the correct output according to the config but many options in the current config are never called by the older script.

## Build & Tests

```bash
cargo test --release --manifest-path extrablock_rs/Cargo.toml
cargo build --release --manifest-path extrablock_rs/Cargo.toml
./extrablock_rs/target/release/extrablock -c config.json
```
