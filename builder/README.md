# ExtraBlock builder

`combine_blocklists.py` builds the ExtraBlock lists. The **Build lists** workflow
(`.github/workflows/build-lists.yml`) runs it every 12 hours on GitHub and commits the results
to `Lite/` and `Plus/`.

## Private links

Some sources ask to be linked through their own pages rather than by file (see `SOURCES.md`),
so `config.json` holds `${NAME}` placeholders for them. Each run fills them in from the
repository secret `NAME` on GitHub's machine only: GitHub hides secret values in the run's
output, and the saved log has them replaced with `***`. A list whose secret is missing is
skipped with a warning. To hide another link, replace it in `config.json` with `${ANY_NAME}`
and add a secret named `ANY_NAME`.

The optional `CLOUDFLARE_RADAR_TOKEN` secret (a Cloudflare API token with Account > Radar >
Read) adds the Cloudflare Radar top 1M to the top-domain check. It is downloaded once a day and
never committed.

## Tests

`python3 -m unittest test_speedups -v`
