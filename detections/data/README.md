# Rule data files

This folder holds data files that behaviour rules read at load and that are fetched at
install rather than kept in the repository. A `path_set` rule names its file with
`paths_file`, the raw URL it comes from with `paths_url` (pinned to a commit) and its
SHA-256 with `paths_sha256`.

Fetch them with:

```sh
uv run python -m agents wordlists fetch
```

and check them with `uv run python -m agents wordlists verify`. Each file is stored byte for
byte as downloaded. A rule whose file is missing or does not match its digest is inactive;
every other rule loads. Run the fetch before `docker compose build` to include the files in
the image.

| File | Rule | Source | Licence |
| --- | --- | --- | --- |
| `artex-api-wordlist.txt` | `artex-api-wordlist` (`detections/behaviours/artex.toml`) | ARTEX `skills/api-recon/wordlists/api.txt` at commit `becc47a5`, 1,794 bytes, 126 paths | AGPL-3.0 |

Everything here except this README is ignored by Git.
