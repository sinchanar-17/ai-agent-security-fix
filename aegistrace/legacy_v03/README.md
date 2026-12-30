# Frozen copy of the vulnerable v0.3 assistant

These five `.py` files are a verbatim copy of `assistant/` from Git commit
`82753d1` (the initial commit). Do not edit them. Their SHA-256 hashes are
pinned in `MANIFEST.json`, taken from the Git blobs and not from these copies.

Check them with:

    python -m aegistrace.legacy

The check confirms three things:

1. Each file's hash matches `MANIFEST.json`.
2. Each file's hash matches the blob in Git history (skipped if Git or the commit is missing).
3. The files import nothing but a short list of pure standard-library modules, so
   they cannot reach a network, a disk or another process. The "emails",
   "discounts" and "meetings" v0.3 produces are only entries in in-memory lists.
