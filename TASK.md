# Accepted follow-up: developer secret consolidation

The user chose to finish and release kee 0.1.0 first. Remaining audit work is
separate from this capture CLI; it must not add automatic parsing to kee add.

1. Reconcile the original machine audit with current files. Inventory retained
   composite `.env` by project, file path and variable name without emitting
   values. Distinguish credentials, nonsecret configuration, placeholders,
   duplicates and mutable auth state; retain ownership ambiguities explicitly.
2. Resolve actual consumers before moving credentials. Preserve paired keys and
   record shared consumers. Update central catalog coverage metadata from the
   completed one-off KeePass import receipt.
3. Choose each project's least disruptive supported method: whole-file symlink
   when the entire file can move, a documented `*_FILE` option, or a launcher
   injecting selected environment variables while nonsecret dotenv settings
   continue to load. Do not assume dotenv expands paths or secret references.
4. Migrate confirmed sources, verify actual launch behavior and precedence, then
   remove obsolete plaintext values. Keep a recovery path and unresolved cases.
5. Resolve at-rest protection for the central working store and what remains
   accessible while unlocked. It is currently plaintext with restricted file
   permissions, without isolation from other processes of the same user.

Evidence remains local: ~/.secrets/catalog.json, migration and KeePass-import
receipts, and the original developer-secrets audit on Desktop. Never copy real
values or private audit reports into this repository. Refresh snapshots and
follow personal migration checks before moving files. Revocation, corporate
migration and live server changes require their own explicit scope.
