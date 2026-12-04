# Kee workflows

## Human stories

| Goal | Shortest path | Result |
| --- | --- | --- |
| Capture an entry quickly | `kee add --scope life`, name, Enter, unlock | One new UUID in `_inbox` and a verified save receipt. |
| Save a login | Add the username, URL and entry password with Tab, then Enter | The live draft shows where each field goes. The entry password stays masked during editing. |
| Save a developer secret with a file | From Name, use Shift+Tab to reach actions. Use `A` for a named protected value and `F` for files. Use `N` for notes. | Each editor returns to the same draft. Any mix of these fields and several attachment batches fits in one save. |
| Correct the draft | Tab to edit a standard field. Use the action row to replace an attribute value or remove an attribute or file. | The summary reflects the edits. Esc backs out of an optional editor. Esc in the draft cancels the add. |
| Keep or clean up source files | Save normally to keep them. Use `--trash-originals` when you intend to move unchanged originals to macOS Trash. | Cleanup follows verified save and any requested binding. Removing a draft attachment leaves its source on disk. |
| Capture a new credential for a consumer | Start with `kee add --scope tech --bind ALIAS` and the desired source options. | The saved UUID and selected source become a scope catalog alias during the same save. |
| Bind an existing credential with known identity | `kee match` with the UUID and the field or filename. Use `--attachment` for a known UUID with a sole file. | One local unlock. The receipt gives the alias and UUID. |
| Find an existing credential by memory | `kee match --attachment ALIAS` or `kee match ALIAS --env VARIABLE`. Type to filter or use `--query`. Choose the row with the matching path, source and UUID. | One unlock and one choice. The picker prevents confirmation when the selected source cannot fit. |
| Check or use an existing alias | `kee read --list --details` for metadata. `kee read ALIAS -- COMMAND` to deliver. Use `--terminal` when the caller has no local terminal. | The unlock shows the alias, source and consumer name. One unlock per delivery, zero to inspect the catalog. |
| Recover a partially completed save | Read the entry UUID in the receipt and run the printed exact `kee match` command after resolving the catalog or source issue. | The verified entry can be bound without creating a second copy. The failed binding leaves the originals in place. |

### Actions after invocation

Typing and confirming a field, submitting a file batch, and entering the
master password count as one action each. A standalone navigation or choice
counts as one action. These counts describe the normal path with a configured
scope and the KeePass GUI closed.

| Scenario | Actions | Sequence |
| --- | ---: | --- |
| Title only | 2 | Name + Enter, unlock |
| Four standard fields | 5 | Name + Tab, username + Tab, URL + Tab, password + Enter, unlock |
| One file batch | 5 | Name + Shift+Tab, F, paths + Enter, Save, unlock |
| One protected attribute | 6 | Name + Shift+Tab, A, name + Enter, value + Enter, Save, unlock |
| Attribute and file batch | 8 | Name + Shift+Tab, A, name + Enter, value + Enter, F, paths + Enter, Save, unlock |
| Alias from the verified add | 0 extra | Select the binding in the invocation. The save supplies its UUID. |
| Exact match or a known UUID with one file | 1 | Unlock |
| Match from a list | 2–3 | Unlock, optionally filter, choose the source |
| Deliver a configured alias | 1 | Unlock |

If KeePass is open, close it to let the save proceed. Kee resumes as soon as
the app closes. Changes to the database during the write halt the operation at
the version check. Review the error and receipt before retrying.

## Mapping and calls

| Draft input | KDBX destination | Consumer selection |
| --- | --- | --- |
| Name | `Title` inside `_inbox` | Search metadata, with a UUID used for stable identity |
| Username | `UserName` | Exact field for environment delivery |
| URL | `URL` | Exact field for environment delivery |
| Entry password | Protected `Password` | Exact field for environment delivery |
| Attribute name and protected value | Named protected field | Exact field, with `Input` as the CLI default |
| Notes | `Notes` | Exact field if explicitly selected for environment delivery |
| File paths or drops | Whole attachment under each filename | Exact filename for stdin delivery |

```mermaid
flowchart LR
    Draft["Editable draft"] --> Save["Verify and save encrypted entry"]
    Save --> Vault["KDBX · UUID and selected source"]
    Save -->|"Requested --bind"| Alias["Scope catalog · alias mapping"]
    Match["Match by UUID or picker"] -->|"Verify source and persist mapping"| Alias
    Vault --> Match
    Alias --> Read["Read · resolve all selected aliases"]
    Vault -->|"Unlock and read exact sources"| Read
    Read -->|"Text fields"| Env["Consumer environment"]
    Read -->|"Whole attachment"| Stdin["Consumer stdin · bytes then EOF"]
```

For a Calendar Slot Sync record, a title such as `Calendar Slot Sync · Google
OAuth` identifies the entry. The catalog could bind `calendar-client` to its
UUID and `calendar-oauth.json`. A consumer that reads the Google OAuth JSON
from stdin can receive the entire attachment in one call.

```sh
kee add --scope tech --bind calendar-client --attachment-name calendar-oauth.json
kee read --scope tech --list --details
kee read --scope tech calendar-client -- ./bin/use-calendar-client
```

The example consumer path stands for the calling project's own executable.
For a field, choose the destination explicitly, for example
`kee match --scope tech api-token --entry-uuid "$entry_id" --field "API Token" --env API_TOKEN`.

## Script stories

| Goal | Interface | Contract |
| --- | --- | --- |
| Discover a configured alias and its route | `kee read --scope tech --list --json` | Version 1 metadata with alias, locator, source and channel. No database unlock. Keep scope explicit so listing and execution use the same catalog. |
| Set up an exact alias from an existing UUID | `kee match --scope tech ALIAS --entry-uuid UUID --attachment-name FILE --password-stdin` | The trusted parent supplies the unlock line through a private pipe. Match validates the full selector and the catalog, checks the current database, and records the alias. Omit the pipe flag for local interactive auth. |
| Launch a tool with one or several tokens | `kee read --scope tech NAME [NAME ...] -- COMMAND ...` | Up to eight distinct environment bindings. Kee validates every selection and value before exec. The child sees ordinary inherited settings, mapped variables and the original stdin. With password stdin, it sees the bytes after the unlock line. |
| Load a private key, credential document or binary payload | `kee read --scope tech FILE_ALIAS -- COMMAND ...` | One attachment to the requested command's stdin. Exact bytes and EOF. The child returns its status through Kee. An error stops delivery or returns nonzero. |
| Request a human unlock from a script | Add `--terminal` to `read` | One native Terminal window and one unlock for the entire call. Kee waits up to `--timeout-seconds`. Timeout, cancellation or invalid credentials prevent process launch. |
| Run with a trusted private unlock pipe | Add `--password-stdin` to `read` | The parent provides one line on stdin. Kee rejects an interactive terminal for this flag. No master passes to the consumer. Kee retains no unlock session for subsequent calls. |
| Handle stale or mistaken identity | Check failure status before acting on success. Use a known alias, exact UUID and exact case-sensitive source name. | Invalid selectors, a busy or unavailable destination, changed database versions, missing values or mismatched unlock factors fail the requested operation. UUID bindings survive moving or renaming an entry within the same database. |

The consumer owns its own stdout, stderr and runtime lifetime. Kee writes
metadata receipts where applicable and keeps selected plaintext on the requested
delivery channel. The attachment and field paths share the value limits in the
[delivery contract](read.md).

## Design choices and failure tests

- Capture and review share one screen because the editor already has the
  complete draft. Requiring a review acknowledgement made even title-only input
  slower. Enter retains an explicit Save decision. One unlock authenticates the
  resulting database write.
- The action strip separates commands from typed data. `A`, `F` and `N` are
  shortcuts there. Inside a text field they are ordinary input. Bracketed paste
  keeps multiline input in the editor until the user chooses the next action.
- A single picker shows path and source together. A typed UUID and exact source
  remove the picker. With multiple files in a UUID match, silently picking the
  first deliverable file could route the wrong credential. An explicit row
  shows the file and UUID before confirmation.
- A fresh save already verified the new entry and its capture data. Reusing the
  UUID removes a second unlock. A modified KDBX invalidates the saved digest.
  The catalog lock, source check and atomic catalog replacement protect the
  mapping. KDBX and the catalog are two writes, so a failed second write needs
  the save receipt and exact binding retry.
- A stable alias saves scripts from repeating discovery. An entire delivery
  validates before starting a consumer. Sending secrets to standard output or
  implicitly choosing an unlock method would make an incorrect script invocation
  easier to miss. For interactive use, the display gives the source, channel and
  consumer name before a single unlock.
