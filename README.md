# Local Agent Task Journal

**A tiny, auditable approval boundary for offline agent-like workflows.** Instead of granting a free-form command runner, preview a deterministic operation, verify its exact digest, and create only a new file under a dedicated workspace. The journal records intent before action and completion after the file is synced. No shell evaluation, external network, desktop controls, background agents or model API exists.

## Requirements

Python 3.10+ on POSIX (Linux/macOS with `fcntl.flock`, directory descriptors and `O_NOFOLLOW`). No dependencies; no API keys. Windows native support is not implemented. Use only a **dedicated workspace controlled by the invoking user**, not a shared untrusted directory.

## Example

```sh
mkdir -p demo-workspace/notes
python3 task_journal.py plan --root demo-workspace --path notes/report.txt --text 'Synthetic example' > demo-plan.json
cat demo-plan.json
# Review operation, relative destination, content and the approval_id. The plan contains the payload.
python3 task_journal.py apply --root demo-workspace --plan demo-plan.json --approve '<paste reviewed approval_id>'
python3 task_journal.py audit --root demo-workspace
python3 -m unittest discover -s tests -v
```

The content is encoded (not encrypted) in the plan JSON. The approval ID is SHA-256 over a canonical plan binding workspace device/inode, relative path, content bytes and hash. The plan step does not create or update a destination. Apply validates the fields, refuses traversal, requires existing parent directories, walks with directory descriptors and no-follow flags, and creates the file exclusively with user-only permissions. Existing files, symlinks, unsupported operations and mismatched workspaces are held. The journal uses a locked, private regular file; each record chains the preceding hash. A completed plan will not replay; any interrupted intent blocks subsequent apply operations. Do not delete the journal to bypass a hold. Inspect the destination and preserve evidence before deciding what to do next.

Exit codes: 0 success, 2 withheld/error (JSON object with reason on stderr), argparse also uses 2 for invalid CLI syntax. Audit reports record count, completed/pending counts and head hash. Audit initializes an empty private journal if none exists.

## Threat model and limitations

This is a small illustrative control plane, **not an OS sandbox, authentication system or production autonomous assistant**. The digest confirms that the same plan was selected, not the human's identity. A user with write rights could rewrite both the journal and its hashes. The workspace and its ancestors must be controlled by the operator; hostile concurrent directory moves, mount changes, kernel compromise and other system-level races are outside this design. Do not use it for secrets: text appears in the plan file/command history, and paths and content hashes appear in the journal. The journal does not contain raw payloads. Files and logs are capped; no destructive recovery, arbitrary edits, deletion, automatic directory creation, subprocesses or network operations. A crash can leave intent only; review manually. POSIX filesystems differ in durability semantics.

## License

MIT. See LICENSE.
