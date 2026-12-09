# File Permission Auditor

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-CLI-lightgrey)

Walks a directory and flags world-writable files, exposed private keys and loose sensitive files.

## Features

- Recursively scans any directory
- Flags world-writable files and world-readable sensitive files
- Warns when private keys are readable by group/others (should be 600)
- Flags data files that are marked executable

## How to Run

```bash
python3 file_permission_auditor.py --help
```

```bash
python3 file_permission_auditor.py .
python3 file_permission_auditor.py /home/user/projects
```

## Example Output

```
Scanned 42 files under .
Found 1 issue(s):
  [!] secret.pem - World-readable sensitive file (0o644)
```

## Author

**Shabd Vyas** — Junior AI Engineer
