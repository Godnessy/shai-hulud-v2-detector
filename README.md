# Secure Sha1-Hulud Package Scanner

A clean, secure scanner for detecting npm packages compromised in the Sha1-Hulud 2.0 supply chain attack.

## What This Is

This scanner checks your npm projects against a local CSV list of known compromised packages. It's designed to be:
- **Secure**: No network calls, no shell commands, no remote data sources
- **Simple**: Single file, zero dependencies
- **Fast**: Only parses what's needed

## How It Works

1. Recursively scans directory for npm projects with lock files
2. Reads the local CSV file (auto-detects any `.csv` file in the scanner directory, to get the CSV file download it from the bottom of this page:
https://www.koi.ai/incident/live-updates-sha1-hulud-the-second-coming-hundred-npm-packages-compromised)
3. Parses lock files (package-lock.json, yarn.lock, or pnpm-lock.yaml)
4. Compares installed packages against the compromised list
5. Reports exact matches and warns about different versions of compromised packages

## Usage

```bash
node secure-scan.js .

node secure-scan.js /path/to/project

node secure-scan.js --help
```

## What To Expect

### Clean Project
```
Sha1-Hulud Package Scanner
==========================

Root: /path/to/my-project
Projects scanned: 1
CSV entries: 1054
Total packages: 234

Status: CLEAN

Matches: 0
```

### Infected Project
```
Sha1-Hulud Package Scanner
==========================

Root: /path/to/my-project
Projects scanned: 1
CSV entries: 1054
Total packages: 234

Status: INFECTED

Matches: 2
  • /path/to/my-project: @package/name@1.0.0
  • /path/to/my-project: another-package@2.3.4

⚠️  INFECTED PACKAGES FOUND

Recommended actions:
  1. Remove or update infected packages
  2. Rotate credentials (npm, GitHub, cloud)
  3. Review recent commits and workflows
```

## Exit Codes

- `0` - Clean (no matches found)
- `1` - Infected (matches found)
- `2` - Error (missing files, invalid path, etc.)

## Requirements

- Node.js 14+
- An npm project with a package and lock file

## Security Features

This scanner was built to avoid the vulnerabilities found in other scanners:

✅ Local CSV file (not downloaded from remote sources)  
✅ Pure JavaScript parsing (no shell command execution)  
✅ No external dependencies  
✅ No network calls  
✅ No code execution risks

## Data Source

Place a CSV file with compromised package data in the scanner directory. The scanner auto-detects any `.csv` file. Keep this file updated from trusted sources.

NOTE!: The csv file existing in the project was downloaded Dec 1 2025, I highly recommend getting a more recent one from the website mentioned uptop.

Example data ():
02-echo,0.0.7
@accordproject/concerto-analysis,3.24.1
@accordproject/concerto-linter,3.24.1



## Made by Shlomi Levy
