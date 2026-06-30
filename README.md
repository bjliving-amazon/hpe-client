# HPE Client Repository

Shared code and tooling for the HPE engagement. This repo is used to exchange scripts, automation, and documentation between AWS ProServe and the HPE team.

## Contents

### org_migration/

Python tool for transferring AWS accounts between organizations using the direct transfer capability. Handles bulk migrations with dry-run validation, state tracking, and resume on failure.

See [org_migration/README.md](org_migration/README.md) for setup and usage.

## Getting Started

```bash
git clone git@github.com:bjliving-amazon/hpe-client.git
cd hpe-client
```

## Setup

```bash
cd org_migration
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Edit config.yaml with actual account IDs and profiles
```
