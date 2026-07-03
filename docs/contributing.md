# Contributing to CS406 MISP Pipeline

Thank you for your interest in contributing. This document outlines the workflow for adding features, fixing bugs, and submitting pull requests.

## Workflow

### 1. Fork and Clone

```bash
git clone https://github.com/jadencao/cs406-misp-pipeline.git
cd cs406-misp-pipeline
```

### 2. Create a Branch

Always work on a feature branch, never directly on `main`:

```bash
git checkout -b feature/your-feature-name
# examples:
# git checkout -b feature/stix-export
# git checkout -b fix/feed-timeout
```

### 3. Make Your Changes

- Follow the existing code style
- Keep scripts focused: one script, one job
- Never commit `.env` or real API keys
- Test locally with Docker before opening a PR

### 4. Commit Your Work

```bash
git add .
git commit -m "feat: add STIX 2.1 export support"
```

Commit message format:
```
feat:     new feature
fix:      bug fix
docs:     documentation only
refactor: code change, no new feature
test:     adding tests
```

### 5. Push and Open a Pull Request

```bash
git push origin feature/your-feature-name
```

Then open a Pull Request on GitHub against the `main` branch. Describe:
- What the change does
- How to test it
- Any dependencies added

## Code Standards

- Python 3.9+ compatible
- Use the `logging` module instead of `print()` for output
- Load all secrets from `.env` via `configs/misp_config.py`
- Add a docstring to every script and function

## Questions

Open a GitHub Issue for any questions or discussion before starting large changes.
