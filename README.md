# envguard

Scan your git history and working directory for accidentally committed secrets in `.env` files.

## Usage

```bash
# Scan working directory (default)
python envguard.py

# Scan git commit history
python envguard.py --history

# Scan everything
python envguard.py --all --verbose

# Scan specific path
python envguard.py --path /path/to/repo
```

## What it detects

- Passwords, tokens, API keys, secrets in .env files
- OpenAI keys (`sk-...`)
- GitHub tokens (`ghp_...`)
- Notion keys (`ntn_...`)
- AWS access keys (`AKIA...`)
- Private keys (RSA/EC/DSA)
- JWTs
- SaaS keys (Stripe, Twilio, SendGrid, etc.)

## What it ignores

- `.env.example`, `.env.sample`, `.env.template`
- Placeholder values: `changeme`, `your_key`, `<your_key>`, `${ENV_VAR}`, etc.
- Comment lines
- Empty or short values

## Exit code

- `0` — no secrets found
- `1` — secrets detected

Use in CI:
```yaml
- run: python envguard.py --all
```

## Remediation

If secrets are found in git history:
1. **Rotate exposed credentials immediately**
2. Remove from history: `git filter-repo --path .env --invert-paths`
3. Add `.env` to `.gitignore`
4. Use a secrets manager or CI/CD environment variables
