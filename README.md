# BlackClaw

Stop your AI agent from destroying your Supabase database.

## The problem

You're building an agent with OpenClaw that queries your Supabase database. One wrong query and it drops a table, leaks PII, or runs a full table scan that costs you money.

## What BlackClaw does

It's an OpenClaw skill that enforces query policies before execution. You define rules in a YAML file — which tables, which columns, which operations. The agent checks every query against those rules and refuses anything that violates them.

## Quick start

```bash
# Install the skill
cd your-openclaw-workspace
git clone https://github.com/anthropics/blackclaw.git skills/blackclaw

# Generate a policy from your Supabase schema
pip install supabase pyyaml sqlglot
python skills/blackclaw/scripts/generate-policy.py \
  --url $SUPABASE_URL \
  --key $SUPABASE_SERVICE_ROLE_KEY \
  --output skills/blackclaw/policies/default.yaml

# Review and edit the policy
cat skills/blackclaw/policies/default.yaml

# Restart OpenClaw — blackclaw is now active
```

## Policy file

Policies are YAML files that define what your agent can and can't do. Here's the default:

```yaml
version: "1"

global:
  # These SQL operations are blocked everywhere
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE]
  # Max rows returned per SELECT query
  max_rows: 1000
  # Tables not listed below are denied by default
  default_table_policy: deny

tables:
  users:
    allow: [SELECT]                                     # read-only
    deny_columns: [password_hash, ssn, credit_card_number]  # PII hidden
    row_filter: "deleted_at IS NULL"                    # soft-delete filter
    max_rows: 100                                       # tighter limit

  orders:
    allow: [SELECT, INSERT]                             # read + create
    insert_allowed_columns: [user_id, product_id, quantity, status]

  payments:
    deny_all: true                                      # no access

  products:
    allow: [SELECT]
    deny_columns: [cost_price, supplier_id]             # internal data hidden

audit:
  enabled: true
  log_path: ./blackclaw-audit.log
```

Four example policies are included: `default.yaml`, `readonly.yaml`, `analytics.yaml`, and `strict.yaml`. Start with one and customize.

## How it works

When your agent tries to run a SQL query, the blackclaw skill intercepts it. It parses the query to identify tables, columns, and operations. It checks each against your policy file in priority order: global denies, table-level blocks, column restrictions, row filters, and row limits. If anything violates a rule, it blocks the query and tells the agent why. No infrastructure, no proxy, no extra services.

## What it catches

| Query | Result |
|-------|--------|
| `SELECT * FROM users` | Blocked — table has restricted columns, list them explicitly |
| `DROP TABLE orders` | Blocked — DROP is permanently denied |
| `DELETE FROM users WHERE 1=1` | Blocked — DELETE not in allow list |
| `SELECT password_hash FROM users` | Blocked — password_hash is in deny_columns |
| `INSERT INTO orders (user_id, total) VALUES (1, 99)` | Blocked — total not in insert_allowed_columns |
| `SELECT name FROM users` | Allowed — row_filter auto-appended, LIMIT 100 added |

## Generating policies from your schema

The `generate-policy.py` script connects to your Supabase project and creates a starter policy:

```bash
python scripts/generate-policy.py \
  --url https://xxx.supabase.co \
  --key eyJ... \
  --output policies/my-policy.yaml
```

It reads your `public` schema and auto-detects PII columns by name pattern (password, ssn, email, phone, etc.). All tables default to SELECT-only. Review the output before using — it's a starting point, not a finished policy.

## Running tests

```bash
pip install pytest sqlglot pyyaml
cd blackclaw
python -m pytest tests/ -v
```

## Limitations

- **Enforcement is LLM-based, not deterministic.** A sufficiently adversarial prompt could bypass it. This is a guardrail, not a firewall.
- **Complex SQL with dynamic table names or heavy nesting may not parse correctly.** Default behavior is to deny unparseable queries.
- **Only supports Postgres/Supabase SQL dialect currently.**
- **The policy file is read by the agent at query time.** Very large policy files increase token usage.

## Roadmap

- Hard enforcement mode (proxy-based, not LLM-based)
- MySQL/Snowflake support
- ClawHub publication
- Policy inheritance (base policy + per-agent overrides)
- Supabase RLS integration (read existing RLS policies into blackclaw format)

## License

MIT

## Contributing

PRs welcome. If you find a query that bypasses a policy rule, open an issue with the query and expected behavior.
