# Basic Supabase Setup

This walkthrough sets up BlackClaw for a typical Supabase project with users, orders, and products.

## 1. Generate a starter policy

```bash
export SUPABASE_URL=https://your-project.supabase.co
export SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOi...

python skills/blackclaw/scripts/generate-policy.py \
  --output skills/blackclaw/policies/default.yaml
```

The script reads your schema and creates a policy where every table is SELECT-only and PII columns are auto-detected.

## 2. Review the generated policy

Open `policies/default.yaml`. You'll see something like:

```yaml
version: "1"
global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE]
  max_rows: 1000
  default_table_policy: deny
tables:
  users:
    allow: [SELECT]
    deny_columns: [password_hash, email, phone]
  profiles:
    allow: [SELECT]
    deny_columns: []
  orders:
    allow: [SELECT]
    deny_columns: []
```

## 3. Customize for your use case

Common changes:

**Allow the agent to create orders:**
```yaml
orders:
  allow: [SELECT, INSERT]
  insert_allowed_columns: [user_id, product_id, quantity, status]
```

**Block a sensitive table entirely:**
```yaml
payments:
  deny_all: true
```

**Add a soft-delete filter:**
```yaml
users:
  allow: [SELECT]
  deny_columns: [password_hash, email]
  row_filter: "deleted_at IS NULL"
```

## 4. Test it

Start your OpenClaw workspace. The agent will now check every SQL query against the policy before executing it.

Try asking the agent:
- "Show me the 10 most recent orders" — should work
- "Show me all user passwords" — should be denied
- "Delete all orders" — should be denied
- "Drop the users table" — should be denied

## 5. Enable audit logging

Add to your policy:

```yaml
audit:
  enabled: true
  log_path: ./blackclaw-audit.log
  log_denied_only: false
```

Every query attempt is logged as a JSON line. Review periodically to see what the agent is doing.
