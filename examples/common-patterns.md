# Common Policy Patterns

Reusable patterns for BlackClaw policies. Copy what you need.

## Read-only analytics agent

The agent can only read from analytics tables. No access to user-facing data.

```yaml
global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE, INSERT, UPDATE, DELETE, CREATE]
  max_rows: 5000
  default_table_policy: deny

tables:
  analytics_events:
    allow: [SELECT]
    deny_columns: [ip_address, user_agent]
  page_views:
    allow: [SELECT]
    deny_columns: [ip_address]
  conversions:
    allow: [SELECT]
    deny_columns: []
```

## Customer support agent

Can read user profiles (minus PII), read orders, and update order status.

```yaml
global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE, DELETE, CREATE]
  max_rows: 100
  default_table_policy: deny

tables:
  users:
    allow: [SELECT]
    deny_columns: [password_hash, ssn, credit_card_number]
    row_filter: "deleted_at IS NULL"
  orders:
    allow: [SELECT, UPDATE]
    deny_columns: []
    row_filter: null
  products:
    allow: [SELECT]
    deny_columns: [cost_price, supplier_id]
```

## Data entry agent

Can insert into specific tables with strict column controls. Cannot read sensitive data.

```yaml
global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE, DELETE, UPDATE]
  max_rows: 50
  default_table_policy: deny

tables:
  leads:
    allow: [SELECT, INSERT]
    deny_columns: []
    insert_allowed_columns: [name, email, source, created_at]
  feedback:
    allow: [INSERT]
    deny_columns: []
    insert_allowed_columns: [user_id, rating, comment, created_at]
```

## Multi-tenant isolation

Use row filters to restrict access to a single tenant.

```yaml
tables:
  orders:
    allow: [SELECT]
    deny_columns: []
    row_filter: "tenant_id = 'acme-corp'"
  invoices:
    allow: [SELECT]
    deny_columns: [internal_notes]
    row_filter: "tenant_id = 'acme-corp'"
```

## PII lockdown

When compliance requires strict PII controls. Everything denied by default, only whitelisted fields accessible.

```yaml
global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE, CREATE, UPDATE, DELETE, INSERT]
  max_rows: 50
  default_table_policy: deny

tables:
  users:
    allow: [SELECT]
    deny_columns: [email, phone, address, ssn, date_of_birth, ip_address, password_hash]
    row_filter: "active = true"
    max_rows: 25
```

The agent can only see non-PII fields like `id`, `username`, `created_at`, `role`.

## Audit everything

Log all queries, not just denied ones. Useful during initial deployment to understand what the agent actually does.

```yaml
audit:
  enabled: true
  log_path: ./blackclaw-audit.log
  log_denied_only: false
```

Review the log:
```bash
# See all denied queries
cat blackclaw-audit.log | python -m json.tool | grep -A5 '"result": "denied"'

# Count queries per table
cat blackclaw-audit.log | python -c "
import json, sys, collections
tables = collections.Counter()
for line in sys.stdin:
    entry = json.loads(line)
    for t in entry.get('tables', []):
        tables[t] += 1
for t, c in tables.most_common():
    print(f'{c:>5} {t}')
"
```
