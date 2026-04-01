#!/usr/bin/env python3
"""Generate an BlackClaw policy YAML from a Supabase/Postgres schema.

Connects to your Supabase project, reads the public schema, auto-detects
likely PII columns, and outputs a starter policy file.

Usage:
    python generate-policy.py --url $SUPABASE_URL --key $SUPABASE_SERVICE_ROLE_KEY --output policy.yaml
    python generate-policy.py --output policy.yaml  # reads from env vars
"""

import argparse
import os
import re
import sys

import yaml

_supabase_available = True
try:
    from supabase import create_client
except ImportError:
    _supabase_available = False


# Exact column names that are always flagged as PII
PII_EXACT = {
    "ssn",
    "password",
    "password_hash",
    "credit_card",
    "credit_card_number",
    "secret",
    "token",
    "api_key",
}

# Suffix patterns — column names ending with these are flagged
PII_SUFFIXES = ("_secret", "_token", "_hash", "_key", "_password")

# Likely PII — common names that should be denied by default
PII_LIKELY = {
    "email",
    "phone",
    "phone_number",
    "address",
    "ip_address",
    "date_of_birth",
    "dob",
}

# Prefix patterns for PII
PII_PREFIXES = ("social_security",)


def is_pii_column(column_name: str) -> bool:
    """Check if a column name matches known PII patterns."""
    name = column_name.lower()

    if name in PII_EXACT:
        return True

    if name in PII_LIKELY:
        return True

    if any(name.endswith(suffix) for suffix in PII_SUFFIXES):
        return True

    if any(name.startswith(prefix) for prefix in PII_PREFIXES):
        return True

    return False


def fetch_schema(url: str, key: str) -> dict[str, list[dict]]:
    """Fetch table and column information from Supabase.

    Returns a dict mapping table names to lists of column info dicts.
    Each column dict has: name, type, is_nullable, is_identity.
    """
    client = create_client(url, key)

    # Query information_schema via Supabase's REST API
    # We use a raw PostgREST query against the information_schema
    result = client.rpc(
        "get_schema_info",
        {},
    ).execute()

    # If the RPC doesn't exist, fall back to querying a view
    # Most Supabase projects won't have this RPC, so we use an alternative approach
    if not result.data:
        return fetch_schema_via_rest(url, key)

    tables = {}
    for row in result.data:
        table_name = row["table_name"]
        if table_name not in tables:
            tables[table_name] = []
        tables[table_name].append(
            {
                "name": row["column_name"],
                "type": row["data_type"],
            }
        )

    return tables


def fetch_schema_via_rest(url: str, key: str) -> dict[str, list[dict]]:
    """Fetch schema using Supabase's PostgREST endpoint for information_schema.

    Falls back to using the pg_catalog via SQL if needed.
    """
    import urllib.request
    import json

    # Use the Supabase REST API to query pg_catalog
    api_url = f"{url}/rest/v1/rpc/get_public_tables"
    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }

    # Try a simpler approach: use the SQL endpoint if available
    # Otherwise, we'll create a minimal RPC
    try:
        sql_url = f"{url}/rest/v1/"
        req = urllib.request.Request(sql_url, headers=headers)
        # This will fail but tells us the API is reachable
    except Exception:
        pass

    # Use the Supabase Python client to query tables
    client = create_client(url, key)

    # Query the database for table/column info using a raw SQL approach
    # We query each table's columns via the PostgREST schema cache
    try:
        # Supabase exposes table schemas via OpenAPI
        schema_url = f"{url}/rest/v1/"
        req = urllib.request.Request(schema_url, headers=headers)
        req.add_header("Accept", "application/openapi+json")

        with urllib.request.urlopen(req) as response:
            openapi_spec = json.loads(response.read().decode())

        tables = {}
        definitions = openapi_spec.get("definitions", {})

        for table_name, table_def in definitions.items():
            # Skip internal/system tables
            if table_name.startswith("_") or table_name.startswith("pg_"):
                continue

            columns = []
            properties = table_def.get("properties", {})
            for col_name, col_def in properties.items():
                columns.append(
                    {
                        "name": col_name,
                        "type": col_def.get("type", col_def.get("format", "unknown")),
                    }
                )

            if columns:
                tables[table_name] = columns

        return tables

    except Exception as e:
        print(f"Warning: Could not fetch OpenAPI schema: {e}", file=sys.stderr)
        print(
            "Generating a template policy without schema introspection.",
            file=sys.stderr,
        )
        return {}


def generate_policy(tables: dict[str, list[dict]]) -> dict:
    """Generate a policy dict from schema information."""
    policy = {
        "version": "1",
        "global": {
            "deny_operations": ["DROP", "TRUNCATE", "ALTER", "GRANT", "REVOKE"],
            "max_rows": 1000,
            "default_table_policy": "deny",
        },
        "tables": {},
        "audit": {
            "enabled": True,
            "log_path": "./blackclaw-audit.log",
            "log_denied_only": False,
        },
    }

    pii_count = 0

    for table_name, columns in sorted(tables.items()):
        deny_cols = []
        for col in columns:
            if is_pii_column(col["name"]):
                deny_cols.append(col["name"])
                pii_count += 1

        table_policy = {
            "allow": ["SELECT"],
            "deny_columns": deny_cols,
            "row_filter": None,
        }

        policy["tables"][table_name] = table_policy

    return policy, pii_count


def policy_to_yaml(policy: dict) -> str:
    """Convert policy dict to YAML string with clean formatting."""
    return yaml.dump(
        policy,
        default_flow_style=False,
        sort_keys=False,
        allow_unicode=True,
        width=120,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Generate an BlackClaw policy from your Supabase schema.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --url https://xxx.supabase.co --key eyJ... --output policies/default.yaml
  %(prog)s --output policies/default.yaml  # reads URL and key from env vars

Environment variables:
  SUPABASE_URL              Your Supabase project URL
  SUPABASE_SERVICE_ROLE_KEY Your Supabase service role key
        """,
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("SUPABASE_URL"),
        help="Supabase project URL (or set SUPABASE_URL env var)",
    )
    parser.add_argument(
        "--key",
        default=os.environ.get("SUPABASE_SERVICE_ROLE_KEY"),
        help="Supabase service role key (or set SUPABASE_SERVICE_ROLE_KEY env var)",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Output file path (default: stdout)",
    )

    args = parser.parse_args()

    if not _supabase_available:
        print(
            "Error: supabase package not installed. Run: pip install supabase",
            file=sys.stderr,
        )
        sys.exit(1)

    if not args.url or not args.key:
        print(
            "Error: Supabase URL and service role key are required.",
            file=sys.stderr,
        )
        print(
            "Provide via --url/--key flags or SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY env vars.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"Connecting to Supabase at {args.url}...", file=sys.stderr)

    tables = fetch_schema(args.url, args.key)

    if not tables:
        print(
            "No tables found in public schema. Generating a template policy.",
            file=sys.stderr,
        )

    policy, pii_count = generate_policy(tables)
    yaml_output = policy_to_yaml(policy)

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w") as f:
            f.write(yaml_output)
        print(f"\nPolicy written to {args.output}", file=sys.stderr)
    else:
        print(yaml_output)

    print(
        f"\nFound {len(tables)} tables, {pii_count} PII columns auto-detected.",
        file=sys.stderr,
    )
    print("Review the generated policy before using.", file=sys.stderr)


if __name__ == "__main__":
    main()
