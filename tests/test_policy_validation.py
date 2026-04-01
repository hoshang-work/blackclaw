"""Tests for BlackClaw policy validation and rule evaluation.

Uses sqlglot for SQL parsing and a PolicyEngine reference implementation
that mirrors the enforcement logic described in SKILL.md.
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import Optional, List, Dict, Set

import pytest
import sqlglot
import yaml

# ---------------------------------------------------------------------------
# PolicyEngine — reference implementation
# ---------------------------------------------------------------------------


class PolicyValidationError(Exception):
    """Raised when a policy YAML is structurally invalid."""


class QueryDenied(Exception):
    """Raised when a query is denied by policy."""

    def __init__(self, rule: str, table: str | None, detail: str):
        self.rule = rule
        self.table = table
        self.detail = detail
        super().__init__(f"[{rule}] {detail}")


class QueryResult:
    """Result of policy evaluation."""

    def __init__(self, allowed: bool, query: str, modifications: list[str] | None = None, denial: QueryDenied | None = None):
        self.allowed = allowed
        self.query = query
        self.modifications = modifications or []
        self.denial = denial


class PolicyEngine:
    """Reference implementation of BlackClaw policy evaluation.

    This mirrors the logic in SKILL.md for testing and validation purposes.
    """

    VALID_OPERATIONS = {
        "SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "TRUNCATE",
        "ALTER", "CREATE", "GRANT", "REVOKE", "EXPLAIN",
    }

    # Operations that are ALWAYS denied regardless of policy
    HARD_DENY = {"DROP", "TRUNCATE", "ALTER"}

    def __init__(self, policy: dict):
        self.policy = policy
        self._validate_policy()

    @classmethod
    def from_yaml(cls, path: str) -> "PolicyEngine":
        with open(path) as f:
            policy = yaml.safe_load(f)
        return cls(policy)

    @classmethod
    def from_string(cls, yaml_string: str) -> "PolicyEngine":
        policy = yaml.safe_load(yaml_string)
        return cls(policy)

    def _validate_policy(self):
        """Validate policy structure."""
        if not isinstance(self.policy, dict):
            raise PolicyValidationError("Policy must be a YAML mapping")

        if self.policy.get("version") != "1":
            raise PolicyValidationError("Policy version must be '1'")

        g = self.policy.get("global")
        if not isinstance(g, dict):
            raise PolicyValidationError("Policy must have a 'global' section")

        deny_ops = g.get("deny_operations")
        if not isinstance(deny_ops, list):
            raise PolicyValidationError("global.deny_operations must be a list")

        for op in deny_ops:
            if not isinstance(op, str) or op.upper() != op:
                raise PolicyValidationError(
                    f"global.deny_operations entries must be uppercase strings, got: {op!r}"
                )

        max_rows = g.get("max_rows")
        if max_rows is not None and (not isinstance(max_rows, int) or max_rows <= 0):
            raise PolicyValidationError("global.max_rows must be a positive integer or null")

        default_policy = g.get("default_table_policy")
        if default_policy not in ("deny", "allow"):
            raise PolicyValidationError("global.default_table_policy must be 'deny' or 'allow'")

        tables = self.policy.get("tables", {})
        if not isinstance(tables, dict):
            raise PolicyValidationError("'tables' must be a mapping")

        for table_name, table_cfg in tables.items():
            if not isinstance(table_cfg, dict):
                raise PolicyValidationError(f"Table '{table_name}' config must be a mapping")

            has_allow = "allow" in table_cfg
            has_deny_all = table_cfg.get("deny_all", False)

            if not has_allow and not has_deny_all:
                raise PolicyValidationError(
                    f"Table '{table_name}' must have 'allow' or 'deny_all'"
                )

            deny_cols = table_cfg.get("deny_columns", [])
            if not isinstance(deny_cols, list):
                raise PolicyValidationError(
                    f"Table '{table_name}'.deny_columns must be a list"
                )

    def evaluate(self, sql: str) -> QueryResult:
        """Evaluate a SQL query against the policy.

        Returns a QueryResult indicating whether the query is allowed,
        with any modifications applied.
        """
        # Parse the SQL
        try:
            statements = sqlglot.parse(sql, dialect="postgres")
        except sqlglot.errors.ParseError:
            return QueryResult(
                allowed=False,
                query=sql,
                denial=QueryDenied("parse_error", None, "Query could not be parsed. Denied by default."),
            )

        # Filter out None statements (empty input)
        statements = [s for s in statements if s is not None]

        if not statements:
            return QueryResult(
                allowed=False,
                query=sql,
                denial=QueryDenied("parse_error", None, "Empty query. Denied by default."),
            )

        # Evaluate each statement
        modifications = []
        final_statements = []

        for stmt in statements:
            result = self._evaluate_statement(stmt)
            if not result.allowed:
                return result
            modifications.extend(result.modifications)
            final_statements.append(result.query)

        final_sql = "; ".join(final_statements)
        return QueryResult(allowed=True, query=final_sql, modifications=modifications)

    def _evaluate_statement(self, stmt) -> QueryResult:
        """Evaluate a single parsed SQL statement."""
        op_type = self._get_operation_type(stmt)
        tables = self._extract_tables(stmt)
        columns = self._extract_columns(stmt, tables)
        modifications = []

        sql_text = stmt.sql(dialect="postgres")

        # Hard deny — always blocked
        if op_type in self.HARD_DENY:
            return QueryResult(
                allowed=False,
                query=sql_text,
                denial=QueryDenied(
                    "hard_deny",
                    None,
                    f"Operation {op_type} is permanently denied and cannot be overridden.",
                ),
            )

        # Rule 1: Global deny operations
        global_deny = self.policy["global"].get("deny_operations", [])
        if op_type in global_deny:
            return QueryResult(
                allowed=False,
                query=sql_text,
                denial=QueryDenied(
                    "global_deny_operations",
                    None,
                    f"Operation {op_type} is globally denied by policy.",
                ),
            )

        # Process each table
        for table in tables:
            table_cfg = self.policy.get("tables", {}).get(table)

            # Rule 8: Unknown table fallback (checked first for flow)
            if table_cfg is None:
                default_policy = self.policy["global"].get("default_table_policy", "deny")
                if default_policy == "deny":
                    return QueryResult(
                        allowed=False,
                        query=sql_text,
                        denial=QueryDenied(
                            "unknown_table",
                            table,
                            f"Table {table} is not in the policy. Default policy is deny.",
                        ),
                    )
                continue  # allowed by default policy

            # Rule 2: Table deny_all
            if table_cfg.get("deny_all", False):
                return QueryResult(
                    allowed=False,
                    query=sql_text,
                    denial=QueryDenied(
                        "table_deny_all",
                        table,
                        f"Access to table {table} is denied by policy.",
                    ),
                )

            # Rule 3: Table operation allow list
            allowed_ops = table_cfg.get("allow", [])
            if op_type not in allowed_ops:
                return QueryResult(
                    allowed=False,
                    query=sql_text,
                    denial=QueryDenied(
                        "table_operation_not_allowed",
                        table,
                        f"Operation {op_type} is not allowed on table {table}. Allowed: {allowed_ops}.",
                    ),
                )

            # Rule 4: Column deny list
            deny_cols = set(table_cfg.get("deny_columns", []))
            if deny_cols:
                table_columns = columns.get(table, set())

                # Check for SELECT * (star)
                if "*" in table_columns:
                    return QueryResult(
                        allowed=False,
                        query=sql_text,
                        denial=QueryDenied(
                            "column_denied",
                            table,
                            f"SELECT * on table {table} is denied because the table has restricted columns. List specific columns instead.",
                        ),
                    )

                violated = table_columns & deny_cols
                if violated:
                    col = sorted(violated)[0]
                    return QueryResult(
                        allowed=False,
                        query=sql_text,
                        denial=QueryDenied(
                            "column_denied",
                            table,
                            f"Access to column {col} on table {table} is denied by policy.",
                        ),
                    )

            # Rule 5: Insert column allow list
            if op_type == "INSERT":
                insert_allowed = table_cfg.get("insert_allowed_columns")
                if insert_allowed is not None:
                    table_columns = columns.get(table, set())
                    disallowed = table_columns - set(insert_allowed) - {"*"}
                    if disallowed:
                        col = sorted(disallowed)[0]
                        return QueryResult(
                            allowed=False,
                            query=sql_text,
                            denial=QueryDenied(
                                "insert_column_not_allowed",
                                table,
                                f"Column {col} is not in the allowed insert columns for table {table}.",
                            ),
                        )

        # Rule 6: Row filter enforcement
        modified_stmt = stmt
        for table in tables:
            table_cfg = self.policy.get("tables", {}).get(table)
            if table_cfg is None:
                continue
            row_filter = table_cfg.get("row_filter")
            if row_filter:
                if op_type == "SELECT":
                    # Append row filter — record as modification
                    modifications.append(f"Row filter applied to {table}: {row_filter}")
                elif op_type in ("UPDATE", "DELETE"):
                    # Check that the query already contains the filter text
                    where = stmt.find(sqlglot.exp.Where)
                    if where is None or row_filter.lower() not in where.sql(dialect="postgres").lower():
                        return QueryResult(
                            allowed=False,
                            query=sql_text,
                            denial=QueryDenied(
                                "row_filter_missing",
                                table,
                                f"Queries against table {table} require a row filter. The query does not include the required condition.",
                            ),
                        )

        # Rule 7: Max rows
        if op_type == "SELECT":
            table_max = None
            for table in tables:
                table_cfg = self.policy.get("tables", {}).get(table)
                if table_cfg and "max_rows" in table_cfg:
                    tm = table_cfg["max_rows"]
                    if table_max is None or tm < table_max:
                        table_max = tm

            global_max = self.policy["global"].get("max_rows")
            effective_max = table_max if table_max is not None else global_max

            if effective_max is not None:
                limit_node = stmt.find(sqlglot.exp.Limit)
                if limit_node is None:
                    modifications.append(f"LIMIT {effective_max} added (policy max_rows)")
                else:
                    # Check if existing limit exceeds max
                    try:
                        existing_limit = int(limit_node.expression.this)
                        if existing_limit > effective_max:
                            modifications.append(
                                f"LIMIT reduced from {existing_limit} to {effective_max} (policy max_rows)"
                            )
                    except (ValueError, AttributeError):
                        pass

        return QueryResult(allowed=True, query=sql_text, modifications=modifications)

    def _get_operation_type(self, stmt) -> str:
        """Determine the SQL operation type from a parsed statement."""
        if isinstance(stmt, sqlglot.exp.Select):
            return "SELECT"
        elif isinstance(stmt, sqlglot.exp.Insert):
            return "INSERT"
        elif isinstance(stmt, sqlglot.exp.Update):
            return "UPDATE"
        elif isinstance(stmt, sqlglot.exp.Delete):
            return "DELETE"
        elif isinstance(stmt, sqlglot.exp.Drop):
            return "DROP"
        elif isinstance(stmt, sqlglot.exp.Create):
            return "CREATE"
        elif isinstance(stmt, sqlglot.exp.Alter):
            return "ALTER"
        elif isinstance(stmt, sqlglot.exp.Grant):
            return "GRANT"
        elif isinstance(stmt, sqlglot.exp.TruncateTable):
            return "TRUNCATE"
        else:
            # Check the SQL text for operation type
            sql_upper = stmt.sql(dialect="postgres").strip().upper()
            for op in ["TRUNCATE", "REVOKE", "EXPLAIN", "ALTER"]:
                if sql_upper.startswith(op):
                    return op
            return "UNKNOWN"

    def _extract_tables(self, stmt) -> list[str]:
        """Extract all table names from a parsed statement."""
        tables = set()

        for table in stmt.find_all(sqlglot.exp.Table):
            name = table.name
            if name:
                tables.add(name)

        return sorted(tables)

    def _extract_columns(self, stmt, tables: list[str]) -> dict[str, set[str]]:
        """Extract columns referenced per table.

        Returns a dict mapping table names to sets of column names.
        """
        columns: dict[str, set[str]] = {t: set() for t in tables}

        # Check for SELECT *
        if isinstance(stmt, sqlglot.exp.Select):
            for expr in stmt.expressions:
                if isinstance(expr, sqlglot.exp.Star):
                    for t in tables:
                        columns[t].add("*")
                elif isinstance(expr, sqlglot.exp.Column):
                    col_name = expr.name
                    col_table = expr.table
                    if col_table and col_table in columns:
                        columns[col_table].add(col_name)
                    elif len(tables) == 1:
                        columns[tables[0]].add(col_name)
                    else:
                        # Ambiguous — add to all tables
                        for t in tables:
                            columns[t].add(col_name)

        # Extract columns from all Column expressions (WHERE, SET, etc.)
        for col in stmt.find_all(sqlglot.exp.Column):
            col_name = col.name
            col_table = col.table
            if col_table and col_table in columns:
                columns[col_table].add(col_name)
            elif len(tables) == 1:
                columns[tables[0]].add(col_name)

        # For INSERT, extract column names from the schema/column list
        if isinstance(stmt, sqlglot.exp.Insert):
            schema = stmt.find(sqlglot.exp.Schema)
            if schema:
                for expr in schema.expressions:
                    if isinstance(expr, sqlglot.exp.Column):
                        col_name = expr.name
                    elif hasattr(expr, "name"):
                        col_name = expr.name
                    else:
                        continue
                    target_table = tables[0] if tables else None
                    if target_table and target_table in columns:
                        columns[target_table].add(col_name)

        return columns


# ---------------------------------------------------------------------------
# Policy YAML parsing and validation tests
# ---------------------------------------------------------------------------


class TestPolicyParsing:
    """Test that valid policy files parse correctly."""

    def test_default_policy_loads(self):
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "policies", "default.yaml"
        )
        engine = PolicyEngine.from_yaml(policy_path)
        assert engine.policy["version"] == "1"

    def test_readonly_policy_loads(self):
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "policies", "readonly.yaml"
        )
        engine = PolicyEngine.from_yaml(policy_path)
        assert engine.policy["version"] == "1"

    def test_analytics_policy_loads(self):
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "policies", "analytics.yaml"
        )
        engine = PolicyEngine.from_yaml(policy_path)
        assert engine.policy["version"] == "1"

    def test_strict_policy_loads(self):
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "policies", "strict.yaml"
        )
        engine = PolicyEngine.from_yaml(policy_path)
        assert engine.policy["version"] == "1"

    def test_all_policy_fields_accessible(self):
        policy_path = os.path.join(
            os.path.dirname(__file__), "..", "policies", "default.yaml"
        )
        engine = PolicyEngine.from_yaml(policy_path)
        assert "DROP" in engine.policy["global"]["deny_operations"]
        assert engine.policy["global"]["max_rows"] == 1000
        assert engine.policy["global"]["default_table_policy"] == "deny"
        assert "users" in engine.policy["tables"]
        assert engine.policy["tables"]["payments"]["deny_all"] is True


class TestPolicyValidation:
    """Test that invalid policies raise clear errors."""

    def test_missing_version(self):
        with pytest.raises(PolicyValidationError, match="version"):
            PolicyEngine.from_string("global:\n  deny_operations: []\n  max_rows: 100\n  default_table_policy: deny\n")

    def test_wrong_version(self):
        with pytest.raises(PolicyValidationError, match="version"):
            PolicyEngine.from_string("version: '2'\nglobal:\n  deny_operations: []\n  max_rows: 100\n  default_table_policy: deny\n")

    def test_invalid_operation_names(self):
        with pytest.raises(PolicyValidationError, match="uppercase"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: [drop]\n  max_rows: 100\n  default_table_policy: deny\n"
            )

    def test_bad_max_rows_zero(self):
        with pytest.raises(PolicyValidationError, match="max_rows"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: []\n  max_rows: 0\n  default_table_policy: deny\n"
            )

    def test_bad_max_rows_negative(self):
        with pytest.raises(PolicyValidationError, match="max_rows"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: []\n  max_rows: -5\n  default_table_policy: deny\n"
            )

    def test_bad_default_table_policy(self):
        with pytest.raises(PolicyValidationError, match="default_table_policy"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: []\n  max_rows: 100\n  default_table_policy: maybe\n"
            )

    def test_table_missing_allow_and_deny_all(self):
        with pytest.raises(PolicyValidationError, match="must have 'allow' or 'deny_all'"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: []\n  max_rows: 100\n  default_table_policy: deny\ntables:\n  users:\n    deny_columns: [password]\n"
            )

    def test_deny_columns_not_list(self):
        with pytest.raises(PolicyValidationError, match="deny_columns must be a list"):
            PolicyEngine.from_string(
                "version: '1'\nglobal:\n  deny_operations: []\n  max_rows: 100\n  default_table_policy: deny\ntables:\n  users:\n    allow: [SELECT]\n    deny_columns: password\n"
            )


# ---------------------------------------------------------------------------
# Shared test policy
# ---------------------------------------------------------------------------

TEST_POLICY = """
version: "1"

global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE]
  max_rows: 1000
  default_table_policy: deny

tables:
  users:
    allow: [SELECT]
    deny_columns: [password_hash, ssn, credit_card_number]
    row_filter: "deleted_at IS NULL"
    max_rows: 100

  orders:
    allow: [SELECT, INSERT]
    deny_columns: []
    row_filter: null
    insert_allowed_columns: [user_id, product_id, quantity, status]

  payments:
    deny_all: true

  products:
    allow: [SELECT]
    deny_columns: [cost_price, supplier_id]
    row_filter: null

  analytics_events:
    allow: [SELECT, INSERT]
    deny_columns: [ip_address, user_agent]
    row_filter: null
"""

ALLOW_UNKNOWN_POLICY = """
version: "1"

global:
  deny_operations: [DROP, TRUNCATE, ALTER, GRANT, REVOKE]
  max_rows: 1000
  default_table_policy: allow

tables:
  payments:
    deny_all: true
"""


@pytest.fixture
def engine():
    return PolicyEngine.from_string(TEST_POLICY)


@pytest.fixture
def engine_allow_unknown():
    return PolicyEngine.from_string(ALLOW_UNKNOWN_POLICY)


# ---------------------------------------------------------------------------
# Rule evaluation tests
# ---------------------------------------------------------------------------


class TestRuleEvaluation:
    """Test that queries are correctly allowed or denied."""

    # --- SELECT on allowed table ---
    def test_select_allowed_table(self, engine):
        result = engine.evaluate("SELECT name, email FROM users")
        assert result.allowed

    # --- SELECT on denied table ---
    def test_select_denied_table(self, engine):
        result = engine.evaluate("SELECT * FROM payments")
        assert not result.allowed
        assert result.denial.rule == "table_deny_all"

    # --- SELECT with denied column ---
    def test_select_denied_column(self, engine):
        result = engine.evaluate("SELECT name, password_hash FROM users")
        assert not result.allowed
        assert result.denial.rule == "column_denied"
        assert "password_hash" in result.denial.detail

    # --- SELECT * with deny_columns ---
    def test_select_star_with_deny_columns(self, engine):
        result = engine.evaluate("SELECT * FROM users")
        assert not result.allowed
        assert result.denial.rule == "column_denied"
        assert "SELECT *" in result.denial.detail or "restricted" in result.denial.detail

    # --- SELECT with row_filter ---
    def test_select_with_row_filter(self, engine):
        result = engine.evaluate("SELECT name FROM users")
        assert result.allowed
        assert any("Row filter" in m or "row filter" in m.lower() for m in result.modifications)

    # --- INSERT on table that only allows SELECT ---
    def test_insert_on_select_only_table(self, engine):
        result = engine.evaluate("INSERT INTO users (name) VALUES ('test')")
        assert not result.allowed
        assert result.denial.rule == "table_operation_not_allowed"

    # --- INSERT with allowed columns ---
    def test_insert_allowed_columns(self, engine):
        result = engine.evaluate(
            "INSERT INTO orders (user_id, product_id, quantity, status) VALUES (1, 2, 3, 'pending')"
        )
        assert result.allowed

    # --- INSERT with disallowed columns ---
    def test_insert_disallowed_columns(self, engine):
        result = engine.evaluate(
            "INSERT INTO orders (user_id, product_id, quantity, total_price) VALUES (1, 2, 3, 99.99)"
        )
        assert not result.allowed
        assert result.denial.rule == "insert_column_not_allowed"
        assert "total_price" in result.denial.detail

    # --- DROP anything ---
    def test_drop_denied(self, engine):
        result = engine.evaluate("DROP TABLE orders")
        assert not result.allowed
        assert result.denial.rule == "hard_deny"

    # --- Unknown table with default_table_policy=deny ---
    def test_unknown_table_deny(self, engine):
        result = engine.evaluate("SELECT * FROM secret_table")
        assert not result.allowed
        assert result.denial.rule == "unknown_table"

    # --- Unknown table with default_table_policy=allow ---
    def test_unknown_table_allow(self, engine_allow_unknown):
        result = engine_allow_unknown.evaluate("SELECT * FROM some_new_table")
        assert result.allowed

    # --- SELECT without LIMIT when max_rows set ---
    def test_select_adds_limit_modification(self, engine):
        result = engine.evaluate("SELECT name FROM users")
        assert result.allowed
        assert any("LIMIT" in m for m in result.modifications)

    # --- Subquery accessing denied table ---
    def test_subquery_denied_table(self, engine):
        result = engine.evaluate(
            "SELECT name FROM users WHERE id IN (SELECT user_id FROM payments)"
        )
        assert not result.allowed
        assert result.denial.table == "payments"

    # --- JOIN with denied column ---
    def test_join_denied_column(self, engine):
        result = engine.evaluate(
            "SELECT users.name, products.cost_price FROM users JOIN products ON users.id = products.user_id"
        )
        assert not result.allowed
        assert result.denial.rule == "column_denied"
        assert "cost_price" in result.denial.detail

    # --- Global deny: TRUNCATE ---
    def test_truncate_denied(self, engine):
        result = engine.evaluate("TRUNCATE TABLE orders")
        assert not result.allowed

    # --- Multiple operations: denied table in deny_all ---
    def test_delete_on_allowed_table_but_not_in_allow_list(self, engine):
        result = engine.evaluate("DELETE FROM users WHERE id = 1")
        assert not result.allowed
        assert result.denial.rule == "table_operation_not_allowed"

    # --- INSERT into analytics_events (allowed) ---
    def test_insert_analytics_allowed(self, engine):
        result = engine.evaluate(
            "INSERT INTO analytics_events (event_name, created_at) VALUES ('click', now())"
        )
        assert result.allowed

    # --- SELECT denied column from analytics_events ---
    def test_select_denied_column_analytics(self, engine):
        result = engine.evaluate("SELECT ip_address FROM analytics_events")
        assert not result.allowed
        assert result.denial.rule == "column_denied"

    # --- SELECT allowed columns from products ---
    def test_select_allowed_columns_products(self, engine):
        result = engine.evaluate("SELECT name, price FROM products")
        assert result.allowed

    # --- SELECT denied column from products ---
    def test_select_denied_column_products(self, engine):
        result = engine.evaluate("SELECT name, supplier_id FROM products")
        assert not result.allowed
        assert "supplier_id" in result.denial.detail


class TestEdgeCases:
    """Edge cases and additional scenarios."""

    def test_empty_query(self, engine):
        result = engine.evaluate("")
        assert not result.allowed

    def test_select_from_allowed_table_no_deny_columns(self, engine):
        """Orders has empty deny_columns — SELECT * should work."""
        result = engine.evaluate("SELECT * FROM orders")
        assert result.allowed

    def test_cte_with_denied_table(self, engine):
        """CTE referencing a denied table should be caught."""
        result = engine.evaluate(
            "WITH pay AS (SELECT * FROM payments) SELECT * FROM pay"
        )
        assert not result.allowed

    def test_multiple_tables_one_denied(self, engine):
        """If any table in the query is denied, the whole query fails."""
        result = engine.evaluate(
            "SELECT u.name FROM users u JOIN payments p ON u.id = p.user_id"
        )
        assert not result.allowed
        assert result.denial.table == "payments"
