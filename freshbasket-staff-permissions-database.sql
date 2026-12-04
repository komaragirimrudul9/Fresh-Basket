-- FreshBasket: Module 1 database (Staff, Branches, Roles and Permissions)
-- Target: PostgreSQL 14+. Matches the Admin: Staff and Permissions demo page.

BEGIN;

-- 1. Branches
CREATE TABLE branches (
  id          SERIAL PRIMARY KEY,
  name        TEXT NOT NULL,
  code        TEXT NOT NULL UNIQUE,
  gstin       CHAR(15),
  address     TEXT,
  is_active   BOOLEAN NOT NULL DEFAULT TRUE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Modules and actions (fixed lists)
CREATE TABLE modules (
  id    SERIAL PRIMARY KEY,
  name  TEXT NOT NULL UNIQUE
);
CREATE TABLE actions (
  id    SERIAL PRIMARY KEY,
  name  TEXT NOT NULL UNIQUE
);

-- 3. Permission = module + action. "is_locked" cells can never be granted to anyone.
CREATE TABLE permissions (
  id         SERIAL PRIMARY KEY,
  module_id  INT NOT NULL REFERENCES modules(id),
  action_id  INT NOT NULL REFERENCES actions(id),
  is_locked  BOOLEAN NOT NULL DEFAULT FALSE,
  UNIQUE (module_id, action_id)
);

-- 4. Roles (custom, named by the admin)
CREATE TABLE roles (
  id                SERIAL PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  can_see_cost      BOOLEAN NOT NULL DEFAULT FALSE,
  can_see_profit    BOOLEAN NOT NULL DEFAULT FALSE,
  can_approve_release BOOLEAN NOT NULL DEFAULT FALSE,   -- wallet release approval
  approval_limit    NUMERIC(12,2) NOT NULL DEFAULT 0,   -- 0 means no limit
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE role_permissions (
  role_id        INT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id  INT NOT NULL REFERENCES permissions(id),
  PRIMARY KEY (role_id, permission_id)
);

-- 5. Employees (staff only. Affiliates and customers are never created here.)
CREATE TABLE employees (
  id                    SERIAL PRIMARY KEY,
  full_name             TEXT NOT NULL,
  contact               TEXT NOT NULL UNIQUE,            -- email or mobile
  department            TEXT,
  branch_id             INT NOT NULL REFERENCES branches(id),
  role_id               INT NOT NULL REFERENCES roles(id),
  data_scope            TEXT NOT NULL DEFAULT 'own_branch'
                        CHECK (data_scope IN ('all_branches','own_branch','own_records')),
  password_hash         TEXT NOT NULL,
  must_change_password  BOOLEAN NOT NULL DEFAULT TRUE,
  totp_secret           TEXT,                            -- two-step verification
  allowed_ips           TEXT[],                          -- optional restriction
  work_hours_from       TIME,
  work_hours_to         TIME,
  failed_attempts       INT NOT NULL DEFAULT 0,
  locked_until          TIMESTAMPTZ,
  is_active             BOOLEAN NOT NULL DEFAULT TRUE,
  session_version       INT NOT NULL DEFAULT 1,          -- bump to force logout
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 6. Personal overrides. A deny always wins over an allow.
CREATE TABLE employee_permission_overrides (
  id             SERIAL PRIMARY KEY,
  employee_id    INT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  permission_id  INT NOT NULL REFERENCES permissions(id),
  effect         TEXT NOT NULL CHECK (effect IN ('allow','deny')),
  created_by     INT REFERENCES employees(id),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (employee_id, permission_id)
);

-- 7. Login history
CREATE TABLE login_log (
  id           BIGSERIAL PRIMARY KEY,
  employee_id  INT REFERENCES employees(id),
  contact      TEXT,
  success      BOOLEAN NOT NULL,
  ip_address   INET,
  at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. Audit log. Append-only: no update, no delete.
CREATE TABLE permission_audit_log (
  id           BIGSERIAL PRIMARY KEY,
  actor_id     INT REFERENCES employees(id),
  action       TEXT NOT NULL,
  entity       TEXT NOT NULL,
  entity_id    INT,
  before_value JSONB,
  after_value  JSONB,
  at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- Hard rules enforced in the database ----------

-- Audit log cannot be changed or deleted by anyone.
CREATE FUNCTION block_change() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'This table is append-only';
END; $$ LANGUAGE plpgsql;

CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON permission_audit_log
  FOR EACH ROW EXECUTE FUNCTION block_change();
CREATE TRIGGER login_no_update BEFORE UPDATE OR DELETE ON login_log
  FOR EACH ROW EXECUTE FUNCTION block_change();

-- Locked permissions can never be given to a role or to an employee.
CREATE FUNCTION reject_locked() RETURNS trigger AS $$
BEGIN
  IF (SELECT is_locked FROM permissions WHERE id = NEW.permission_id) THEN
    IF TG_TABLE_NAME = 'role_permissions'
       OR (TG_TABLE_NAME = 'employee_permission_overrides' AND NEW.effect = 'allow') THEN
      RAISE EXCEPTION 'This permission is locked for everyone';
    END IF;
  END IF;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;

CREATE TRIGGER rp_locked  BEFORE INSERT OR UPDATE ON role_permissions
  FOR EACH ROW EXECUTE FUNCTION reject_locked();
CREATE TRIGGER ovr_locked BEFORE INSERT OR UPDATE ON employee_permission_overrides
  FOR EACH ROW EXECUTE FUNCTION reject_locked();

-- ---------- Effective permission check (deny wins) ----------
CREATE FUNCTION can_do(emp INT, mod TEXT, act TEXT) RETURNS BOOLEAN AS $$
  WITH p AS (
    SELECT p.id, p.is_locked FROM permissions p
    JOIN modules m ON m.id = p.module_id
    JOIN actions a ON a.id = p.action_id
    WHERE m.name = mod AND a.name = act
  )
  SELECT CASE
    WHEN NOT EXISTS (SELECT 1 FROM p) THEN FALSE
    WHEN (SELECT is_locked FROM p) THEN FALSE
    WHEN EXISTS (SELECT 1 FROM employee_permission_overrides o, p
                 WHERE o.employee_id = emp AND o.permission_id = p.id AND o.effect = 'deny') THEN FALSE
    WHEN EXISTS (SELECT 1 FROM employee_permission_overrides o, p
                 WHERE o.employee_id = emp AND o.permission_id = p.id AND o.effect = 'allow') THEN TRUE
    ELSE EXISTS (SELECT 1 FROM employees e
                 JOIN role_permissions rp ON rp.role_id = e.role_id, p
                 WHERE e.id = emp AND e.is_active AND rp.permission_id = p.id)
  END;
$$ LANGUAGE sql STABLE;

-- ---------- Seed data ----------
INSERT INTO modules(name) VALUES
 ('Orders'),('Counter Sales'),('Catalog'),('Inventory'),('Purchases'),('Delivery'),
 ('Wallet'),('Commission Rules'),('Affiliates'),('Customers'),('Staff'),('Reports'),('Settings');

INSERT INTO actions(name) VALUES ('View'),('Create'),('Edit'),('Delete'),('Approve'),('Export'),('Print');

INSERT INTO permissions(module_id, action_id)
SELECT m.id, a.id FROM modules m CROSS JOIN actions a;

-- Locked for everyone: no affiliate creation, no wallet edits, no deleting stock or purchase records
UPDATE permissions SET is_locked = TRUE WHERE (module_id, action_id) IN (
  SELECT m.id, a.id FROM modules m, actions a WHERE
    (m.name = 'Affiliates' AND a.name IN ('Create','Edit','Delete','Approve')) OR
    (m.name = 'Wallet'     AND a.name IN ('Edit','Delete')) OR
    (m.name = 'Inventory'  AND a.name = 'Delete') OR
    (m.name = 'Purchases'  AND a.name = 'Delete'));

INSERT INTO branches(name, code, gstin, address) VALUES
 ('Main Store','MS01','27ABCDE1234F1Z5','Market Road'),
 ('Branch 2','BR02','27ABCDE1234F1Z5','Station Road');

INSERT INTO roles(name, can_see_cost, can_see_profit) VALUES
 ('Cashier', FALSE, FALSE), ('Accountant', TRUE, TRUE), ('Dispatch Manager', FALSE, FALSE);

-- Cashier
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 JOIN modules m ON m.id = p.module_id JOIN actions a ON a.id = p.action_id
 WHERE r.name = 'Cashier' AND ((m.name='Counter Sales' AND a.name IN ('View','Create','Print'))
    OR (m.name='Customers' AND a.name='View'));
-- Accountant
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 JOIN modules m ON m.id = p.module_id JOIN actions a ON a.id = p.action_id
 WHERE r.name = 'Accountant' AND ((m.name='Reports' AND a.name IN ('View','Export','Print'))
    OR (m.name='Purchases' AND a.name IN ('View','Export')) OR (m.name='Wallet' AND a.name='View'));
-- Dispatch Manager
INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p
 JOIN modules m ON m.id = p.module_id JOIN actions a ON a.id = p.action_id
 WHERE r.name = 'Dispatch Manager' AND ((m.name='Orders' AND a.name IN ('View','Edit'))
    OR (m.name='Delivery' AND a.name IN ('View','Create','Edit','Approve')));

-- Demo employees. Replace the password hashes before real use.
INSERT INTO employees(full_name, contact, department, branch_id, role_id, data_scope, password_hash)
SELECT 'Asha Rao','asha@freshbasket.example','Billing', b.id, r.id, 'own_branch','CHANGE_ME'
  FROM branches b, roles r WHERE b.code='MS01' AND r.name='Cashier';
INSERT INTO employees(full_name, contact, department, branch_id, role_id, data_scope, password_hash)
SELECT 'Imran Khan','imran@freshbasket.example','Finance', b.id, r.id, 'all_branches','CHANGE_ME'
  FROM branches b, roles r WHERE b.code='MS01' AND r.name='Accountant';

COMMIT;

-- Example check:  SELECT can_do(1, 'Counter Sales', 'Create');   -- true for the cashier
-- Example check:  SELECT can_do(1, 'Affiliates', 'Create');      -- false for everyone
