import { describe, expect, it } from "vitest";
import { adminCondition, roleSignal } from "./roles.js";

const hints = (tables: string[], rpcs: string[] = []) => ({ tables, buckets: [], rpcs });

describe("roleSignal", () => {
  it.each([
    [hints(["profiles", "tasks", "user_roles"]), "user_roles"],
    [hints(["userRoles"]), "userRoles"],
    [hints(["roles"]), "roles"],
    [hints(["admins"]), "admins"],
    [hints(["user_permissions"]), "user_permissions"],
    [hints([], ["has_role"]), "has_role"],
    [hints([], ["is_admin"]), "is_admin"],
    [hints([], ["is_super_admin"]), "is_super_admin"],
    // A role-check function is more precise than a table, so it wins.
    [hints(["user_roles"], ["has_role"]), "has_role"],
  ])("%j → %s", (h, expected) => {
    expect(roleSignal(h)).toBe(expected);
  });

  it.each([
    hints([]),
    hints(["profiles", "tasks", "task_attachments"]),
    // Names that only contain the word aren't a role model.
    hints(["roles_history", "user_role_requests", "admin_notes"]),
    hints([], ["get_roles_count", "is_adminish"]),
  ])("no roles in %j", (h) => {
    expect(roleSignal(h)).toBeUndefined();
  });
});

describe("adminCondition", () => {
  it.each([
    ["has_role", "has_role(auth.uid(), 'admin')"],
    ["has_any_role", "has_any_role(auth.uid(), 'admin')"],
    ["is_admin", "is_admin(auth.uid())"],
    ["user_roles", "the signed-in user has the admin role in user_roles"],
  ])("%s → %s", (signal, condition) => {
    expect(adminCondition(signal)).toBe(condition);
  });
});
