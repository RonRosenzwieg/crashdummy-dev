import { describe, expect, it } from "vitest";
import { classify, rpcArgs } from "./bridge.js";

const RPC = "https://abcdefghijklmnopqrst.supabase.co/rest/v1/rpc/share_task";

describe("rpcArgs", () => {
  it.each([
    ["POST", RPC, '{"_task_id":"t1","_email":"x@y.test"}', { _task_id: "t1", _email: "x@y.test" }],
    ["POST", RPC, null, {}],
    ["POST", RPC, "  ", {}],
  ])("%s %s %s → %j", (method, url, body, args) => {
    expect(rpcArgs(method, url, body)).toEqual(args);
  });

  it.each([
    ["a GET", "GET", RPC, null],
    ["a table write", "POST", "https://x.supabase.co/rest/v1/tasks", "{}"],
    ["a nested path", "POST", `${RPC}/extra`, "{}"],
    ["a JSON array body", "POST", RPC, "[1,2]"],
    ["a non-JSON body", "POST", RPC, "a=1"],
    ["an oversized body", "POST", RPC, JSON.stringify({ blob: "x".repeat(20_000) })],
  ])("ignores %s", (_name, method, url, body) => {
    expect(rpcArgs(method, url, body)).toBeUndefined();
  });
});

describe("classify (DESIGN §2.2.2: decided before anything is sent)", () => {
  const API = "https://abcdefghijklmnopqrst.supabase.co";
  it.each([
    ["GET", `${API}/rest/v1/tasks`, null, undefined, "forward"],
    ["HEAD", `${API}/rest/v1/tasks`, null, undefined, "forward"],
    ["POST", `${API}/auth/v1/token?grant_type=password`, "{}", undefined, "forward"],
    ["POST", `${API}/auth/v1/token?grant_type=refresh_token`, "{}", undefined, "forward"],
    ["POST", `${API}/storage/v1/object/sign/task-files/a/b.pdf`, "{}", undefined, "forward"],
    ["POST", `${API}/storage/v1/object/list/task-files`, "{}", undefined, "forward"],
    ["POST", `${API}/rest/v1/rpc/share_contacts`, null, undefined, "rpc-as-get"],
    ["POST", "https://app.test/api/login", '{"password":"pw-a"}', "pw-a", "forward"],
    ["POST", "https://app.test/login", "email=a%40x.test&password=p%26w", "p&w", "forward"],
    // Everything else is an app write and is never sent:
    ["POST", `${API}/rest/v1/tasks`, "{}", undefined, "block"],
    ["PATCH", `${API}/rest/v1/notifications?user_id=eq.1`, "{}", undefined, "block"],
    ["DELETE", `${API}/rest/v1/tasks?id=eq.1`, null, undefined, "block"],
    ["PUT", `${API}/auth/v1/user`, "{}", undefined, "block"],
    ["POST", `${API}/auth/v1/logout`, null, undefined, "block"],
    ["POST", `${API}/storage/v1/object/task-files/a/b.pdf`, "x", undefined, "block"],
    ["POST", `${API}/functions/v1/ai-proxy`, "{}", undefined, "block"],
    ["POST", "https://app.test/_serverFn/abc", "{}", "pw-a", "block"],
    ["POST", "https://app.test/api/login", '{"password":"other"}', "pw-a", "block"],
  ])("%s %s → %s", (method, url, body, password, expected) => {
    expect(classify(method, url, body, password)).toBe(expected);
  });
});
