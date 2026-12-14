import { describe, expect, test } from "vitest";
import { applySetCookies, parseCookieHeader, parseSetCookie, readSetCookies, removesCookie } from "../../src/cookies.js";

describe("parseSetCookie", () => {
  test("reads every attribute and keeps the value as sent", () => {
    expect(parseSetCookie("a=b%20c; Domain=example.com; Path=/x; Max-Age=60; SameSite=None; Secure; HttpOnly; Partitioned")).toEqual({
      name: "a",
      value: "b%20c",
      domain: "example.com",
      path: "/x",
      maxAge: 60,
      sameSite: "none",
      secure: true,
      httpOnly: true,
      partitioned: true,
    });
    expect(parseSetCookie("a=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT")?.expires?.toISOString()).toBe("2099-01-01T00:00:00.000Z");
  });

  test("skips what it cannot read", () => {
    expect(parseSetCookie("novalue")).toBeNull();
    expect(parseSetCookie("=x")).toBeNull();
    expect(parseSetCookie("a=1; Max-Age=soon; Max-Age=; Expires=never; SameSite=sometimes")).toEqual({ name: "a", value: "1" });
  });
});

describe("removesCookie", () => {
  const now = Date.parse("2026-06-01T00:00:00Z");
  test.each([
    ["a=; Path=/", true],
    ["a=1; Max-Age=0", true],
    ["a=1; Max-Age=-1", true],
    ["a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT", true],
    ["a=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", false], // Max-Age wins
    ["a=1; Max-Age=60", false],
    ["a=1", false],
  ])("%s → %s", (line, removed) => {
    expect(removesCookie(parseSetCookie(line)!, now)).toBe(removed);
  });
});

describe("Cookie headers", () => {
  test("parse, then apply Set-Cookie lines: new values replace, removed cookies go", () => {
    expect([...parseCookieHeader(" a=1; b = 2 ;junk; c=x=y")]).toEqual([["a", "1"], ["b", "2"], ["c", "x=y"]]);
    expect(applySetCookies("a=1; b=2", ["b=3; Path=/", "a=; Max-Age=0", "c=4"])).toBe("b=3; c=4");
    expect(applySetCookies("a=1", ["a=; Path=/"])).toBeNull();
    expect(applySetCookies(null, [])).toBeNull();
  });

  test("readSetCookies splits a folded header but not an Expires date", () => {
    const folded = { get: () => "a=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT, b=2; Path=/" } as unknown as Headers;
    expect(readSetCookies(folded)).toEqual(["a=1; Expires=Thu, 01 Jan 2099 00:00:00 GMT", "b=2; Path=/"]);
    const headers = new Headers();
    headers.append("Set-Cookie", "a=1");
    headers.append("Set-Cookie", "b=2");
    expect(readSetCookies(headers)).toEqual(["a=1", "b=2"]);
  });
});
