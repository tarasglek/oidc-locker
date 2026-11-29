import { assertEquals } from "jsr:@std/assert@^1.0.14";
import { getOidcIssuer, getSessionSecretSalt } from "./main.ts";
import { emailMatches, forwardedHttps } from "./locker.ts";

Deno.test("getOidcIssuer defaults to LastLogin", () => {
  assertEquals(getOidcIssuer(() => undefined), "https://lastlogin.net/");
});

Deno.test("getOidcIssuer uses OIDC_ISSUER env override", () => {
  assertEquals(
    getOidcIssuer((key: string) =>
      key === "OIDC_ISSUER" ? "https://issuer.example" : undefined
    ),
    "https://issuer.example",
  );
});

Deno.test("getSessionSecretSalt includes issuer", () => {
  assertEquals(
    getSessionSecretSalt(
      "app.example",
      "file:///app/main.ts",
      "https://issuer.example",
    ),
    "app.examplefile:///app/main.tshttps://issuer.example",
  );
});

Deno.test("emailMatches accepts exact and full regexp matches", () => {
  assertEquals(emailMatches("bob@x.com", ["bob@x.com"]), true);
  assertEquals(emailMatches("bob@x.com", [".*@x\\.com"]), true);
  assertEquals(emailMatches("bob@x.com", ["^.*@x\\.com$"]), true);
  assertEquals(emailMatches("bob@x.com", ["a@y.com", "bob@x\\.com"]), true);
});

Deno.test("emailMatches requires patterns to match the whole email", () => {
  assertEquals(emailMatches("notbob@x.com", ["bob@x.com"]), false);
  assertEquals(emailMatches("bob@x.com.evil.org", ["bob@x.com"]), false);
  assertEquals(emailMatches("bob@x.com.evil.org", [".*@x\\.com"]), false);
  assertEquals(emailMatches("eve@evil.org", ["@"]), false);
  assertEquals(emailMatches("bob@x.com", ["x\\.com"]), false);
});

Deno.test("emailMatches anchors every alternative", () => {
  const patterns = ["bob@x.com|alice@y.com"];
  assertEquals(emailMatches("bob@x.com", patterns), true);
  assertEquals(emailMatches("alice@y.com", patterns), true);
  assertEquals(emailMatches("notbob@x.com", patterns), false);
  assertEquals(emailMatches("alice@y.com.evil.org", patterns), false);
});

Deno.test("emailMatches rejects invalid patterns and empty lists", () => {
  assertEquals(emailMatches("bob@x.com", ["("]), false);
  assertEquals(emailMatches("bob@x.com", []), false);
});

Deno.test("forwardedHttps upgrades only proxied https requests", () => {
  const proxied = new Request("http://app.example/x?y", { headers: { "x-forwarded-proto": "https" } });
  assertEquals(forwardedHttps(proxied).url, "https://app.example/x?y");
  assertEquals(forwardedHttps(new Request("http://app.example/")).url, "http://app.example/");
});

Deno.test("emailMatches treats unquantified dots as literal", () => {
  assertEquals(emailMatches("a@glek.net", [".*@glek.net"]), true);
  assertEquals(emailMatches("a@glekXnet", [".*@glek.net"]), false);
  assertEquals(emailMatches("a@xyco.uk", [".+@x.co.uk"]), false);
  assertEquals(emailMatches("aXb@x.com", ["a.b@x.com"]), false);
  assertEquals(emailMatches("a@glek.net", [".*@glek\\.net$"]), true);
  assertEquals(emailMatches("ab@x.com", ["a.?b@x.com"]), true);
});
