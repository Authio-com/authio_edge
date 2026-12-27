import { expect, it, vi } from "vitest";
import pkg from "../package.json";
import { EdgeAuth } from "../src/index";

const keySet = vi.hoisted(() => vi.fn((_url: URL, _options: { headers: Record<string, string> }) => async () => null));
vi.mock("jose", () => ({ createRemoteJWKSet: keySet, jwtVerify: vi.fn() }));

it("fetches the signing keys from the identity host, even with the address the README used to show", () => {
  for (const apiUrl of ["https://identity.authio.com", "https://api.authio.com", "https://api.authio.com/"]) {
    new EdgeAuth({ apiUrl });
    expect(String(keySet.mock.lastCall?.[0])).toBe("https://identity.authio.com/v1/auth/.well-known/jwks.json");
  }
  new EdgeAuth({ apiUrl: "https://auth.example.com" });
  expect(keySet.mock.lastCall?.[0].host).toBe("auth.example.com");
});

it("says which library and project is fetching them", () => {
  new EdgeAuth({ apiUrl: "https://identity.authio.com", projectId: "proj_1" });
  expect(keySet.mock.lastCall?.[1].headers).toEqual({
    "X-Authio-SDK": `edge/${pkg.version}`,
    "X-Authio-Project": "proj_1",
  });
  new EdgeAuth({ apiUrl: "https://identity.authio.com" });
  expect(keySet.mock.lastCall?.[1].headers).not.toHaveProperty("X-Authio-Project");
});
