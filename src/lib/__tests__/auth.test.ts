import { test, expect, vi, beforeEach, describe } from "vitest";
import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

vi.mock("server-only", () => ({}));
vi.mock("jose", () => ({ SignJWT: vi.fn(), jwtVerify: vi.fn() }));
vi.mock("next/headers", () => ({ cookies: vi.fn() }));

const { createSession, getSession, deleteSession, verifySession } = await import("../auth");

const MOCK_TOKEN = "mock.jwt.token";
const MOCK_PAYLOAD = {
  userId: "user-123",
  email: "test@example.com",
  expiresAt: new Date("2030-01-01"),
};

function makeCookieStore(overrides = {}) {
  return { set: vi.fn(), get: vi.fn(), delete: vi.fn(), ...overrides };
}

function makeSignJWT() {
  const instance = {
    setProtectedHeader: vi.fn().mockReturnThis(),
    setExpirationTime: vi.fn().mockReturnThis(),
    setIssuedAt: vi.fn().mockReturnThis(),
    sign: vi.fn().mockResolvedValue(MOCK_TOKEN),
  };
  (SignJWT as unknown as ReturnType<typeof vi.fn>).mockImplementation(() => instance);
  return instance;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("createSession", () => {
  test("signs a JWT with correct algorithm and expiry", async () => {
    const jwtInstance = makeSignJWT();
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(makeCookieStore());

    await createSession(MOCK_PAYLOAD.userId, MOCK_PAYLOAD.email);

    expect(jwtInstance.setProtectedHeader).toHaveBeenCalledWith({ alg: "HS256" });
    expect(jwtInstance.setExpirationTime).toHaveBeenCalledWith("7d");
    expect(jwtInstance.setIssuedAt).toHaveBeenCalled();
    expect(jwtInstance.sign).toHaveBeenCalled();
  });

  test("sets httpOnly cookie named auth-token", async () => {
    makeSignJWT();
    const store = makeCookieStore();
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(store);

    await createSession(MOCK_PAYLOAD.userId, MOCK_PAYLOAD.email);

    expect(store.set).toHaveBeenCalledOnce();
    const [name, token, options] = store.set.mock.calls[0];
    expect(name).toBe("auth-token");
    expect(token).toBe(MOCK_TOKEN);
    expect(options.httpOnly).toBe(true);
    expect(options.sameSite).toBe("lax");
    expect(options.path).toBe("/");
  });

  test("cookie expires ~7 days from now", async () => {
    makeSignJWT();
    const store = makeCookieStore();
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(store);

    const before = Date.now();
    await createSession(MOCK_PAYLOAD.userId, MOCK_PAYLOAD.email);
    const after = Date.now();

    const { expires } = store.set.mock.calls[0][2];
    const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
    expect(expires.getTime()).toBeGreaterThanOrEqual(before + sevenDaysMs - 100);
    expect(expires.getTime()).toBeLessThanOrEqual(after + sevenDaysMs + 100);
  });
});

describe("getSession", () => {
  test("returns null when no cookie is present", async () => {
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(
      makeCookieStore({ get: vi.fn().mockReturnValue(undefined) })
    );

    expect(await getSession()).toBeNull();
  });

  test("returns session payload for a valid token", async () => {
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(
      makeCookieStore({ get: vi.fn().mockReturnValue({ value: MOCK_TOKEN }) })
    );
    (jwtVerify as ReturnType<typeof vi.fn>).mockResolvedValue({ payload: MOCK_PAYLOAD });

    const session = await getSession();

    expect(session).toEqual(MOCK_PAYLOAD);
    expect(jwtVerify).toHaveBeenCalledWith(MOCK_TOKEN, expect.any(Uint8Array));
  });

  test("returns null when JWT verification throws", async () => {
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(
      makeCookieStore({ get: vi.fn().mockReturnValue({ value: "bad-token" }) })
    );
    (jwtVerify as ReturnType<typeof vi.fn>).mockRejectedValue(new Error("invalid"));

    expect(await getSession()).toBeNull();
  });
});

describe("deleteSession", () => {
  test("deletes the auth-token cookie", async () => {
    const store = makeCookieStore();
    (cookies as ReturnType<typeof vi.fn>).mockResolvedValue(store);

    await deleteSession();

    expect(store.delete).toHaveBeenCalledWith("auth-token");
  });
});

describe("verifySession", () => {
  function makeRequest(token?: string): NextRequest {
    return {
      cookies: { get: vi.fn().mockReturnValue(token ? { value: token } : undefined) },
    } as unknown as NextRequest;
  }

  test("returns null when request has no auth-token cookie", async () => {
    expect(await verifySession(makeRequest())).toBeNull();
  });

  test("returns session payload for a valid request token", async () => {
    (jwtVerify as ReturnType<typeof vi.fn>).mockResolvedValue({ payload: MOCK_PAYLOAD });

    const session = await verifySession(makeRequest(MOCK_TOKEN));

    expect(session).toEqual(MOCK_PAYLOAD);
    expect(jwtVerify).toHaveBeenCalledWith(MOCK_TOKEN, expect.any(Uint8Array));
  });

  test("returns null when JWT verification throws", async () => {
    (jwtVerify as ReturnType<typeof vi.fn>).mockRejectedValue(new Error("expired"));

    expect(await verifySession(makeRequest("expired-token"))).toBeNull();
  });
});
