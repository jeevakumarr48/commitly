import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, apiKey } from "@/lib/api";

afterEach(() => vi.restoreAllMocks());

describe("api client", () => {
  it("returns parsed JSON on success", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ ok: 1 }), { status: 200 }));
    await expect(api("/api/health")).resolves.toEqual({ ok: 1 });
  });
  it("surfaces FastAPI string errors", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ detail: "Repository not found" }), { status: 404 }));
    await expect(api("/api/repositories/x")).rejects.toMatchObject({ status: 404, message: "Repository not found" });
  });
  it("joins validation errors", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ detail: [{ msg: "a" }, { msg: "b" }] }), { status: 422 }));
    const err = (await api("/api/x").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe("a; b");
  });
  it("does not force JSON content-type for uploads", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 201 }));
    await api("/api/repositories/upload", { method: "POST", body: new FormData() });
    expect((spy.mock.calls[0][1] as RequestInit).headers).not.toHaveProperty("Content-Type");
  });
  it("sends the API key from session storage when one is set", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("{}", { status: 200 }));
    apiKey.set("k-123");
    await api("/api/repositories");
    expect((spy.mock.calls.at(-1)![1] as RequestInit).headers).toMatchObject({ Authorization: "Bearer k-123" });
    apiKey.set(null);
  });
});
