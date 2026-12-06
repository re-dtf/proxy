import assert from "node:assert/strict";
import { test } from "node:test";
import handler, { config } from "../netlify/edge-functions/proxy.ts";

test("netlify edge-адаптер настроен на catch-all /* и отвечает на пинг, OPTIONS и запрещённые пути", async () => {
	assert.equal(config.path, "/*");

	const ping = await handler(new Request("https://example.netlify.app/", { method: "GET" }), { ip: "198.51.100.1" });
	assert.equal(ping.status, 200);
	assert.equal((await ping.json()).ok, true);

	const preflight = await handler(
		new Request("https://example.netlify.app/v3.4/auth/refresh", {
			method: "OPTIONS",
			headers: { Origin: "https://re-dtf.github.io" },
		}),
		{ ip: "198.51.100.1" }
	);
	assert.equal(preflight.status, 204);
	assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), "*");
	assert.equal(preflight.headers.get("Access-Control-Allow-Credentials"), null);

	const forbidden = await handler(new Request("https://example.netlify.app/v2.31/feed", { method: "GET" }), {
		ip: "198.51.100.1",
	});
	assert.equal(forbidden.status, 403);
});

test("netlify edge-адаптер берёт IP для рейт-лимита из context.ip и игнорирует подмену cf-connecting-ip", async (t) => {
	const upstream = t.mock.method(globalThis, "fetch", async (url: URL, init: RequestInit) => {
		assert.equal(url.origin, "https://api.dtf.ru");
		assert.equal(url.pathname, "/v3.4/auth/refresh");
		const headers = new Headers(init.headers);
		assert.equal(headers.get("cf-connecting-ip"), null);
		assert.equal(headers.get("x-forwarded-for"), null);
		assert.equal(headers.get("cookie"), null);
		return Response.json({ ok: true }, { headers: { "set-cookie": "sid=secret; HttpOnly" } });
	});

	const makeRequest = (spoofedIp: string) =>
		new Request("https://example.netlify.app/v3.4/auth/refresh", {
			method: "POST",
			headers: {
				"cf-connecting-ip": spoofedIp,
				"x-forwarded-for": spoofedIp,
				cookie: "a=b",
			},
			body: JSON.stringify({ token: "test" }),
		});

	for (let i = 0; i < 5; i++) {
		const res = await handler(makeRequest(`203.0.113.${i + 10}`), { ip: "198.51.100.42" });
		assert.equal(res.status, 200);
		assert.equal(res.headers.get("set-cookie"), null);
	}

	const limited = await handler(makeRequest("203.0.113.99"), { ip: "198.51.100.42" });
	assert.equal(limited.status, 429);
	assert.ok(limited.headers.get("Retry-After"));
	assert.equal(upstream.mock.callCount(), 5);
});
