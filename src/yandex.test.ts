import assert from "node:assert/strict";
import { test } from "node:test";
import { handler } from "./yandex.ts";

const origin = "https://re-dtf.github.io";
const event = {
	path: "/",
	httpMethod: "GET",
	headers: { Origin: origin },
	requestContext: { identity: { sourceIp: "192.0.2.1" } },
	isBase64Encoded: false,
};

test("шлюз передаёт пинг, CORS и отказы прокси", async () => {
	const ping = await handler(event);
	assert.equal(ping.statusCode, 200);
	assert.equal(JSON.parse(ping.body).ok, true);

	const path = "/v3.4/auth/refresh";
	const preflight = await handler({
		...event, path, httpMethod: "OPTIONS",
		headers: { Origin: origin, "Access-Control-Request-Headers": "jwtauthorization" },
	});
	assert.equal(preflight.statusCode, 204);
	assert.equal(preflight.body, "");
	assert.equal(preflight.headers["access-control-allow-origin"], "*");
	assert.equal(preflight.headers["access-control-allow-headers"], "accept, accept-language, content-type, jwtauthorization");
	assert.equal((await handler({ ...event, path })).statusCode, 403);
	assert.equal((await handler({
		...event, path, httpMethod: "POST", body: Buffer.alloc(32 * 1024 + 1).toString("base64"),
		isBase64Encoded: true,
	})).statusCode, 413);
});

test("шлюз сохраняет параметры поиска, multipart и лимит по IP из контекста, а лишнее в DTF не пускает", async (t) => {
	const form = new FormData();
	form.append("token", "тест");
	const multipart = new Response(form);
	const contentType = multipart.headers.get("content-type")!;
	const bytes = Buffer.from(await multipart.arrayBuffer());
	const cookies = ["first=a; Secure", "second=b; HttpOnly"];
	const upstream = t.mock.method(globalThis, "fetch", async (url: URL, init: RequestInit) => {
		assert.equal(url.origin, "https://api.dtf.ru");
		const headers = new Headers(init.headers);
		assert.equal(headers.get("x-forwarded-for"), null);
		assert.equal(headers.get("x-real-remote-address"), null);
		assert.equal(headers.get("cookie"), null);
		if (init.method === "GET") {
			assert.equal(url.pathname, "/v2.10/search/posts");
			assert.deepEqual(url.searchParams.getAll("q"), ["игры + DLC", "a&b"]);
			assert.equal(headers.get("jwtauthorization"), "Bearer test");
			return new Response(null, { status: 204 });
		}
		assert.equal(url.pathname, "/v3.4/auth/refresh");
		assert.equal(headers.get("content-type"), contentType);
		assert.equal(headers.get("connection"), null);
		assert.deepEqual(Buffer.from(init.body as ArrayBuffer), bytes);
		const response = Response.json({ data: { accessToken: "test" } });
		for (const cookie of cookies) response.headers.append("set-cookie", cookie);
		return response;
	});

	const search = await handler({
		...event, path: "/v2.10/search/posts",
		multiValueQueryStringParameters: { q: ["игры + DLC", "a&b"] },
		multiValueHeaders: { JWTAuthorization: ["Bearer test"] },
	});
	assert.equal(search.statusCode, 204);
	assert.equal(search.body, "");

	const refresh = {
		...event, path: "/v3.4/auth/refresh", httpMethod: "POST",
		headers: { "Content-Type": contentType, Connection: "keep-alive", "X-Real-Remote-Address": "192.0.2.1", Cookie: "a=b" },
		body: bytes.toString("base64"), isBase64Encoded: true,
	};
	const first = await handler(refresh);
	assert.equal(first.statusCode, 200);
	assert.equal(JSON.parse(first.body).data.accessToken, "test");
	// Куки DTF на домене прокси не оседают
	assert.equal(first.headers["set-cookie"], undefined);
	assert.equal("multiValueHeaders" in first, false);
	for (let i = 1; i < 5; i++) {
		assert.equal((await handler(refresh)).statusCode, 200);
	}
	const limited = await handler({
		...refresh,
		headers: { ...refresh.headers, "CF-Connecting-IP": "192.0.2.2", "X-Forwarded-For": "192.0.2.2" },
	});
	assert.equal(limited.statusCode, 429);
	assert.ok(limited.headers["retry-after"]);
	assert.equal(upstream.mock.callCount(), 6);
});
