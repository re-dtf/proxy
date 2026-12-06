import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "./proxy.ts";

describe("reDTF proxy security & rate limiting", () => {
	it("обрабатывает OPTIONS preflight", async () => {
		const req = new Request("https://example.com/v3.4/auth/email/login", {
			method: "OPTIONS",
			headers: { Origin: "https://re-dtf.github.io" },
		});
		const res = await handleRequest(req);
		assert.equal(res.status, 204);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
		assert.equal(res.headers.get("Access-Control-Allow-Credentials"), null);
	});

	it("обрабатывает пинг GET /", async () => {
		const req = new Request("https://example.com/", { method: "GET" });
		const res = await handleRequest(req);
		assert.equal(res.status, 200);
		const json = await res.json();
		assert.equal(json.ok, true);
	});

	it("блокирует недопустимые маршруты и методы (403)", async () => {
		const disallowed = [
			new Request("https://example.com/v3.4/auth/email/login", { method: "GET" }),
			new Request("https://example.com/v2.10/search/posts", { method: "POST" }),
			new Request("https://example.com/v2.31/feed", { method: "GET" }),
			new Request("https://example.com/admin", { method: "GET" }),
		];

		for (const req of disallowed) {
			const res = await handleRequest(req);
			assert.equal(res.status, 403, `Ожидался 403 для ${req.method} ${new URL(req.url).pathname}`);
		}
	});

	it("блокирует запросы с телом больше 32 КБ (413)", async () => {
		const largeBody = new Uint8Array(33 * 1024);
		const req = new Request("https://example.com/v3.4/auth/refresh", {
			method: "POST",
			headers: {
				"cf-connecting-ip": "10.0.0.99",
				"content-length": String(largeBody.byteLength),
			},
			body: largeBody,
		});
		const res = await handleRequest(req);
		assert.equal(res.status, 413);
		const json = await res.json();
		assert.equal(json.error, "Payload too large");
	});

	it("применяет минутный и часовой лимиты для refresh на IP", async (t) => {
		const makeReq = (ip = "1.2.3.4") =>
			new Request("https://example.com/v3.4/auth/refresh", {
				method: "POST",
				headers: { "cf-connecting-ip": ip },
				body: JSON.stringify({ token: "test" }),
			});

		const startedAt = 1_700_000_000_000;
		let now = startedAt;
		t.mock.method(Date, "now", () => now);
		t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true }));

		for (let i = 0; i < 5; i++) {
			assert.equal((await handleRequest(makeReq())).status, 200);
		}
		const minuteLimit = await handleRequest(makeReq());
		assert.equal(minuteLimit.status, 429);
		assert.equal(minuteLimit.headers.get("Retry-After"), "60");
		assert.equal((await handleRequest(makeReq("1.2.3.5"))).status, 200);

		for (let minute = 1; minute < 20; minute++) {
			now += 60_000;
			for (let i = 0; i < 5; i++) {
				assert.equal((await handleRequest(makeReq())).status, 200);
			}
		}
		now += 60_000;
		const hourLimit = await handleRequest(makeReq());
		assert.equal(hourLimit.status, 429);
		assert.equal(hourLimit.headers.get("Retry-After"), "2400");

		now = startedAt + 60 * 60_000;
		assert.equal((await handleRequest(makeReq())).status, 200);
	});

	it("применяет рейт-лимит для login: 5 запросов на IP (429 на 6-й)", async () => {
		const ip = "1.2.3.10";
		const makeReq = () =>
			new Request("https://example.com/v3.4/auth/email/login", {
				method: "POST",
				headers: { "cf-connecting-ip": ip },
				body: JSON.stringify({ email: "a@b.c", password: "123" }),
			});

		const originalFetch = globalThis.fetch;
		globalThis.fetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200 });

		try {
			for (let i = 0; i < 5; i++) {
				const res = await handleRequest(makeReq());
				assert.equal(res.status, 200);
			}

			const res6 = await handleRequest(makeReq());
			assert.equal(res6.status, 429);
			assert.ok(res6.headers.get("Retry-After"));
		} finally {
			globalThis.fetch = originalFetch;
		}
	});

	it("применяет рейт-лимит для search: до 10 запросов в минуту на IP (429 на 11-й) суммарно для posts, subsites и comments", async () => {
		const ip = "1.2.3.20";
		const originalFetch = globalThis.fetch;
		globalThis.fetch = async () => new Response(JSON.stringify({ result: [] }), { status: 200 });

		try {
			for (let i = 0; i < 4; i++) {
				const res = await handleRequest(
					new Request(`https://example.com/v2.10/search/posts?q=test${i}`, {
						method: "GET",
						headers: { "cf-connecting-ip": ip },
					})
				);
				assert.equal(res.status, 200);
			}

			for (let i = 0; i < 5; i++) {
				const res = await handleRequest(
					new Request(`https://example.com/v2.51/search/subsites?q=test${i}`, {
						method: "GET",
						headers: { "cf-connecting-ip": ip },
					})
				);
				assert.equal(res.status, 200);
			}

			const resComments = await handleRequest(
				new Request("https://example.com/v2.51/search/comments?q=test", {
					method: "GET",
					headers: { "cf-connecting-ip": ip },
				})
			);
			assert.equal(resComments.status, 200);

			// 11-й запрос поиска в ту же минуту
			const res11 = await handleRequest(
				new Request("https://example.com/v2.51/search/comments?q=overflow", {
					method: "GET",
					headers: { "cf-connecting-ip": ip },
				})
			);
			assert.equal(res11.status, 429);
			assert.ok(res11.headers.get("Retry-After"));
		} finally {
			globalThis.fetch = originalFetch;
		}
	});

	it("применяет часовой рейт-лимит для search: до 60 запросов в час на IP (429 на 61-й)", async () => {
		const ip = "1.2.3.21";
		const originalFetch = globalThis.fetch;
		const originalNow = Date.now;
		let now = 1_700_000_000_000;
		Date.now = () => now;
		globalThis.fetch = async () => new Response(JSON.stringify({ result: [] }), { status: 200 });

		try {
			// 6 серий по 10 запросов с шагом 2 минуты (итого 60 запросов за 10 минут)
			for (let batch = 0; batch < 6; batch++) {
				for (let i = 0; i < 10; i++) {
					const res = await handleRequest(
						new Request(`https://example.com/v2.10/search/posts?q=b${batch}_${i}`, {
							method: "GET",
							headers: { "cf-connecting-ip": ip },
						})
					);
					assert.equal(res.status, 200);
				}
				now += 2 * 60 * 1000;
			}

			// 61-й запрос в пределах часа блокируется, даже если минутное окно свободно
			const res61 = await handleRequest(
				new Request("https://example.com/v2.51/search/comments?q=overflow", {
					method: "GET",
					headers: { "cf-connecting-ip": ip },
				})
			);
			assert.equal(res61.status, 429);
			assert.ok(Number(res61.headers.get("Retry-After")) > 60);

			// После истечения часа с первого запроса слоты освобождаются
			now = 1_700_000_000_000 + 60 * 60 * 1000 + 1000;
			const resAfterHour = await handleRequest(
				new Request("https://example.com/v2.51/search/comments?q=ok", {
					method: "GET",
					headers: { "cf-connecting-ip": ip },
				})
			);
			assert.equal(resAfterHour.status, 200);
		} finally {
			Date.now = originalNow;
			globalThis.fetch = originalFetch;
		}
	});
});
