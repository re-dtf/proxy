import { Buffer } from "node:buffer";
import { handleRequest } from "./proxy.ts";

type GatewayEvent = {
	path: string;
	httpMethod: string;
	headers?: Record<string, string> | null;
	multiValueHeaders?: Record<string, string[]> | null;
	queryStringParameters?: Record<string, string> | null;
	multiValueQueryStringParameters?: Record<string, string[]> | null;
	requestContext: { identity: { sourceIp: string } };
	body?: string | null;
	isBase64Encoded: boolean;
};

export async function handler(event: GatewayEvent) {
	const url = new URL("https://proxy.invalid");
	url.pathname = event.path;
	const query = event.multiValueQueryStringParameters ?? event.queryStringParameters ?? {};
	for (const [name, values] of Object.entries(query)) {
		for (const value of Array.isArray(values) ? values : [values]) url.searchParams.append(name, value);
	}

	const headers = new Headers(event.headers ?? undefined);
	for (const [name, values] of Object.entries(event.multiValueHeaders ?? {})) {
		headers.set(name, values.join(name.toLowerCase() === "cookie" ? "; " : ", "));
	}
	// Для рейт-лимита берём IP из контекста API Gateway.
	headers.delete("cf-connecting-ip");
	headers.set("x-forwarded-for", event.requestContext.identity.sourceIp);
	for (const name of ["connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer", "expect"]) {
		headers.delete(name);
	}

	const body = event.httpMethod === "GET" || event.httpMethod === "HEAD" ? null : event.body;
	const request = new Request(url, {
		method: event.httpMethod,
		headers,
		body: body != null && event.isBase64Encoded ? Buffer.from(body, "base64") : body,
	});
	const response = await handleRequest(request);
	const responseHeaders = Object.fromEntries(response.headers);
	const cookies = response.headers.getSetCookie();
	delete responseHeaders["set-cookie"];
	for (const name of ["connection", "keep-alive", "transfer-encoding", "upgrade", "trailer"]) {
		delete responseHeaders[name];
	}

	return {
		statusCode: response.status,
		headers: responseHeaders,
		...(cookies.length > 0 && { multiValueHeaders: { "set-cookie": cookies } }),
		body: event.httpMethod === "HEAD" ? "" : await response.text(),
		isBase64Encoded: false,
	};
}
