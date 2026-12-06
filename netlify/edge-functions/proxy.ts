import { handleRequestWithIp } from "#proxy";

type EdgeContext = {
	ip?: string;
};

export default function handler(request: Request, context?: EdgeContext): Promise<Response> {
	return handleRequestWithIp(request, context?.ip || "unknown");
}

export const config = {
	path: "/*",
};
