import { createMiddleware } from "hono/factory";

export function requireContentType(...allowed: string[]) {
  return createMiddleware<{ Variables: { contentType: string } }>(
    async (c, next) => {
      const contentType = c.req
        .header("Content-Type")
        ?.split(";", 1)[0]
        .trim()
        .toLowerCase();

      if (!contentType || !allowed.includes(contentType)) {
        return c.json({ message: "invalid" }, 415);
      }

      c.set("contentType", contentType);
      await next();
    },
  );
}
