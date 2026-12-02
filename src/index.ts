import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { createMiddleware } from "hono/factory";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";

const errorResponse = new Response("Unauthorized", {
  status: 401, // this gets ignored
  headers: {
    Authenticate: 'error="invalid_token"',
  },
});

const secureCookie = Bun.env.SESSION_COOKIE_SECURE !== "false";

function requireContentType(...allowed: string[]) {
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

type Session = {
  username: string;
  expiresAt: number;
};

const sessions = new Map<string, Session>();
const sessionMaxAgeSeconds = 30 * 60;

const app = new Hono();

app.get("/", (c) => {
  return c.json({ message: "Hello!" });
});

app.post(
  "/login",
  requireContentType("application/json", "application/x-www-form-urlencoded"),
  async (c) => {
    const isJson = c.var.contentType === "application/json";

    const body = isJson
      ? c.req.json<{ username?: unknown; password?: unknown } | null>()
      : c.req.parseBody({ all: true });

    const params = await body.catch(() => {
      const message = isJson ? "Invalid JSON body" : "Invalid form body";
      throw new HTTPException(400, {
        res: c.json({ message }),
      });
    });

    const { username, password } = params ?? {};
    if (
      typeof username !== "string" ||
      username.trim() === "" ||
      typeof password !== "string" ||
      password === ""
    ) {
      throw new HTTPException(400, {
        res: c.json({ message: "username and password are required" }),
      });
    }

    const { LOGIN_USERNAME, LOGIN_PASSWORD_HASH } = Bun.env;
    if (!LOGIN_USERNAME || !LOGIN_PASSWORD_HASH) {
      throw new HTTPException(503, {
        res: c.json({ message: "Login is unavailable" }),
      });
    }

    const passwordMatches = await Bun.password.verify(
      password,
      LOGIN_PASSWORD_HASH,
    );
    if (username !== LOGIN_USERNAME || !passwordMatches) {
      throw new HTTPException(401, {
        res: c.json({ message: "username and password invalid" }),
      });
    }

    const previousSessionId = getCookie(c, "session");
    if (previousSessionId) {
      sessions.delete(previousSessionId);
    }

    const randomBytes = crypto.getRandomValues(new Uint8Array(32));
    const sessionId = Buffer.from(randomBytes).toString("base64url");

    sessions.set(sessionId, {
      username,
      expiresAt: Date.now() + sessionMaxAgeSeconds * 1000,
    });

    setCookie(c, "session", sessionId, {
      httpOnly: true,
      path: "/",
      sameSite: "Lax",
      maxAge: sessionMaxAgeSeconds,
      secure: secureCookie,
    });

    return c.redirect("/");
  },
);

app.get("/me", (c) => {
  const sessionId = getCookie(c, "session");
  if (!sessionId) {
    throw new HTTPException(401, { res: c.json({ message: "invalid" }) });
  }

  const session = sessions.get(sessionId);
  if (!session) {
    throw new HTTPException(401, { res: c.json({ message: "invalid" }) });
  }

  if (session.expiresAt <= Date.now()) {
    throw new HTTPException(401, {
      res: c.json({ message: "expired session" }),
    });
  }

  return c.json({
    username: session?.username,
  });
});

app.post("/logout", (c) => {
  const sessionId = getCookie(c, "session");
  if (sessionId) {
    const session = sessions.get(sessionId);
    if (session) {
      sessions.delete(sessionId);
    }
  }

  deleteCookie(c, "session", { path: "/", secure: secureCookie });

  return c.body(null, 204);
});

export default app;
