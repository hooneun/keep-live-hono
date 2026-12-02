import { Hono } from "hono";
import auth from "./routes/auth";

const app = new Hono();

app.get("/", (c) => {
  return c.json({ message: "Hello!" });
});

app.route("/", auth);

export default app;
