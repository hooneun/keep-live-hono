import { eq } from "drizzle-orm";
import { db } from ".";
import { users } from "./schema/users";

export async function createUser(username: string, password: string) {
  const passwordHash = await Bun.password.hash(password);

  const [user] = await db
    .insert(users)
    .values({ username, passwordHash })
    .returning({ id: users.id, username: users.username });

  return user;
}

export async function getUserByUsername(username: string) {
  const [user] = await db
    .select({
      id: users.id,
      username: users.username,
      passwordHash: users.passwordHash,
    })
    .from(users)
    .where(eq(users.username, username))
    .limit(1);

  return user;
}
