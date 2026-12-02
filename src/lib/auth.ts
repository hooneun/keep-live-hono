import { getUserByUsername } from "../db/users";

type AuthenticateUser = {
  id: string;
  username: string;
};

export async function authenticateUser(
  username: string,
  password: string,
): Promise<AuthenticateUser | null> {
  const user = await getUserByUsername(username);
  if (!user) {
    return null;
  }

  const verify = await Bun.password.verify(password, user.passwordHash);
  if (!verify) {
    return null;
  }

  return { id: user.id, username: user.username };
}
