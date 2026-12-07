import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";

export async function loginUser(user, req, res) {
  const valid = await bcrypt.compare(req.body.password, user.passwordHash);
  if (!valid) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: "15m" });
  return res.json({ token });
}

export function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  req.user = jwt.verify(header.slice(7), process.env.JWT_SECRET);
  return next();
}
