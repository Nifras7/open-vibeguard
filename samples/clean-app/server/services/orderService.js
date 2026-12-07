export async function listOrders(userId) {
  return db.query("SELECT * FROM orders WHERE user_id = $1", [userId]);
}

export async function getOrderForUser(orderId, userId) {
  const rows = await db.query("SELECT * FROM orders WHERE id = $1 AND user_id = $2", [
    orderId,
    userId,
  ]);
  return rows[0] || null;
}
