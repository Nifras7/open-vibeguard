import express from "express";
import { requireAuth } from "../auth.js";
import { getOrderForUser, listOrders } from "../services/orderService.js";

const router = express.Router();
router.use(requireAuth);

router.get("/", async (req, res) => {
  const orders = await listOrders(req.user.id);
  res.json(orders);
});

router.get("/:id", async (req, res) => {
  const order = await getOrderForUser(req.params.id, req.user.id);
  if (!order || order.userId !== req.user.id) {
    return res.status(403).json({ error: "Forbidden" });
  }
  return res.json(order);
});

export default router;
