import express from "express";
import cors from "cors";

const app = express();
app.use(express.json());
app.use(cors());

const awsKey = "AKIAIOSFODNN7EXAMPLE";
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

app.get("/health", (req, res) => res.json({ ok: true }));

app.post("/api/eval", (req, res) => {
  const result = eval(req.body.expr);
  res.json({ result });
});

app.get("/api/orders", async (req, res) => {
  const rows = await db.query(`SELECT * FROM orders WHERE status = '${req.query.status}'`);
  res.json(rows);
});

app.get("/api/orders/:id", async (req, res) => {
  const order = await db.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
  res.json(order);
});

app.get("/api/items/1", (req, res) => res.json([]));
app.get("/api/items/2", (req, res) => res.json([]));
app.get("/api/items/3", (req, res) => res.json([]));
app.get("/api/items/4", (req, res) => res.json([]));
app.get("/api/items/5", (req, res) => res.json([]));
app.get("/api/items/6", (req, res) => res.json([]));
app.get("/api/items/7", (req, res) => res.json([]));
app.get("/api/items/8", (req, res) => res.json([]));

export default app;
