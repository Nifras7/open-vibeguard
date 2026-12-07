import express from "express";
import cors from "cors";
import ordersRouter from "./routes/orders.js";

const app = express();
app.use(express.json());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));

app.get("/health", (req, res) => res.json({ ok: true }));
app.use("/api/orders", ordersRouter);

export default app;
