import React, { useEffect, useState } from "react";
import { fetchOrdersWithRetry } from "./services/ordersApi.js";

export function Dashboard() {
  const [orders, setOrders] = useState([]);

  useEffect(() => {
    fetchOrdersWithRetry()
      .then((data) => setOrders(data))
      .catch(() => setOrders([]));
  }, []);

  return (
    <div>
      <h1>Orders ({orders.length})</h1>
    </div>
  );
}
