import React, { useEffect, useState } from "react";
import axios from "axios";

export function Dashboard({ ids }) {
  const [orders, setOrders] = useState([]);

  useEffect(() => {
    fetch("/api/orders")
      .then((res) => res.json())
      .then((data) => setOrders(data));
  });

  async function syncOrders() {
    for (const id of ids) {
      await axios.post("/api/sync", { id });
    }
  }

  return (
    <div>
      <h1>Orders ({orders.length})</h1>
      <button onClick={syncOrders}>Sync</button>
    </div>
  );
}
