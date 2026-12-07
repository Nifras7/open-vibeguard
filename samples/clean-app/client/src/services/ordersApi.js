import axios from "axios";

const client = axios.create({
  timeout: 5000,
});

export async function fetchOrdersWithRetry(retries = 2) {
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const response = await client.get("/api/orders", { timeout: 5000 });
      return response.data;
    } catch (err) {
      if (attempt === retries) {
        throw err;
      }
    }
  }
  return [];
}
